import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { connect, createServer, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { howToSignIn } from '../../apps/cli/src/client.ts';
import {
  AnswerTap,
  CommandTap,
  isStale,
  MysqlUsers,
  temporaryMysqlName,
} from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { mysqlRun, mysqlSignIn } from '../../apps/api/src/services/signIn/mysqlClient.ts';
import { browserTicket, openPage } from '../helpers/browserConsole.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';

/** DNB signs in to real MySQL and MariaDB servers; people use the real programs. Needs Docker: DNB_TEST_MYSQL=1. */
const IMAGES = [
  {
    name: 'MySQL',
    protocol: 'mysql',
    image: 'mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea',
    cli: 'mysql',
    args: ['--mysqlx=OFF'],
  },
  {
    name: 'MariaDB',
    protocol: 'mariadb',
    image: 'mariadb:11.4@sha256:a106fece95d9c406df814614fb6c7922df0687a04b38810c794223e12758eca0',
    cli: 'mariadb',
    args: [],
  },
];
const freePort = () =>
  new Promise<number>((r) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => r(p));
    });
  });
const cmd = (code: number, text = '', seq = 0) => {
  const body = Buffer.concat([Buffer.from([code]), Buffer.from(text)]);
  const h = Buffer.alloc(4);
  h.writeUIntLE(body.length, 0, 3);
  h[3] = seq;
  return Buffer.concat([h, body]);
};

describe('the MySQL protocol passing by', () => {
  it('commands are seen whole and before they go on, however they are cut; what could hide something is refused', () => {
    const all = Buffer.concat([cmd(3, 'SELECT 1'), cmd(0x16, 'SELECT ?'), cmd(1)]);
    for (const size of [1, 3, 7, all.length]) {
      const seen: string[] = [];
      const out: Buffer[] = [];
      const t = new CommandTap((c, b) => {
        seen.push(`${c}:${b}`);
        return c !== 1;
      });
      t.on('data', (d: Buffer) => out.push(d));
      for (let i = 0; i < all.length; i += size) t.write(all.subarray(i, i + size));
      t.read();
      expect(seen).toEqual(['3:SELECT 1', '22:SELECT ?', '1:']);
      expect(Buffer.concat(out).equals(all.subarray(0, all.length - 5))).toBe(true);
    }
    const refused = (b: Buffer) => {
      const t = new CommandTap(() => true);
      let e: Error | undefined;
      t.on('error', (x) => {
        e = x;
      });
      t.on('data', () => undefined);
      t.write(b);
      return new Promise((r) => setTimeout(() => r(e?.message), 10));
    };
    return Promise.all([
      expect(refused(cmd(0x11, 'root'))).resolves.toMatch(/not available/),
      expect(refused(cmd(0x12))).resolves.toMatch(/not available/),
      expect(refused(cmd(3, 'DROP TABLE a', 1))).resolves.toMatch(/not a MySQL command/),
      expect(refused(Buffer.concat([Buffer.from([0xff, 0xff, 0xff, 0]), Buffer.alloc(0xffffff, 3)]))).resolves.toMatch(
        /too long/,
      ),
    ]);
  });
  it('the first message of an answer is seen once, also in pieces', () => {
    const answer = Buffer.concat([Buffer.from([7, 0, 0, 1, 0, 5, 0, 2, 0, 0, 0]), Buffer.from([1, 0, 0, 1, 9])]);
    for (const size of [1, 4, answer.length]) {
      let waiting = 1;
      const seen: string[] = [];
      const t = new AnswerTap(
        () => waiting > 0,
        (b) => {
          waiting--;
          seen.push(b.toString('hex'));
        },
      );
      t.on('data', () => undefined);
      for (let i = 0; i < answer.length; i += size) t.write(answer.subarray(i, i + size));
      expect(seen).toEqual(['00050002000000']);
    }
  });
  it('temporary names fit, say who and when, and only old ones are cleared away', () => {
    const n = temporaryMysqlName("Ann-Marie.O'Neil@example.com", 1_800_000_000);
    expect(n).toMatch(/^dnb_tmp_[0-9a-f]{14}_ann_marie$/);
    expect(temporaryMysqlName('x'.repeat(200)).length).toBeLessThanOrEqual(32);
    expect(isStale(n, 1_800_000_000 + 3600)).toBe(false);
    expect(isStale(n, 1_800_000_000 + 25 * 3600)).toBe(true);
    expect(isStale('dnb_tmp_other', 2e9)).toBe(false);
  });
});

describe.skipIf(!process.env.DNB_TEST_MYSQL).each(IMAGES)('DNB signs in to $name', ({ protocol, image, cli, args }) => {
  let b: TcpBench;
  let appId = '';
  let port = 0;
  const box = `dnb-test-${protocol}-${process.pid}`;
  const password = "ma'nag\\er".padEnd(32, 'x'); // MariaDB: exactly 32
  const how = (pw: string) => {
    const text = `'${pw.replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
    return protocol === 'mariadb'
      ? `IDENTIFIED VIA ed25519 USING PASSWORD(${text})`
      : `IDENTIFIED WITH caching_sha2_password BY ${text}`;
  };
  const settings = { kind: 'mysql', user: 'dnb_manager', role: 'readwrite', database: 'shop', tls: 'require' };
  const root = (sql: string) =>
    execFileSync('docker', ['exec', '-i', box, cli, '-uroot', '-pverify', '-h127.0.0.1', `-P${port}`, '-N', '-B'], {
      input: sql,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  /** The real program, as a person uses it. */
  const program = (p: number, sql: string, extra: string[] = []) =>
    new Promise<{ code: number | null; out: string; err: string }>((done) => {
      const c = spawn('docker', [
        'exec',
        '-i',
        box,
        cli,
        '-h127.0.0.1',
        `-P${p}`,
        '-uanyone',
        ...(cli === 'mariadb' ? ['--skip-ssl'] : []),
        '-N',
        '-B',
        ...extra,
      ]);
      let out = '';
      let err = '';
      c.stdout.on('data', (d) => {
        out += d;
      });
      c.stderr.on('data', (d) => {
        err += d;
      });
      c.on('close', (code) => done({ code, out: out.trim(), err }));
      c.stdin.end(sql);
    });
  const temporary = () => root(`SELECT User FROM mysql.user WHERE User LIKE 'dnb\\_tmp\\_%'`);
  const last = async () => (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items[0];
  const ended = async () => {
    await expect.poll(async () => (await last())?.ended_at, { timeout: 8000 }).toBeTruthy();
    return (await b.admin.get(`/api/recordings/${(await last()).id}`)).body as {
      recording: { login: string; end_reason: string };
      events: { k: string; sql?: string; tag?: string; message?: string }[];
    };
  };

  beforeAll(async () => {
    port = await freePort();
    execFileSync(
      'docker',
      [
        'run',
        '-d',
        '--rm',
        '--name',
        box,
        '--network',
        'host',
        '--tmpfs',
        '/var/lib/mysql',
        '-e',
        'MYSQL_ROOT_PASSWORD=verify',
        '-e',
        'MARIADB_ROOT_PASSWORD=verify',
        image,
        `--port=${port}`,
        '--bind-address=127.0.0.1',
        ...args,
      ],
      { stdio: 'pipe' },
    );
    const until = Date.now() + 90_000;
    while (
      spawnSync('docker', ['exec', box, cli, '-uroot', '-pverify', '-h127.0.0.1', `-P${port}`, '-e', 'SELECT 1'], {
        stdio: 'pipe',
      }).status !== 0
    ) {
      if (Date.now() > until) throw new Error('the database did not start');
      await new Promise((r) => setTimeout(r, 500));
    }
    if (protocol === 'mariadb') root(`INSTALL SONAME 'auth_ed25519'`); // as the guide says
    root(`CREATE DATABASE shop; CREATE TABLE shop.notes (t text, n int); CREATE DATABASE secret; CREATE TABLE secret.s (i int);
      CREATE ROLE readwrite; GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO readwrite;
      CREATE USER dnb_manager@'%' ${how(password)}; GRANT CREATE USER ON *.* TO dnb_manager@'%'; GRANT SELECT (User, Host) ON mysql.user TO dnb_manager@'%'; GRANT readwrite TO dnb_manager@'%' WITH ADMIN OPTION;`);
    b = await tcpBench();
    appId = await b.addApp({ alias: 'db', appType: 'database', port, protocol });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password });
    if (r.status !== 200) throw new Error(r.text);
  }, 120_000);
  afterAll(async () => {
    await b?.close();
    spawnSync('docker', ['stop', '-t', '1', box], { stdio: 'pipe' });
  }, 30_000);

  it('the test button, with TLS and without; a wrong password is said', async () => {
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toEqual({
      ok: true,
      message: 'DNB can create and remove temporary users.',
    });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, tls: 'off', password });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({ ok: true });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password: 'wrong'.repeat(7).slice(0, 32) });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({
      ok: false,
      message: expect.stringContaining('denied'),
    });
    expect((await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, role: "a'b", password })).status).toBe(400);
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password });
    expect(temporary()).toBe('');
  }, 30_000);

  it('an account with the old way (SHA-1) is refused with what to do; users of DNB never get it', async () => {
    root(`CREATE USER dnb_old@'%' ${protocol === 'mariadb' ? `IDENTIFIED BY '${'o'.repeat(32)}'` : `IDENTIFIED WITH caching_sha2_password BY '${'o'.repeat(32)}'`};
      GRANT CREATE USER ON *.* TO dnb_old@'%'; GRANT readwrite TO dnb_old@'%' WITH ADMIN OPTION;`);
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, user: 'dnb_old', password: 'o'.repeat(32) });
    const t = (await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body;
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password });
    root(`DROP USER dnb_old@'%'`);
    if (protocol === 'mysql')
      expect(t).toMatchObject({ ok: true }); // MySQL 8.4 has the old way switched off itself
    else
      expect(t).toMatchObject({ ok: false, message: expect.stringMatching(/mysql_native_password.*must use ed25519/) });
    const made: string[] = [];
    const users = new MysqlUsers({
      open: async () => connect(port, '127.0.0.1'),
      host: '127.0.0.1',
      settings: { ...settings, tls: 'off' } as never,
      password,
    });
    const { user } = await users.create('carol@x.test', async (name) => {
      made.push(root(`SELECT plugin FROM mysql.user WHERE User = '${name}'`));
    });
    await users.remove(user);
    expect(made).toEqual([protocol === 'mariadb' ? 'ed25519' : 'caching_sha2_password']);
  }, 30_000);
  it.runIf(protocol === 'mariadb')(
    'without the plugin: said, with the command that helps',
    async () => {
      root(`UNINSTALL SONAME 'auth_ed25519'`);
      const t = (await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body;
      root(`INSTALL SONAME 'auth_ed25519'`);
      expect(t).toMatchObject({ ok: false, message: expect.stringMatching(/ed25519/) });
      expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({ ok: true });
    },
    30_000,
  );

  it("the real program, with no password: the role's rights and no more, a user of its own that is gone afterwards; statements are recorded", async () => {
    const { port: p, info } = await b.open(appId);
    expect(info.signIn).toMatchObject({ kind: 'mysql', recorded: true });
    expect(howToSignIn(info, 3307)[0]).toContain('mysql -h 127.0.0.1 -P 3307');
    const r = await program(
      p,
      `SELECT USER(), DATABASE(); INSERT INTO notes VALUES ('é', 1), ('b', 2); SELECT COUNT(*) FROM notes; SELECT REPEAT('x', 3000000);`,
    );
    expect(r.err).not.toContain('ERROR');
    const lines = r.out.split('\n');
    expect(lines[0]).toMatch(/^dnb_tmp_[0-9a-f]{14}_alice@\S+\tshop$/);
    expect(lines[1]).toBe('2');
    expect(lines[2]!.length).toBe(3_000_000);
    await expect.poll(temporary, { timeout: 8000 }).toBe('');
    const { recording, events } = await ended();
    expect(recording.login).toBe('shop');
    expect(JSON.stringify(events)).toContain("INSERT INTO notes VALUES ('é', 1), ('b', 2)");
    expect(events).toContainEqual(expect.objectContaining({ k: 'done', tag: 'OK, 2 rows changed' }));
    const no = await program(p, 'SELECT * FROM secret.s;');
    expect(no.code).toBe(1);
    expect(no.err).toMatch(/denied/);
    expect((await ended()).events).toContainEqual(
      expect.objectContaining({ k: 'error', message: expect.stringContaining('denied') }),
    );
    expect((await program(p, 'SELECT 1;', ['nope'])).err).toMatch(/ERROR 10(44|49)/);
    expect((await program(p, 'SELECT 5;', ['-panything'])).out).toBe('5');
    // Many rows, and prepared statements in SQL.
    const many = await program(
      p,
      `SET SESSION ${protocol === 'mysql' ? 'cte_max_recursion_depth' : 'max_recursive_iterations'} = 100000; WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 20000) SELECT i FROM c; PREPARE s FROM 'SELECT ? + 1'; SET @a = 41; EXECUTE s USING @a;`,
    );
    expect(many.out.split('\n').length).toBe(20_001);
    expect(many.out.endsWith('\n42')).toBe(true);
  }, 60_000);

  it('access that ends stops the running statement; nobody can sign in with the temporary user', async () => {
    const o = await b.open(appId);
    const slow = program(o.port, 'SELECT SLEEP(60);');
    await expect
      .poll(() => root(`SELECT COUNT(*) FROM information_schema.processlist WHERE INFO LIKE 'SELECT SLEEP%'`), {
        timeout: 8000,
      })
      .toBe('1');
    const user = temporary();
    expect(user).toMatch(/^dnb_tmp_/);
    if (protocol === 'mysql') expect(root(`SELECT account_locked FROM mysql.user WHERE User = '${user}'`)).toBe('Y');
    await b.admin.post(`/api/sessions/${o.sessionId}/terminate`, { reason: 'test' });
    expect((await slow).code).not.toBe(0);
    await expect
      .poll(() => root(`SELECT COUNT(*) FROM information_schema.processlist WHERE INFO LIKE 'SELECT SLEEP%'`), {
        timeout: 8000,
      })
      .toBe('0');
    await expect.poll(temporary, { timeout: 8000 }).toBe('');
  }, 40_000);

  it('a SQL page in the browser: several results, errors, a limit, stopping a statement; and Ctrl-C from another connection', async () => {
    const t = await browserTicket(b, appId);
    const p = openPage(b, t.c, { ticket: t.ticket, database: 'shop' });
    await p.until((x) => x.said.some((m) => m.t === 'ready'));
    const ask = async (sql: string) => {
      const n = p.said.length;
      p.say({ t: 'query', sql });
      await p.until((x) => x.said.length > n, 20_000);
      return p.said.at(-1)!;
    };
    expect(
      await ask(`SELECT 1 AS n, NULL AS nothing; INSERT INTO notes VALUES ('c', 3); SELECT t FROM notes WHERE false`),
    ).toEqual({
      t: 'done',
      results: [
        { command: 'Result', count: 1, columns: ['n', 'nothing'], rows: [['1', null]], more: false },
        { command: 'OK', count: 1, columns: [], rows: [], more: false },
        { command: 'Result', count: 0, columns: ['t'], rows: [], more: false },
      ],
    });
    expect(await ask('SELECT nope')).toMatchObject({ t: 'error', message: expect.stringContaining('nope') });
    const stop = async () => {
      const n = p.said.length;
      p.say({ t: 'query', sql: 'SELECT SLEEP(50)' });
      await new Promise((r) => setTimeout(r, 500));
      return n;
    };
    const n = await stop();
    p.say({ t: 'cancel' });
    await p.until((x) => x.said.length > n, 8000);
    expect((await ask('SELECT 7 AS s')).results[0].rows).toEqual([['7']]);
    p.close();
    await expect.poll(temporary, { timeout: 8000 }).toBe('');
    const q = await browserTicket(b, appId);
    const bad = openPage(b, q.c, { ticket: q.ticket, database: 'nope' });
    await bad.until((x) => x.closed);
    expect(bad.said.at(-1)!.reason).toMatch(/nope/);
    // Another connection of the same person says KILL QUERY with the number the program was told; nobody else's number works.
    const o = await b.open(appId);
    const other = await b.open(appId);
    const slow = program(o.port, 'SELECT SLEEP(50); SELECT 8;', ['--force']);
    await expect
      .poll(() => root(`SELECT COUNT(*) FROM information_schema.processlist WHERE INFO LIKE 'SELECT SLEEP%'`), {
        timeout: 8000,
      })
      .toBe('1');
    const real = root(`SELECT ID FROM information_schema.processlist WHERE INFO LIKE 'SELECT SLEEP%'`);
    expect((await program(other.port, `KILL QUERY ${real};`)).err).toMatch(/ERROR/);
    await b.admin.post(`/api/sessions/${o.sessionId}/terminate`, { reason: 'test' });
    await slow;
    const line = () => mysqlSignIn(connect(other.port, '127.0.0.1'), '', { tls: 'off' }, { user: 'x', password: '' });
    const one = await line();
    const sleeping = mysqlRun(one.c, 'SELECT SLEEP(50)').then(
      () => 'done',
      () => 'stopped',
    );
    await new Promise((r) => setTimeout(r, 500));
    const two = await line();
    await mysqlRun(two.c, `KILL QUERY ${one.greeting.thread}`);
    await sleeping;
    expect(await mysqlRun(one.c, 'SELECT 1')).toEqual([{ columns: ['1'], count: 1 }]);
    one.c.destroy();
    two.c.destroy();
    await expect.poll(temporary, { timeout: 10_000 }).toBe('');
  }, 60_000);

  it('somebody has to watch: no user is made before; it can be ended', async () => {
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, watch: true });
    try {
      const p = await b.open(appId);
      const r = program(p.port, 'SELECT 9; SELECT SLEEP(50);', ['--unbuffered']);
      await expect.poll(async () => (await last())?.waiting, { timeout: 8000 }).toBe(true);
      expect(temporary()).toBe('');
      const { id } = await last();
      await b.admin.post(`/api/recordings/${id}/watch`);
      await expect
        .poll(async () => JSON.stringify((await b.admin.get(`/api/recordings/${id}`)).body.events), { timeout: 10_000 })
        .toContain('SLEEP');
      expect((await b.admin.post(`/api/recordings/${id}/stop`)).status).toBe(200);
      expect((await r).code).not.toBe(0);
      await expect.poll(temporary, { timeout: 8000 }).toBe('');
    } finally {
      await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, watch: false });
    }
  }, 40_000);
});
