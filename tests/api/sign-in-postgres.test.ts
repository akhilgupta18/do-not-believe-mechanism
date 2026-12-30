import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { howToSignIn } from '../../apps/cli/src/client.ts';
import {
  literal,
  PostgresAdmin,
  postgresSignIn,
  scramVerifier,
} from '../../apps/api/src/services/signIn/postgresClient.ts';
import { MessageTap, statements, temporaryName } from '../../apps/api/src/services/signIn/postgresGateway.ts';
import { connect } from 'node:net';
import { browserTicket, openPage } from '../helpers/browserConsole.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';

/** DNB signs in to a real PostgreSQL with a user made for the connection. Needs a server: DNB_TEST_PG_URL. */
const SERVER = process.env.DNB_TEST_PG_URL;
const tag = Math.random().toString(36).slice(2, 8);
const manager = `dnbt_manager_${tag}`;
const role = `dnbt_team_${tag}`;
const database = `dnbt_${tag}`;
const password = `p'w\\${tag}`;
const url = new URL(SERVER ?? 'postgres://postgres@127.0.0.1:5432/postgres');

describe('PostgreSQL messages', () => {
  it('statements are seen however the bytes are cut, and the bytes stay the same', async () => {
    const m = (t: string, b: string) => {
      const x = Buffer.from(b);
      const h = Buffer.alloc(5);
      h.write(t);
      h.writeUInt32BE(x.length + 4, 1);
      return Buffer.concat([h, x]);
    };
    const all = Buffer.concat([
      m('Q', 'SELECT 1\0'),
      m('P', 's1\0SELECT $1\0\0\0'),
      m('B', 'p\0s1\0\0\0'),
      m('d', 'x'.repeat(5000)),
      m('C', 'Ss1\0'),
      m('B', '\0s1\0'),
      m('S', ''),
      m('F', '\0\0\0\x07rest'),
      m('X', ''),
    ]);
    for (const step of [1, 3, 7, 4096, all.length]) {
      const got: unknown[] = [];
      const s = statements((k, d) => got.push([k, d.name, d.sql]));
      const tap = new MessageTap(s.keep, s.seen);
      const out: Buffer[] = [];
      tap.on('data', (d) => out.push(d));
      for (let i = 0; i < all.length; i += step) tap.write(all.subarray(i, i + step));
      await new Promise<void>((r) => {
        tap.end(() => r());
      });
      expect(Buffer.concat(out).equals(all)).toBe(true);
      expect(got).toEqual([
        ['query', undefined, 'SELECT 1'],
        ['prepare', 's1', 'SELECT $1'],
        ['run', 's1', undefined],
        ['run', 's1', undefined],
        ['query', undefined, '(function call, object 7)'],
      ]);
    }
  });
  it('names that hide what runs are refused, and a second statement under a name does not replace the first', () => {
    const got: unknown[] = [];
    const s = statements((k, d) => got.push(d.sql ?? k));
    s.seen('P', Buffer.from('s\0DROP TABLE a\0'), 0);
    s.seen('P', Buffer.from('s\0SELECT 1\0'), 0);
    s.seen('B', Buffer.from('\0s\0'), 0);
    expect(got).toEqual(['DROP TABLE a', 'SELECT 1', 'run']);
    expect(() => s.seen('B', Buffer.from('p'.repeat(70_000)), 70_000)).toThrow(/too long/);
    expect(() => s.seen('Q', Buffer.from('x'), 17 * 1024 * 1024)).toThrow(/too long/);
  });
  it('names and values are quoted, and a temporary name says who it is for', () => {
    expect(literal("a'b")).toBe("'a''b'");
    expect(literal("a\\'b")).toBe(" E'a\\\\''b'");
    expect(() => literal('a\0')).toThrow(/zero byte/);
    expect(temporaryName("Ann-Marie.O'Neil@example.com")).toMatch(/^dnb_tmp_[0-9a-f]{12}_ann_marie_o_neil$/);
    expect(temporaryName('x'.repeat(200)).length).toBeLessThan(64);
  });
});

describe.skipIf(!SERVER)('DNB signs in to PostgreSQL', () => {
  let b: TcpBench;
  let appId = '';
  let root: pg.Client;
  const settings = { kind: 'postgres', user: manager, role, database, tls: 'off' };
  const program = async (port: number, extra: pg.ClientConfig = {}) => {
    const c = new pg.Client({ host: '127.0.0.1', port, user: 'anyone', database, ...extra });
    c.on('error', () => undefined);
    await c.connect();
    return c;
  };
  const temporary = async () =>
    (
      await root.query(
        `SELECT rolname FROM pg_roles WHERE rolname LIKE 'dnb\\_tmp\\_%' AND pg_has_role(rolname, $1, 'member')`,
        [role],
      )
    ).rows.map((r) => r.rolname as string);
  const last = async () => (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items[0];
  const ended = async () => {
    await expect.poll(async () => (await last())?.ended_at, { timeout: 8000 }).toBeTruthy();
    return (await b.admin.get(`/api/recordings/${(await last()).id}`)).body as {
      recording: { login: string; end_reason: string };
      events: { k: string; sql?: string; tag?: string; message?: string }[];
    };
  };

  beforeAll(async () => {
    root = new pg.Client({ connectionString: SERVER });
    await root.connect();
    await root.query(`CREATE ROLE ${role}`);
    await root.query(`CREATE ROLE ${manager} LOGIN CREATEROLE PASSWORD ${literal(await scramVerifier(password))}`);
    await root.query(`GRANT ${role} TO ${manager} WITH ADMIN OPTION`);
    await root.query(`CREATE DATABASE ${database}`);
    const c = new pg.Client({ connectionString: Object.assign(new URL(url), { pathname: `/${database}` }).toString() });
    await c.connect();
    await c.query(
      `CREATE TABLE notes (t text); GRANT ALL ON notes TO ${role}; GRANT CREATE, USAGE ON SCHEMA public TO ${role}`,
    );
    await c.end();
    b = await tcpBench();
    appId = await b.addApp({ alias: 'db', appType: 'database', port: Number(url.port || 5432), protocol: 'postgres' });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password });
    if (r.status !== 200) throw new Error(r.text);
  });
  afterAll(async () => {
    await b?.close();
    await root.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
    for (const u of [...(await temporary()), manager, role]) await root.query(`DROP ROLE IF EXISTS ${u}`);
    await root.end();
  });

  it('a program with no password works as the team role, with a user of its own that is gone afterwards; statements are recorded', async () => {
    const { port, info } = await b.open(appId);
    expect(info.signIn).toEqual({ kind: 'postgres', recorded: true, watched: false });
    expect(howToSignIn(info, 5433)[0]).toContain('psql -h 127.0.0.1 -p 5433');
    const c = await program(port, { application_name: 'my-tool' });
    const who = (
      await c.query(`SELECT session_user::text AS s, current_user::text AS c, current_setting('application_name') AS a`)
    ).rows[0];
    expect(who).toEqual({ s: expect.stringMatching(/^dnb_tmp_[0-9a-f]{12}_alice$/), c: role, a: 'my-tool' });
    expect(await temporary()).toEqual([who.s]);
    const r = (
      await root.query(
        `SELECT rolvaliduntil < now() + interval '6 minutes' AS soon, rolconnlimit AS n, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls AS more FROM pg_roles WHERE rolname = $1`,
        [who.s],
      )
    ).rows[0];
    expect(r).toEqual({ soon: true, n: 1, more: false });
    await c.query(`INSERT INTO notes VALUES ($1)`, ['private-value']);
    await expect(c.query('SELECT * FROM nothing_here')).rejects.toThrow(/does not exist/);
    const rows = 20_000;
    expect((await c.query(`SELECT repeat('x', 100) FROM generate_series(1, ${rows})`)).rowCount).toBe(rows);
    await c.end();
    await expect.poll(temporary, { timeout: 8000 }).toEqual([]);
    const { recording, events } = await ended();
    expect(recording.login).toBe(database);
    expect(events).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ k: 'prepare', sql: 'INSERT INTO notes VALUES ($1)' }),
        expect.objectContaining({ k: 'done', tag: 'INSERT 0 1' }),
        expect.objectContaining({ k: 'error', message: expect.stringContaining('nothing_here') }),
      ]),
    );
    expect(JSON.stringify(events)).not.toContain('private-value');
  });

  it('what they create belongs to the team, also what they made under their own name; then the user can go', async () => {
    const c = await program((await b.open(appId)).port);
    await c.query('CREATE TABLE of_team (i int)');
    await c.query('SET ROLE NONE');
    await c.query('CREATE TABLE of_user (i int)');
    await c.end();
    await expect.poll(temporary, { timeout: 8000 }).toEqual([]);
    const d = await program((await b.open(appId)).port);
    expect(
      (await d.query(`SELECT tablename, tableowner FROM pg_tables WHERE tablename LIKE 'of\\_%' ORDER BY 1`)).rows,
    ).toEqual([
      { tablename: 'of_team', tableowner: role },
      { tablename: 'of_user', tableowner: role },
    ]);
    await d.end();
  });

  it('access that ends stops the running statement and removes the user; a person can cancel their own', async () => {
    const o = await b.open(appId);
    const c = await program(o.port);
    const pid = (await c.query('SELECT pg_backend_pid() AS p')).rows[0].p as number;
    const slow = c.query('SELECT pg_sleep(20)').then(
      () => 'done',
      (e: Error) => e.message,
    );
    await new Promise((r) => setTimeout(r, 300));
    const canceller = new pg.Client({ host: '127.0.0.1', port: o.port }) as unknown as {
      cancel: (c: pg.Client, q: unknown) => void;
    } & pg.Client;
    canceller.on('error', () => undefined);
    canceller.cancel(
      c,
      (c as unknown as { activeQuery?: unknown; _activeQuery?: unknown })._activeQuery ??
        (c as unknown as { activeQuery: unknown }).activeQuery,
    );
    expect(await slow).toMatch(/canceling statement/);
    const again = c.query('SELECT pg_sleep(20)').then(
      () => 'done',
      () => 'ended',
    );
    await new Promise((r) => setTimeout(r, 300));
    await b.admin.post(`/api/sessions/${o.sessionId}/terminate`, { reason: 'test' });
    expect(await again).toBe('ended');
    await expect
      .poll(
        async () =>
          (await root.query(`SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND state = 'active'`, [pid])).rowCount,
        { timeout: 5000 },
      )
      .toBe(0);
    await expect.poll(temporary, { timeout: 8000 }).toEqual([]);
  });

  it("refusals are said in the program's own words: a database that is not there, replication, a wrong management password", async () => {
    const { port } = await b.open(appId);
    await expect(program(port, { database: 'nope' })).rejects.toThrow(/"nope" does not exist/);
    await expect(program(port, { replication: 'database' } as pg.ClientConfig)).rejects.toThrow(
      /replication is not available/,
    );
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({ ok: true });
    expect((await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, user: 'someone_else' })).text).toContain(
      'Enter the password',
    );
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, tls: 'require' });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body.message).toContain('offers no TLS');
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, role: 'no_such_role', password });
    await expect(program((await b.open(appId)).port)).rejects.toThrow(/Tell your administrator/);
    await expect
      .poll(
        async () =>
          (await b.h.db.one<{ reason: string }>(
            `SELECT reason FROM audit_events WHERE action = 'app.sign_in_failed' ORDER BY seq DESC LIMIT 1`,
          ))!.reason,
      )
      .toContain('no_such_role');
    expect(JSON.stringify((await b.admin.get(`/api/apps/${appId}/sign-in`)).body)).not.toContain(
      JSON.stringify(password).slice(1, -1),
    );
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, password });
  });

  it('a SQL page in the browser: results as text, errors, a limit on rows, cancelling, and the same recording', async () => {
    const t = await browserTicket(b, appId);
    expect(t.body.launch.signIn).toMatchObject({ kind: 'postgres', database });
    const p = openPage(b, t.c, { ticket: t.ticket, database });
    await p.until((x) => x.said.some((m) => m.t === 'ready'));
    const ask = async (sql: string) => {
      const n = p.said.length;
      p.say({ t: 'query', sql });
      await p.until((x) => x.said.length > n, 20_000);
      return p.said.at(-1)!;
    };
    expect(
      await ask(
        `SELECT 1 AS n, NULL AS nothing, 12345678901234567890::numeric AS big, '2026-01-02'::date AS d; SELECT 2 AS two WHERE false; CREATE TEMP TABLE x (i int)`,
      ),
    ).toEqual({
      t: 'done',
      results: [
        {
          command: 'SELECT',
          count: 1,
          columns: ['n', 'nothing', 'big', 'd'],
          rows: [['1', null, '12345678901234567890', '2026-01-02']],
          more: false,
        },
        { command: 'SELECT', count: 0, columns: ['two'], rows: [], more: false },
        { command: 'CREATE', count: null, columns: [], rows: [], more: false },
      ],
    });
    expect(await ask('SELECT nope')).toMatchObject({
      t: 'error',
      message: expect.stringContaining('nope'),
      position: 8,
    });
    const many = (await ask(`SELECT i, repeat('x', 20000) FROM generate_series(1, 5000) i`)).results[0];
    expect(many).toMatchObject({ count: 5000, more: true });
    expect(many.rows.length).toBeLessThanOrEqual(1000);
    expect(many.rows[0][1].length).toBe(10_001);
    p.say({ t: 'query', sql: 'SELECT pg_sleep(30)' });
    await new Promise((r) => setTimeout(r, 400));
    expect(await ask('SELECT 1')).toMatchObject({ busy: true });
    const n = p.said.length;
    p.say({ t: 'cancel' });
    await p.until((x) => x.said.length > n);
    expect(p.said.at(-1)!.message).toMatch(/canceling statement/);
    expect((await ask('SELECT 7 AS s')).results[0].rows).toEqual([['7']]);
    p.close();
    await expect.poll(temporary, { timeout: 8000 }).toEqual([]);
    await expect
      .poll(
        async () => {
          const all = (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items as { id: string }[];
          for (const r of all.slice(0, 3))
            if (JSON.stringify((await b.admin.get(`/api/recordings/${r.id}`)).body.events).includes('SELECT 7 AS s'))
              return true;
          return false;
        },
        { timeout: 8000 },
      )
      .toBe(true);
    const bad = await browserTicket(b, appId);
    const q = openPage(b, bad.c, { ticket: bad.ticket, database: 'nope' });
    await q.until((x) => x.closed);
    expect(q.said.at(-1)!.reason).toContain('"nope" does not exist');
  }, 60_000);

  it('somebody has to watch: no user is made and nothing runs before; then it works', async () => {
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, watch: true });
    try {
      const connecting = program((await b.open(appId)).port);
      connecting.catch(() => undefined);
      await expect.poll(async () => (await last())?.waiting, { timeout: 8000 }).toBe(true);
      expect(await temporary()).toEqual([]);
      const { id } = await last();
      expect((await b.admin.post(`/api/recordings/${id}/watch`)).status).toBe(200);
      const c = await connecting;
      expect((await c.query('SELECT 1 AS n')).rows).toEqual([{ n: 1 }]);
      expect((await b.admin.post(`/api/recordings/${id}/stop`)).status).toBe(200);
      await expect(c.query('SELECT 1')).rejects.toThrow();
      expect((await ended()).recording.end_reason).toBe('ended by an administrator');
      await expect.poll(temporary, { timeout: 8000 }).toEqual([]);
    } finally {
      await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, watch: false });
    }
  }, 30_000);

  it('users that stayed behind after a crash are removed by the next connection', async () => {
    const stale = temporaryName('gone');
    await root.query(`CREATE ROLE ${stale} LOGIN VALID UNTIL '2026-01-01' IN ROLE ${role}`);
    await root.query(`GRANT ${stale} TO ${manager} WITH ADMIN OPTION`);
    const c = await program((await b.open(appId)).port);
    expect(await temporary()).not.toContain(stale);
    await c.end();
  });

  it.skipIf(!url.password)('SCRAM: the right password only, and a server must prove that it knows it', async () => {
    const raw = () => {
      const s = connect(Number(url.port), url.hostname);
      return s;
    };
    const s = { tls: 'off' as const };
    const a = new PostgresAdmin(await postgresSignIn(raw(), url.hostname, s, { user: manager, password, database }));
    expect(await a.run(`SELECT 'x', NULL`)).toEqual([['x', null]]);
    await expect(a.run('SELEC')).rejects.toThrow(/syntax/);
    a.close();
    await expect(
      postgresSignIn(raw(), url.hostname, s, { user: manager, password: 'wrong', database }),
    ).rejects.toThrow(/password authentication failed/);
  });
});
