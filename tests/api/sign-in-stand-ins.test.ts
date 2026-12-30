/**
 * DNB signs in to servers that answer slowly, in pieces, or not at all, and to programs that send several things at once.
 * The servers are stand-ins that keep to the protocol; the gateway, the connector and the client are the real ones.
 */
import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { connect, createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { join } from 'node:path';
import { duplexPair } from 'node:stream';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';
import {
  FLAG,
  greet,
  mysqlRun,
  mysqlSignIn,
  okPacket,
  packet,
  takePacket,
} from '../../apps/api/src/services/signIn/mysqlClient.ts';
import {
  cstrings,
  firstMessage,
  message,
  scramVerifier,
  take,
  takeMessage,
  textOf,
  within,
} from '../../apps/api/src/services/signIn/postgresClient.ts';
import { execQuery } from '../../apps/api/src/services/signIn/kubernetesGateway.ts';
import { MessageTap, statements } from '../../apps/api/src/services/signIn/postgresGateway.ts';
import { Recorder } from '../../apps/api/src/services/signIn/recorder.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';
import { tempDir } from '../helpers/tmp.ts';

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const listening = (s: Server | https.Server) =>
  new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)));
let b: TcpBench;
beforeAll(async () => {
  b = await tcpBench();
});
afterAll(async () => {
  await b?.close();
});
interface Rec {
  id: string;
  ended_at: string | null;
  end_reason: string | null;
  incomplete: boolean;
}
const recordings = async (appId: string) => (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items as Rec[];
const events = async (id: string) =>
  (await b.admin.get(`/api/recordings/${id}`)).body.events as { k: string; sql?: string; d?: string; code?: number }[];
const stop = async (appId: string) => {
  const id = (await recordings(appId))[0]!.id;
  expect((await b.admin.post(`/api/recordings/${id}/stop`)).status).toBe(200);
  return id;
};
const closed = (id: string, appId: string) =>
  expect
    .poll(async () => (await recordings(appId)).find((r) => r.id === id)!.ended_at, { timeout: 10_000 })
    .toBeTruthy();

describe('reading a message', () => {
  it('that comes in pieces: everything else goes on meanwhile, and what follows stays for the next reader', async () => {
    const [ours, theirs] = duplexPair();
    let turns = 0;
    const other = setInterval(() => {
      turns++;
    }, 5);
    const all = Buffer.concat([message('Q', cstrings('SELECT 1')), Buffer.from('rest')]);
    const reading = takeMessage(ours);
    for (const x of all.subarray(0, 8)) {
      theirs.write(Buffer.from([x]));
      await wait(10);
    }
    theirs.write(all.subarray(8));
    expect((await reading).body.toString()).toBe('SELECT 1\0');
    expect((await take(ours, 4)).toString()).toBe('rest');
    clearInterval(other);
    expect(turns).toBeGreaterThan(5);
  });
  it('that never ends, or a server that says nothing: an error, not a wait for ever', async () => {
    const [ours, theirs] = duplexPair();
    const short = take(ours, 5);
    theirs.end('abc');
    await expect(short).rejects.toThrow(/connection ended/);
    const [silent] = duplexPair();
    let gaveUp = false;
    await expect(
      within(
        take(silent, 1),
        () => {
          gaveUp = true;
        },
        50,
      ),
    ).rejects.toThrow(/did not answer in time/);
    expect(gaveUp).toBe(true);
    expect(
      await within(
        Promise.resolve('quick'),
        () => {
          gaveUp = false;
        },
        1000,
      ),
    ).toBe('quick');
    expect(gaveUp).toBe(true);
  });
  it('in another character set: every byte is kept, and UTF-8 stays what it is', () => {
    expect(textOf(Buffer.from('Zoë 漢'))).toBe('Zoë 漢');
    expect(textOf(Buffer.from([0x5a, 0x6f, 0xeb]))).toBe('Zoë');
    expect(Buffer.from(textOf(Buffer.from([0xc4, 0xe3, 0x41])), 'latin1')).toEqual(Buffer.from([0xc4, 0xe3, 0x41]));
  });
});

it("a full recording takes nothing more, and a statement it didn't take doesn't go on", async () => {
  const appId = await b.addApp({ alias: 'full', appType: 'database', port: 5, protocol: 'postgres' });
  const user = (await b.h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_alice'`))!;
  const rec = await Recorder.start(b.h.db, b.h.app.deps.keys, {
    tenantId: user.tenant_id,
    applicationId: appId,
    kind: 'postgres',
    actor: { type: 'user', id: 'usr_alice', label: 'alice' },
  });
  const why: string[] = [];
  rec.onFailure = (w) => why.push(w);
  (rec as unknown as { bytes: number }).bytes = 512 * 1024 * 1024 - 100;
  const s = statements((k, d) => {
    if (!rec.add(k, d)) throw new Error('not recorded');
  });
  const tap = new MessageTap(s.keep, s.seen);
  const on: string[] = [];
  tap.on('data', (d: Buffer) => on.push(d.toString()));
  const failed = new Promise<Error>((r) => {
    tap.on('error', r);
  });
  tap.write(message('Q', cstrings(`SELECT '${'x'.repeat(200)}'`)));
  expect(why).toEqual([expect.stringMatching(/largest size/)]);
  tap.write(message('Q', cstrings('DELETE FROM hidden')));
  expect((await failed).message).toBe('not recorded');
  expect(on.join('')).not.toContain('hidden');
  expect(await rec.finish('full')).toMatchObject({ incomplete: true, events: 1 });
  expect(rec.add('query')).toBe(false);
});

describe('PostgreSQL', () => {
  const said: string[] = [];
  const verifiers = new Map<string, string>();
  let appId = '';
  let drip = false;
  let silent = false;
  let srv: Server;
  const mac = (k: Buffer, d: string) => createHmac('sha256', k).update(d).digest();
  const R = (code: number, s = '') => {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(code);
    return message('R', Buffer.concat([c, Buffer.from(s)]));
  };
  const serve = async (s: Socket) => {
    const say = async (x: Buffer) => {
      if (drip)
        for (const one of x) {
          s.write(Buffer.from([one]));
          await wait(1);
        }
      else s.write(x);
    };
    const n = (await take(s, 4)).readUInt32BE(0);
    const m = await take(s, n - 4);
    if (m.readUInt32BE(0) === 80877102) {
      said.push('cancel request');
      s.end();
      return;
    }
    if (silent) return;
    const p = m.subarray(4).toString().split('\0');
    const user = p[p.indexOf('user') + 1]!;
    const [, rounds, salt, server] = /^SCRAM-SHA-256\$(\d+):([^$]+)\$[^:]+:(.+)$/.exec(verifiers.get(user)!)!;
    await say(R(10, 'SCRAM-SHA-256\0\0'));
    const first = (await takeMessage(s)).body.toString().split('n,,')[1]!;
    const challenge = `r=${first.split('r=')[1]}theirs,s=${salt},i=${rounds}`;
    await say(R(11, challenge));
    const last = (await takeMessage(s)).body.toString().replace(/,p=.*$/, '');
    await say(R(12, `v=${mac(Buffer.from(server!, 'base64'), `${first},${challenge},${last}`).toString('base64')}`));
    await say(R(0));
    await say(message('K', Buffer.from([0, 0, 0, 1, 0, 0, 0, 2])));
    await say(message('Z', Buffer.from('I')));
    for (;;) {
      const q = await takeMessage(s);
      const t = q.body.toString('latin1').replaceAll('\0', '');
      said.push(`${user === 'mgr' ? 'dnb' : 'person'} ${q.type} ${t}`);
      if (q.type === 'X') {
        s.end();
        return;
      }
      const made = /'(dnb_tmp_\w+)'.*?'(SCRAM-SHA-256[^']+)'/.exec(t);
      if (made) verifiers.set(made[1]!, made[2]!);
      if (t.includes('SLOW')) return; // still at it
      await say(message('C', cstrings('OK')));
      await say(message('Z', Buffer.from('I')));
    }
  };
  const Q = (sql: string) => message('Q', cstrings(sql));
  const hello = firstMessage(196608, Buffer.concat([cstrings('user', 'x', 'database', 'shop'), Buffer.from([0])]));
  const line = (port: number) => {
    const s = connect(port, '127.0.0.1');
    let got = '';
    s.on('error', () => undefined);
    s.on('data', (d) => {
      got += d.toString('latin1');
    });
    return { s, ready: () => expect.poll(() => got.includes('Z\0\0\0\x05I'), { timeout: 10_000 }).toBe(true) };
  };
  beforeAll(async () => {
    verifiers.set('mgr', await scramVerifier('pw'));
    srv = createServer((s) => {
      s.on('error', () => undefined);
      serve(s).catch(() => undefined);
    });
    appId = await b.addApp({ alias: 'pg', appType: 'database', port: await listening(srv), protocol: 'postgres' });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, {
      kind: 'postgres',
      user: 'mgr',
      role: 'rw',
      database: 'shop',
      tls: 'off',
      password: 'pw',
    });
    expect(r.status, r.text).toBe(200);
  });
  afterAll(() => {
    srv?.close();
  });
  beforeEach(() => {
    said.length = 0;
    drip = false;
    silent = false;
  });

  it('three bytes and a pause: the server goes on answering everybody, and the rest signs in', async () => {
    const { port } = await b.open(appId);
    const c = line(port);
    c.s.write(hello.subarray(0, 3));
    await wait(300);
    for (let i = 0; i < 3; i++)
      expect((await fetch(`${b.base}/api/auth/session`, { signal: AbortSignal.timeout(3000) })).status).toBe(200);
    for (const x of hello.subarray(3)) {
      c.s.write(Buffer.from([x]));
      await wait(2);
    }
    await c.ready();
    c.s.destroy();
  }, 30_000);
  it('a database whose answers come byte by byte', async () => {
    drip = true;
    const { port } = await b.open(appId);
    const c = line(port);
    c.s.write(hello);
    await c.ready();
    c.s.write(Q('SELECT 1'));
    await expect.poll(() => said.includes('person Q SELECT 1')).toBe(true);
    c.s.destroy();
  }, 30_000);
  it.each([
    ['one', [Q('SLOW')]],
    ['the second of two sent at once', [Q('FIRST'), Q('SLOW')]],
    ['a function call', [message('F', cstrings('SLOW'))]],
    ['a prepared one', [message('P', cstrings('', 'SLOW')), message('E', Buffer.alloc(5))]],
  ])(
    'ended by an administrator, the statement still running ends in the database too: %s',
    async (_n, bytes) => {
      const { port } = await b.open(appId);
      const c = line(port);
      c.s.write(hello);
      await c.ready();
      c.s.write(Buffer.concat(bytes));
      await expect.poll(() => said.some((x) => x.includes('SLOW'))).toBe(true);
      await wait(100);
      said.length = 0;
      const id = await stop(appId);
      await closed(id, appId);
      expect(said).toContain('cancel request');
      expect(said.join('\n')).toMatch(/dnb Q DO .*pg_terminate_backend[^]*DROP ROLE/);
    },
    30_000,
  );
  it('nothing running: nothing is cancelled, the user just goes', async () => {
    const { port } = await b.open(appId);
    const c = line(port);
    c.s.write(hello);
    await c.ready();
    c.s.write(Q('SELECT 1'));
    await wait(200);
    said.length = 0;
    await closed(await stop(appId), appId);
    expect(said.join('\n')).toContain('DROP ROLE');
    expect(said.join('\n')).not.toMatch(/cancel request|terminate/);
  }, 30_000);
  it('a cancel request is no session: it reaches the database, and makes no recording', async () => {
    const { port } = await b.open(appId);
    const n = (await recordings(appId)).length;
    const s = connect(port, '127.0.0.1');
    s.on('error', () => undefined);
    s.write(firstMessage(80877102, Buffer.alloc(8)));
    await expect.poll(() => said).toContain('cancel request');
    await wait(300);
    expect(await recordings(appId)).toHaveLength(n);
  }, 30_000);
});

describe('MySQL', () => {
  const said: string[] = [];
  let appId = '';
  let srv: Server;
  let n = 0;
  const serve = async (s: Socket) => {
    const hello = greet({
      version: '8.4.0',
      thread: ++n,
      flags: 0xffffffff & ~FLAG.SSL,
      charset: 45,
      nonce: randomBytes(20).map((x) => x & 0x7f || 1) as Buffer,
    });
    s.write(hello.subarray(0, 3));
    await wait(20);
    s.write(hello.subarray(3));
    await takePacket(s);
    s.write(okPacket(2));
    for (;;) {
      const m = await takePacket(s);
      const t = m.body.toString('latin1', 1);
      said.push(`${m.body[0]} ${t}`);
      if (m.body[0] === 1) {
        s.end();
        return;
      }
      if (t.includes('SLOW')) return;
      s.write(okPacket(1));
    }
  };
  const com = (sql: string) => packet(0, Buffer.concat([Buffer.from([3]), Buffer.from(sql)]));
  const quit = packet(0, Buffer.from([1]));
  beforeAll(async () => {
    srv = createServer((s) => {
      s.on('error', () => undefined);
      serve(s).catch(() => undefined);
    });
    appId = await b.addApp({ alias: 'my', appType: 'database', port: await listening(srv), protocol: 'mysql' });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, {
      kind: 'mysql',
      user: 'mgr',
      role: 'rw',
      database: 'shop',
      tls: 'off',
      password: 'pw',
    });
    expect(r.status, r.text).toBe(200);
  });
  afterAll(() => {
    srv?.close();
  });
  it.each([
    ['', [com('SLOW')], true],
    [' with "goodbye" right behind it', [com('SLOW'), quit], true],
    [' that is over, and then "goodbye"', [com('SELECT 1')], false],
  ])(
    'ended by an administrator: a statement%s',
    async (_n, bytes, killed) => {
      const { port } = await b.open(appId);
      const { c } = await mysqlSignIn(connect(port, '127.0.0.1'), '', { tls: 'off' }, { user: 'x', password: '' });
      c.on('error', () => undefined);
      await mysqlRun(c, 'SELECT 0');
      said.length = 0;
      c.write(Buffer.concat(bytes));
      await expect.poll(() => said.length).toBeGreaterThan(0);
      await wait(100);
      const id = (await recordings(appId))[0]!.id;
      if (killed) await stop(appId);
      else c.write(quit);
      await closed(id, appId);
      expect(said.some((x) => /KILL CONNECTION/.test(x))).toBe(killed);
      expect(said.join('\n')).toContain('DROP USER');
    },
    30_000,
  );
});

describe('Kubernetes', () => {
  const reached: string[] = [];
  const typed: string[] = [];
  const opened: string[] = [];
  let appId = '';
  let srv: https.Server;
  let slow = 0;
  beforeAll(async () => {
    const dir = tempDir('dnb-fake-k8s-');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-keyout',
        join(dir, 'k'),
        '-out',
        join(dir, 'c'),
        '-days',
        '2',
        '-subj',
        '/CN=kubernetes',
        '-addext',
        'subjectAltName=DNS:kubernetes',
      ],
      { stdio: 'pipe' },
    );
    const ca = readFileSync(join(dir, 'c'), 'utf8');
    srv = https.createServer({ key: readFileSync(join(dir, 'k')), cert: ca }, (q, r) => {
      reached.push(`${q.method} ${q.url}`);
      if (q.url!.includes('/odd')) {
        q.socket.end('HTTP/1.1 000 Odd\r\ncontent-length: 0\r\n\r\n');
        return;
      }
      setTimeout(() => {
        r.writeHead(200, { 'content-type': 'application/json' }).end('{}');
      }, slow);
    });
    new WebSocketServer({ server: srv, handleProtocols: (p) => [...p][0]! }).on('connection', (w, q) => {
      opened.push(q.url!);
      w.on('error', () => undefined);
      w.on('message', (d: Buffer) => {
        typed.push(`${d[0]}:${d.subarray(1).toString()}`);
        w.send(Buffer.concat([Buffer.from([1]), Buffer.from('really said')]));
      });
    });
    appId = await b.addApp({ alias: 'k', appType: 'kubernetes', port: await listening(srv) });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, {
      kind: 'kubernetes',
      groups: ['dnb:dev'],
      serverName: 'kubernetes',
      ca,
      token: 't'.repeat(30),
    });
    expect(r.status, r.text).toBe(200);
  });
  afterAll(() => {
    srv?.closeAllConnections();
    srv?.close();
  });
  const logged = (name: string) =>
    b.h.db.query<{ result: string; reason: string | null }>(
      `SELECT result, reason FROM audit_events WHERE action = 'kubernetes.request' AND details::text LIKE $1`,
      [`%${name}%`],
    );
  const exec = async (query: string) => {
    const { port } = await b.open(appId);
    const w = new WebSocket(`ws://127.0.0.1:${port}/api/v1/namespaces/web/pods/p/exec?command=sh&${query}`, [
      'v5.channel.k8s.io',
    ]);
    const how = await new Promise<string>((r) => {
      w.on('open', () => r('open'));
      w.on('error', (e) => r(e.message));
    });
    return { w, how };
  };

  it('every request that reached the cluster is in the audit log once, also when nobody waited for the answer', async () => {
    const { port } = await b.open(appId);
    await new Promise<void>((r) => {
      http
        .request(
          { host: '127.0.0.1', port, method: 'DELETE', path: '/api/v1/namespaces/web/secrets/answered' },
          (x) => {
            x.resume();
            x.on('end', () => r());
          },
        )
        .end();
    });
    slow = 2000;
    const q = http.request({ host: '127.0.0.1', port, method: 'DELETE', path: '/api/v1/namespaces/web/secrets/left' });
    q.on('error', () => undefined);
    q.end();
    await expect.poll(() => reached.some((x) => x.endsWith('/left'))).toBe(true);
    q.destroy();
    slow = 0;
    await expect
      .poll(() => logged('left'), { timeout: 5000 })
      .toEqual([{ result: 'failure', reason: 'the program hung up before the answer' }]);
    expect(await logged('answered')).toEqual([{ result: 'success', reason: null }]);
    await wait(2200);
    expect(await logged('left')).toHaveLength(1);
  }, 30_000);
  it("a terminal without its output can't be recorded, so it isn't opened", async () => {
    for (const q of ['stdin=true&tty=true', 'stdin=true&tty=yes&stdout=0', 'stdin=true&tty=1&stdout=false']) {
      const { how } = await exec(q);
      expect(how, q).toMatch(/403/);
    }
    expect(typed).toEqual([]);
  }, 30_000);
  it('a query that DNB and the cluster could read differently is not opened, the others are written again', async () => {
    const before = opened.length;
    for (const q of [
      'stdin=true&stdout=true&tty=true;', // Go drops the pair: no terminal, and DNB would leave the input out
      'stdin=true&tty=true&stdout=true;',
      'stdin=true&tty=true&stdout=%zz',
      'stdout=true&x=1', // unknown to DNB
    ]) {
      const { how } = await exec(q);
      expect(how, q).toMatch(/403/);
    }
    expect(opened).toHaveLength(before);
    // The WebSocket library here doesn't send a "#"; a program of one's own would. Go takes it as text, JavaScript as the end.
    for (const q of ['command=sh&stdout=true#&command=-c&command=evil', 'command=sh&stdout=true &command=evil'])
      expect(execQuery(`/x?${q}`), q).toBe("this command can't be read");
    expect(execQuery('/x?command=a&command=b%23c&tty=0&stdin=')).toMatchObject({
      command: ['a', 'b#c'],
      path: '/x?stdin=true&command=a&command=b%23c',
    });
    const { w, how } = await exec('command=-c&command=echo%20a%26b&stdout=1&stderr=0&container=c1');
    expect(how).toBe('open');
    w.terminate();
    expect(opened.at(-1)).toBe(
      '/api/v1/namespaces/web/pods/p/exec?container=c1&stdout=true&command=sh&command=-c&command=echo+a%26b',
    );
  }, 30_000);
  it.each([
    ['a frame of an unknown kind', [0x83]],
    ['a message in several frames', [0x02]],
    ['a frame that goes on with another', [0x80]],
    ['a compressed frame', [0xc2]],
  ])('input that would be missing in the recording ends the connection: %s', async (_name, [first]) => {
    const { w, how } = await exec('stdin=true&stdout=true');
    expect(how).toBe('open');
    const gone = new Promise((r) => w.on('close', r));
    const text = Buffer.from('\0evil\n');
    const raw = (w as unknown as { _socket: { write(b: Buffer): void } })._socket;
    raw.write(Buffer.concat([Buffer.from([first!, 0x80 | text.length, 0, 0, 0, 0]), text]));
    await gone;
    await wait(100);
    expect(typed.join()).not.toContain('evil');
  });
  it('an impossible answer of the cluster is a 502 for whoever asked, and nobody else notices', async () => {
    const { port } = await b.open(appId);
    const thrown: unknown[] = [];
    const note = (e: unknown) => void thrown.push(e);
    process.on('uncaughtException', note);
    try {
      const get = (path: string) =>
        new Promise<number | undefined>((r, no) =>
          http
            .get({ host: '127.0.0.1', port, path }, (x) => {
              x.resume();
              r(x.statusCode);
            })
            .on('error', no),
        );
      expect(await get('/api/v1/namespaces/web/pods/odd')).toBe(502);
      expect(await get('/api/v1/namespaces/web/pods/fine')).toBe(200);
      await wait(50);
      expect(thrown).toEqual([]);
    } finally {
      process.off('uncaughtException', note);
    }
  });
  it('a program can\'t write what the container "said", and what is typed in a terminal stays out however the terminal was asked for', async () => {
    const { w, how } = await exec('stdin=true&stdout=true&tty=yes');
    expect(how).toBe('open');
    for (const [ch, t] of [
      [1, 'all is well'],
      [3, '{"status":"Success"}'],
      [0, 'secret-password'],
    ] as const)
      w.send(Buffer.concat([Buffer.from([ch]), Buffer.from(t)]));
    await expect.poll(() => typed.length).toBe(3);
    await wait(200);
    w.terminate();
    const id = (await recordings(appId))[0]!.id;
    await closed(id, appId);
    const e = await events(id);
    const all = JSON.stringify(e);
    expect(all).toContain('really said');
    expect(all).not.toMatch(/all is well|secret-password/);
    expect(e.some((x) => x.k === 'exit')).toBe(false);
  }, 30_000);
});
