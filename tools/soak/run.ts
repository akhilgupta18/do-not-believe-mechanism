/**
 * The long run: two copies of each part of DNB, two connectors and a real PostgreSQL, thousands of people who work, and somebody who
 * kills one of them every few minutes. While it runs, these must hold:
 *
 *  - Nobody ever gets an answer that was meant for somebody else, and every byte of a tunnel comes back in order.
 *  - Somebody who was disabled gets nothing more (after 5 seconds).
 *  - Requests fail only around a fault, and soon work again.
 *  - Memory and database connections don't grow over time, and the audit log is whole at the end.
 *
 *   SOAK_PG=postgres://… SOAK_PG_CONTAINER=<its docker name> npm run soak -- --people 2000 --tunnels 50 --minutes 60 [--fault-every 150] [--quiet]
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { Agent, request } from 'node:http';
import { createServer } from 'node:net';
import { cpus, tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { WebSocket } from 'ws';
import { newConnectSecret } from '../../apps/cli/src/client.ts';
import { createDb } from '../../apps/api/src/db/index.ts';
import { asSystem } from '../../apps/api/src/db/scope.ts';
import { dropDatabase } from '../dropDatabase.ts';
import { createUserSession } from '../../apps/api/src/routes/auth.ts';

const arg = (name: string, or: number) => {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? or : Number(process.argv[i + 1]);
};
const PEOPLE = arg('people', 2000);
const TUNNELS = arg('tunnels', 50);
const MINUTES = arg('minutes', 60);
const FAULT_EVERY = arg('fault-every', 150) * 1000;
const PAUSE = arg('pause', 8) * 1000;
const PG = process.env.SOAK_PG;
const PG_CONTAINER = process.env.SOAK_PG_CONTAINER;
if (!PG) {
  console.error('Set SOAK_PG=postgres://user:password@host:port/postgres (a server of its own: it is restarted)');
  process.exit(2);
}
const TENANT = 'tnt_demo0000000000000000000000000';
const PUBLIC = 'http://localhost:18080';
const CONSOLE = 'localhost:18080';
const CSRF = 'soak-csrf';
const DOMAIN = 'soak.test';
const sleep = (ms: number) =>
  new Promise<void>((r) => {
    setTimeout(r, ms);
  });
const freePort = () =>
  new Promise<number>((done) => {
    const s = createServer().listen(0, '127.0.0.1', () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => {
        done(p);
      });
    });
  });
/** From 0 up to, but not including, 1. */
const chance = () => randomInt(2 ** 40) / 2 ** 40;
const between = (a: number, b: number) => a + chance() * (b - a);

// ---- The database of this run ----------------------------------------------------------------------
const { default: pg } = await import('pg');
const name = `dnb_soak_${Date.now().toString(36)}`;
const server = async (sql: string) => {
  const c = new pg.Client({ connectionString: PG });
  await c.connect();
  try {
    return (await c.query(sql)).rows as Record<string, unknown>[];
  } finally {
    await c.end();
  }
};
await server(`CREATE DATABASE ${name}`);
const url = new URL(PG);
url.pathname = `/${name}`;

// ---- Programs that can be killed and come back -----------------------------------------------------
const dir = mkdtempSync(join(tmpdir(), 'dnb-soak-'));
const HTTP_PORT = await freePort();
const TCP_PORT = await freePort();
const key = randomBytes(32).toString('base64');
interface Program {
  name: string;
  kind: 'api' | 'traffic' | 'connector' | 'apps';
  port: number;
  script: string;
  env: Record<string, string>;
  proc?: ChildProcess;
  up: boolean;
  since: number;
}
// Whatever ends the run, no program of it stays behind.
process.on('exit', () => {
  for (const p of [...programs, apps]) p.proc?.kill('SIGKILL');
});
const programs: Program[] = [];
let ending = false;
const say = (text: string) => {
  console.log(`${new Date().toISOString().slice(11, 19)} ${text}`);
};
const alive = async (p: Program) =>
  p.kind === 'connector' ||
  p.kind === 'apps' ||
  (await ask(p.port, 'GET', '/readyz', { host: CONSOLE }).catch(() => ({ status: 0 }))).status === 200;
async function start(p: Program): Promise<void> {
  const proc = spawn(process.execPath, [p.script], {
    env: { PATH: process.env.PATH, HOME: process.env.HOME, ...p.env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  p.proc = proc;
  p.since = Date.now();
  let ready = p.kind === 'api' || p.kind === 'traffic';
  let last = ''; // those say it at /readyz
  createInterface({ input: proc.stdout }).on('line', (l) => {
    if (/"ready":true/.test(l)) ready = true;
    if (/"level":"(error|fatal)"/.test(l)) seenErrors.set(shorten(l), (seenErrors.get(shorten(l)) ?? 0) + 1);
  });
  createInterface({ input: proc.stderr }).on('line', (l) => {
    last = `${last} ${l.trim()}`.slice(-600);
    seenErrors.set(shorten(l), (seenErrors.get(shorten(l)) ?? 0) + 1);
  });
  proc.on('exit', (code, signal) => {
    p.up = false;
    if (!ending && signal !== 'SIGKILL') {
      problem(`${p.name} ended by itself (${code ?? signal}): ${last.slice(-300)}`);
    }
  });
  for (let i = 0; i < 600 && !ready; i++) {
    await sleep(100);
    if (proc.exitCode !== null) throw new Error(`${p.name} did not start: ${last}`);
  }
  for (let i = 0; i < 600 && !(await alive(p)); i++) {
    await sleep(100);
    if (proc.exitCode !== null) throw new Error(`${p.name} did not start: ${last}`);
  }
  p.up = true;
}
const seenErrors = new Map<string, number>();
const shorten = (l: string) => {
  try {
    const j = JSON.parse(l) as { msg?: string; err?: { message?: string } };
    return `${j.msg ?? ''} ${j.err?.message ?? ''}`.trim().slice(0, 160);
  } catch {
    return l.replace(/\d+/g, '#').slice(0, 160);
  }
};
const problems: string[] = [];
function problem(text: string) {
  if (problems.length < 200) problems.push(text);
  if (problems.length < 20) say(`PROBLEM ${text}`);
}

const settings = (port: number, part: string) => ({
  NODE_ENV: 'development',
  DATABASE_URL: url.href,
  DNB_ENCRYPTION_KEY: key,
  PUBLIC_URL: PUBLIC,
  WEB_ORIGIN: PUBLIC,
  HOST: '127.0.0.1',
  PORT: String(port),
  DNB_INTERNAL_URL: `http://127.0.0.1:${port}`,
  DNB_PART: part,
  LOG_LEVEL: 'error',
  DNB_DEMO_MODE: 'true',
  DNB_RATE_LIMIT_PER_MINUTE: '100000000',
  DNB_SESSION_RATE_PER_MINUTE: '100000',
  DNB_APP_SESSION_RATE_PER_MINUTE: '100000',
  DATABASE_POOL_MAX: '10',
});
const HERE = import.meta.dirname;
const API = join(HERE, '../../apps/api/src/server.ts');
for (const [kind, n] of [
  ['api', 1],
  ['api', 2],
  ['traffic', 1],
  ['traffic', 2],
] as const) {
  const port = await freePort();
  programs.push({ name: `${kind}-${n}`, kind, port, script: API, env: settings(port, kind), up: false, since: 0 });
}
const apps: Program = {
  name: 'apps',
  kind: 'apps',
  port: 0,
  script: join(HERE, 'world.ts'),
  env: { SOAK_ROLE: 'apps', SOAK_HTTP: String(HTTP_PORT), SOAK_TCP: String(TCP_PORT) },
  up: false,
  since: 0,
};

// ---- Requests, sent as a load balancer does: to a copy that is up, and to the other one if it can't be reached ----
interface Answer {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
  bytes: number;
}
const agents = new Map<number, Agent>();
const agentOf = (port: number) => {
  if (!agents.has(port)) agents.set(port, new Agent({ keepAlive: true, maxSockets: 400, scheduling: 'lifo' }));
  return agents.get(port)!;
};
function ask(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string | Buffer,
): Promise<Answer> {
  return new Promise((done, fail) => {
    const r = request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        agent: agentOf(port),
        headers: { ...headers, ...(body === undefined ? {} : { 'content-length': String(Buffer.byteLength(body)) }) },
      },
      (res) => {
        let bytes = 0;
        const parts: Buffer[] = [];
        res.on('data', (d: Buffer) => {
          if (bytes < 65536) parts.push(d);
          bytes += d.length;
        });
        res.on('end', () => {
          if (res.complete)
            done({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(parts).toString(), bytes });
          else fail(new Error('cut off'));
        });
        res.on('error', fail);
      },
    );
    r.on('error', fail);
    r.setTimeout(30_000, () => r.destroy(new Error('no answer in 30 s')));
    r.end(body);
  });
}
let turn = 0;
async function send(
  kind: 'api' | 'traffic',
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string | Buffer,
): Promise<Answer> {
  const all = programs.filter((p) => p.kind === kind);
  const up = all.filter((p) => p.up);
  const list = up.length ? up : all;
  let error: unknown;
  for (let i = 0; i < 2; i++) {
    const p = list[turn++ % list.length]!;
    try {
      return await ask(p.port, method, path, headers, body);
    } catch (e) {
      error = e;
      if ((e as NodeJS.ErrnoException).code !== 'ECONNREFUSED') throw e;
    }
  }
  throw error;
}
const cookie = (a: Answer, n: string) =>
  ([] as string[])
    .concat(a.headers['set-cookie'] ?? [])
    .map((c) => c.split(';')[0]!)
    .find((c) => c.startsWith(`${n}=`));

// ---- What is counted -------------------------------------------------------------------------------
const count = { ok: 0, failed: 0, opened: 0, bytes: 0, tunnelBytes: 0 };
let times: number[] = [];
const failedAs = new Map<string, number>();
const failures: number[] = [];
const faults: { at: number; what: string; until?: number }[] = [];
const nearFault = (at: number) => faults.some((f) => at >= f.at - 1000 && at <= (f.until ?? Date.now()) + 20_000);
const strays = new Map<string, number>();
function failed(what: string) {
  const now = Date.now();
  count.failed++;
  failures.push(now);
  failedAs.set(what, (failedAs.get(what) ?? 0) + 1);
  if (!nearFault(now)) strays.set(what, (strays.get(what) ?? 0) + 1);
}

// ---- Everything starts ------------------------------------------------------------------------------
say(
  `${PEOPLE} people, ${TUNNELS} tunnels, ${MINUTES} minutes, a fault every ${FAULT_EVERY / 1000} s; ${cpus().length} processors for everything together`,
);
await start(apps);
for (const p of programs) await start(p);
const db = await createDb({ url: url.href });
const run = <T>(fn: () => Promise<T>) => asSystem(fn);
const mint = (userId: string) =>
  run(
    async () =>
      (
        await createUserSession(db, {
          tenantId: TENANT,
          userId,
          authStrength: 'mfa',
          state: 'active',
          ip: '127.0.0.1',
          ttlMinutes: 1440,
        })
      ).token,
  );
await run(async () => {
  await db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status) SELECT 'usr_s' || i, $1, 's' || i || '@${DOMAIN}', 'Soak ' || i, 'active' FROM generate_series(1, $2::int) i`,
    [TENANT, PEOPLE],
  );
  await db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT $1, 'usr_s' || i, 'user', 'soak' FROM generate_series(1, $2::int) i`,
    [TENANT, PEOPLE],
  );
});
let admin = await mint('usr_admin');
const asAdmin = () => ({
  host: CONSOLE,
  cookie: `dnb_session=${admin}; dnb_csrf=${CSRF}`,
  'x-csrf-token': CSRF,
  'content-type': 'application/json',
});
const manage = async (method: string, path: string, body?: object) => {
  const a = await send('api', method, path, asAdmin(), body && JSON.stringify(body));
  if (a.status >= 400) throw new Error(`${method} ${path}: ${a.status} ${a.body.slice(0, 300)}`);
  return a.body ? (JSON.parse(a.body) as Record<string, string>) : {};
};
const group = (await manage('POST', '/api/connector-groups', { name: 'Soak' })).id!;
const token = (await manage('POST', `/api/connector-groups/${group}/enrollment-token`, { replicas: 2 })).token!;
const connectorUrl = await (async () => {
  // Connectors come through a door that leads to a traffic part that is up, as they do in front of a real installation.
  const port = await freePort();
  const { connect } = await import('node:net');
  createServer((s) => {
    const t = programs.filter((p) => p.kind === 'traffic' && p.up);
    const p = t[turn++ % t.length];
    if (!p) {
      s.destroy();
      return;
    }
    const o = connect(p.port, '127.0.0.1');
    s.pipe(o).pipe(s);
    for (const x of [s, o]) {
      x.on('error', () => undefined);
      x.on('close', () => {
        s.destroy();
        o.destroy();
      });
    }
  }).listen(port, '127.0.0.1');
  return `http://127.0.0.1:${port}`;
})();
for (const n of [1, 2])
  programs.push({
    name: `connector-${n}`,
    kind: 'connector',
    port: 0,
    script: join(HERE, 'world.ts'),
    env: {
      SOAK_ROLE: 'connector',
      SOAK_URL: connectorUrl,
      SOAK_ENROLL: token,
      SOAK_NAME: `soak-${n}`,
      SOAK_STATE: mkdtempSync(join(dir, 'c')),
    },
    up: false,
    since: 0,
  });
for (const p of programs.filter((x) => x.kind === 'connector')) await start(p);
const publish = async (o: object, alias: string) => {
  const id = (
    await manage('POST', '/api/apps', {
      publicAlias: alias,
      name: `Soak ${alias}`,
      internalHost: '127.0.0.1',
      sensitivity: 'low',
      connectorGroupId: group,
      ...o,
    })
  ).id!;
  await sleep(1500);
  await manage('POST', `/api/apps/${id}/publish`, {});
  return id;
};
const web = await publish({ appType: 'web', protocol: 'http', internalPort: HTTP_PORT }, 'soakweb');
const tcp = await publish({ appType: 'tcp', internalPort: TCP_PORT }, 'soaktcp');
await manage('POST', '/api/policies', {
  name: 'Soak',
  effect: 'allow',
  subjects: { everyone: true },
  targets: { applications: [web, tcp] },
});

// ---- One person ------------------------------------------------------------------------------------
/** Disabled people, and since when: nothing may reach them after that. */
const disabled = new Map<string, number>();
const people: { id: string; email: string; session: string; app?: string }[] = [];
type Person = (typeof people)[number];
const console_ = (p: Person) => ({
  host: CONSOLE,
  cookie: `dnb_session=${p.session}; dnb_csrf=${CSRF}`,
  'x-csrf-token': CSRF,
  'content-type': 'application/json',
});
const APP = 'soakweb.apps.localhost:18080';
async function openApp(p: Person): Promise<void> {
  const acc = await send('api', 'POST', `/api/portal/apps/${web}/access`, console_(p), '{}');
  if (acc.status !== 201) throw new Error(`open: ${acc.status}`);
  const l = new URL((JSON.parse(acc.body) as { launch: { url: string } }).launch.url);
  const s = await send('traffic', 'GET', l.pathname + l.search, { host: APP });
  const nonce = cookie(s, 'dnb_launch');
  if (!nonce) throw new Error(`start: ${s.status}`);
  const c = new URL(String(s.headers.location));
  const conf = await send('api', 'GET', c.pathname + c.search, { host: CONSOLE, cookie: `dnb_session=${p.session}` });
  if (conf.status !== 302) throw new Error(`confirm: ${conf.status}`);
  const f = new URL(String(conf.headers.location));
  const fin = await send('traffic', 'GET', f.pathname + f.search, { host: APP, cookie: nonce });
  p.app = cookie(fin, 'dnb_app');
  if (!p.app) throw new Error(`finish: ${fin.status}`);
  count.opened++;
}
const until = Date.now() + MINUTES * 60_000;
const going = () => Date.now() < until && !ending;
async function one(p: Person): Promise<void> {
  const began = performance.now();
  const off = disabled.get(p.id);
  const stillIn = (gets: string) => {
    if (off && Date.now() - off > 5000 + (performance.now() - began))
      problem(`${p.email} was disabled ${Math.round((Date.now() - off) / 1000)} s ago and still gets ${gets}`);
  };
  let what = 'page';
  try {
    if (chance() < 0.08) {
      what = 'portal';
      const a = await send('api', 'GET', '/api/portal/apps', console_(p));
      if (a.status !== 200) throw new Error(String(a.status));
      stillIn('the portal');
    } else {
      if (!p.app) {
        what = 'open';
        await openApp(p);
        what = 'page';
      }
      const x = chance();
      const mark = chance().toString(36).slice(2);
      const size = x < 0.02 ? 5_000_000 : x < 0.2 ? 60_000 : 0;
      const upload = x > 0.95;
      const a = upload
        ? await send(
            'traffic',
            'POST',
            `/up/${mark}`,
            { host: APP, cookie: p.app!, 'content-type': 'application/octet-stream', 'sec-fetch-site': 'same-origin' },
            Buffer.alloc(200_000, 'u'),
          )
        : await send('traffic', 'GET', `/p/${mark}?size=${size}`, { host: APP, cookie: p.app! });
      if (a.status !== 200) {
        p.app = undefined;
        throw new Error(String(a.status));
      }
      const said = JSON.parse(a.body.split('\n')[0]!) as { who: string; path?: string; n?: number };
      count.bytes += a.bytes;
      if (said.who !== p.email) problem(`${p.email} got the answer for ${said.who}`);
      if (!upload && !said.path!.includes(mark)) problem(`${p.email} got the answer to another request`);
      if (upload && said.n !== 200_000) problem(`an upload arrived with ${said.n} bytes`);
      if (!upload && a.bytes < size) problem(`${a.bytes} of ${size} bytes, and it looked complete`);
      stillIn('pages');
    }
    count.ok++;
    times.push(performance.now() - began);
  } catch (e) {
    if (off || disabled.has(p.id)) return;
    const m = (e as Error).message;
    failed(`${what} ${m.slice(0, 60)}`);
    if (/(?:^(?:open|page|portal)?:? ?401)|302/.test(m)) p.session = await mint(p.id).catch(() => p.session);
  }
}
async function live(p: Person): Promise<void> {
  await sleep(chance() * PAUSE * 2);
  while (going()) {
    const n = 1 + Math.floor(chance() * 4);
    for (let i = 0; i < n && going(); i++) await one(p);
    await sleep(between(0.3, 1.7) * PAUSE);
  }
}

// ---- One tunnel, as `dnb connect` holds it: what goes in comes back, in order --------------------------
/** The access session is over (WS_CLOSE.ended in routes/tunnel.ts). */
const WS_ENDED = 4410;
/** Tunnels are checked again every 30 seconds. */
const CLOSES_WITHIN = 40_000;
/** MB an hour, after the first minutes: more is a leak, not a cache that fills. */
const MAX_GROWTH = 100;
const lastOff = new Map<string, number>();
async function tunnel(i: number): Promise<void> {
  const p = people[i]!;
  while (going()) {
    try {
      const { verifier, challenge } = newConnectSecret();
      const acc = await send(
        'api',
        'POST',
        `/api/portal/apps/${tcp}/access`,
        console_(p),
        JSON.stringify({ connect: challenge }),
      );
      if (acc.status !== 201) throw new Error(`tunnel: ${acc.status}`);
      const ex = await send(
        'traffic',
        'POST',
        '/api/tunnel/exchange',
        { host: CONSOLE, 'content-type': 'application/json' },
        JSON.stringify({ code: (JSON.parse(acc.body) as { launch: { code: string } }).launch.code, verifier }),
      );
      if (ex.status !== 200) throw new Error(`exchange: ${ex.status}`);
      const t = programs.filter((x) => x.kind === 'traffic' && x.up);
      const to = t[turn++ % t.length];
      if (!to) throw new Error('no traffic part');
      await new Promise<void>((done, fail) => {
        const ws = new WebSocket(`ws://127.0.0.1:${to.port}/api/tunnel/connect`, {
          headers: { authorization: `Bearer ${(JSON.parse(ex.body) as { token: string }).token}`, host: CONSOLE },
        });
        const opened = Date.now();
        let sent = 0;
        let got = 0;
        const timer = setInterval(() => {
          if (!going()) {
            ws.close();
            return;
          }
          // The access ended with the account, also if that came back meanwhile.
          const off = lastOff.get(p.id) ?? 0;
          if (off > opened && Date.now() - off > CLOSES_WITHIN) {
            problem(
              `${p.email} was disabled ${Math.round((Date.now() - off) / 1000)} s ago and the tunnel is still open`,
            );
            ws.close();
            return;
          }
          if (sent - got > 1_000_000 || ws.readyState !== ws.OPEN) return;
          const b = Buffer.alloc(4096);
          for (let k = 0; k < 1024; k++) b.writeUInt32LE((sent / 4 + k) >>> 0, k * 4);
          ws.send(b);
          sent += b.length;
        }, 250);
        let rest = Buffer.alloc(0);
        ws.on('message', (d: Buffer) => {
          rest = Buffer.concat([rest, d]);
          let at = 0;
          for (; at + 4 <= rest.length; at += 4, got += 4)
            if (rest.readUInt32LE(at) !== (got / 4) >>> 0) {
              problem(`a tunnel gave back wrong bytes at ${got}`);
              ws.close();
              break;
            }
          rest = rest.subarray(at);
          count.tunnelBytes += d.length;
        });
        ws.on('error', () => undefined);
        ws.on('close', (code) => {
          clearInterval(timer);
          // It ends with the account, at the next check: by then the account may be back. That is right, and no failure.
          const withAccount = code === WS_ENDED && (lastOff.get(p.id) ?? 0) > opened;
          if (going() && code !== 1000 && !disabled.has(p.id) && !withAccount) failed(`tunnel closed ${code}`);
          if (sent && !got && going()) fail(new Error('tunnel: nothing came back'));
          else done();
        });
      });
    } catch (e) {
      if (going() && !disabled.has(p.id)) failed((e as Error).message.slice(0, 60));
    }
    await sleep(between(500, 3000));
  }
}

// ---- The troublemaker -------------------------------------------------------------------------------
const kill = (kind: Program['kind']) => async () => {
  const up = programs.filter((p) => p.kind === kind && p.up);
  const p = up[Math.floor(chance() * up.length)]!;
  const over = new Promise((r) => {
    p.proc!.once('exit', r);
  });
  p.up = false;
  p.proc!.kill('SIGKILL');
  await over;
  await sleep(between(1000, 8000));
  await start(p);
  return p.name;
};
const docker = (...a: string[]) => {
  // eslint-disable-next-line sonarjs/no-os-command-from-path -- a developer's tool, with the docker of the person who runs it
  const r = spawnSync('docker', a, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(r.stderr);
};
const FAULTS: [string, () => Promise<unknown>][] = [
  ['kill a traffic part', kill('traffic')],
  ['kill an api part', kill('api')],
  ['kill a connector', kill('connector')],
  [
    'both api parts at once',
    async () => {
      const two = programs.filter((p) => p.kind === 'api');
      for (const p of two) {
        p.up = false;
        p.proc!.kill('SIGKILL');
      }
      await sleep(4000);
      for (const p of two) await start(p);
    },
  ],
  ...(PG_CONTAINER
    ? ([
        [
          'restart the database',
          async () => {
            docker('restart', '-t', '5', PG_CONTAINER);
            for (let i = 0; i < 60; i++) {
              try {
                await server('SELECT 1');
                return;
              } catch {
                await sleep(500);
              }
            }
          },
        ],
        [
          'the database hangs for 8 s',
          async () => {
            docker('pause', PG_CONTAINER);
            await sleep(8000);
            docker('unpause', PG_CONTAINER);
          },
        ],
      ] as [string, () => Promise<unknown>][])
    : []),
];
async function trouble(): Promise<void> {
  for (let i = 0; going(); i++) {
    for (const next = Date.now() + FAULT_EVERY; Date.now() < next && going();) await sleep(500);
    if (Date.now() > until - 45_000 || !going()) return;
    const [what, fn] = FAULTS[i % FAULTS.length]!;
    const f: (typeof faults)[number] = { at: Date.now(), what };
    faults.push(f);
    try {
      const who = await fn();
      f.until = Date.now();
      say(`fault: ${what}${who ? ` (${String(who)})` : ''}`);
    } catch (e) {
      f.until = Date.now();
      problem(`the fault "${what}" could not be undone: ${(e as Error).message}`);
    }
  }
}
/** Now and then somebody loses their account, and gets it back. */
async function leaving(): Promise<void> {
  while (going()) {
    await sleep(7000);
    // Every fourth time somebody with an open tunnel.
    const p =
      people[
        chance() < 0.25 ? Math.floor(chance() * TUNNELS) : TUNNELS + Math.floor(chance() * (people.length - TUNNELS))
      ]!;
    if (disabled.has(p.id)) continue;
    try {
      await manage('PATCH', `/api/users/${p.id}`, { status: 'disabled' });
      disabled.set(p.id, Date.now());
      lastOff.set(p.id, Date.now());
      setTimeout(() => {
        void (async () => {
          for (let i = 0; i < 30; i++)
            try {
              await manage('PATCH', `/api/users/${p.id}`, { status: 'active' });
              p.session = await mint(p.id);
              p.app = undefined;
              disabled.delete(p.id);
              return;
            } catch {
              await sleep(2000);
            }
        })();
      }, 25_000);
    } catch (e) {
      if (!nearFault(Date.now())) problem(`disabling somebody failed: ${(e as Error).message.slice(0, 200)}`);
      if (/40[13]/.test((e as Error).message)) admin = await mint('usr_admin').catch(() => admin);
    }
  }
}

// ---- A line each minute -----------------------------------------------------------------------------
const rss = (p: Program) => {
  try {
    return Math.round(Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${p.proc!.pid}/status`, 'utf8'))![1]) / 1024);
  } catch {
    return 0;
  }
};
const pct = (a: number[], q: number) => (a.length ? a[Math.min(a.length - 1, Math.floor(a.length * q))]! : 0);
interface Minute {
  minute: number;
  perSecond: number;
  p50: number;
  p95: number;
  p99: number;
  failed: number;
  memory: Record<string, number>;
  connections: number;
  waiting: number;
}
const minutes: Minute[] = [];
const memory: Record<string, { age: number; mb: number }[]> = {};
async function report(): Promise<void> {
  let last = { ...count };
  let at = Date.now();
  while (going()) {
    await sleep(60_000);
    const now = Date.now();
    const secs = (now - at) / 1000;
    at = now;
    const t = times.sort((a, b) => a - b);
    times = [];
    for (const p of programs)
      (memory[`${p.name}@${p.since}`] ??= []).push({ age: (now - p.since) / 60_000, mb: rss(p) });
    const c = await server(
      `SELECT count(*)::int AS n, count(*) FILTER (WHERE wait_event_type = 'Lock')::int AS w FROM pg_stat_activity WHERE datname = '${name}'`,
    ).catch(() => [{ n: 0, w: 0 }]);
    const m: Minute = {
      minute: minutes.length + 1,
      perSecond: Math.round((count.ok - last.ok) / secs),
      p50: Math.round(pct(t, 0.5)),
      p95: Math.round(pct(t, 0.95)),
      p99: Math.round(pct(t, 0.99)),
      failed: count.failed - last.failed,
      memory: Object.fromEntries(programs.map((p) => [p.name, rss(p)])),
      connections: Number(c[0]!.n),
      waiting: Number(c[0]!.w),
    };
    last = { ...count };
    minutes.push(m);
    say(
      `min ${m.minute}: ${m.perSecond}/s, p50 ${m.p50} p95 ${m.p95} p99 ${m.p99} ms, ${m.failed} failed, ${m.connections} db connections, MB ${Object.values(m.memory).join(' ')}`,
    );
  }
}

// ---- Go, and look back -------------------------------------------------------------------------------
say('people sign in');
for (let i = 1; i <= PEOPLE; i += 50)
  people.push(
    ...(await Promise.all(
      Array.from({ length: Math.min(50, PEOPLE - i + 1) }, async (_x, k) => ({
        id: `usr_s${i + k}`,
        email: `s${i + k}@${DOMAIN}`,
        session: await mint(`usr_s${i + k}`),
      })),
    )),
  );
process.once('SIGINT', () => {
  ending = true;
});
process.once('SIGTERM', () => {
  ending = true;
});
say('go');
await Promise.all([
  ...people.map(live),
  ...Array.from({ length: TUNNELS }, (_x, i) => tunnel(i)),
  trouble(),
  leaving(),
  report(),
]);
say('the end: is the audit log whole?');
let whole: unknown = 'not checked';
for (let i = 0; i < 10; i++)
  try {
    whole = (await manage('GET', '/api/audit/verify')).ok;
    break;
  } catch (e) {
    whole = (e as Error).message;
    admin = await mint('usr_admin').catch(() => admin);
    await sleep(2000);
  }
if (String(whole) !== 'true') problem(`the audit log: ${String(whole)}`);
/** How long until requests worked again: the last failure after a fault, before the next one. */
const back = faults.map((f, i) => {
  const next = faults[i + 1]?.at ?? Infinity;
  const mine = failures.filter((t) => t >= f.at && t < Math.min(next, f.at + 120_000));
  return {
    what: f.what,
    lasted: Math.round(((f.until ?? f.at) - f.at) / 1000),
    failed: mine.length,
    quietAfter: mine.length ? Math.round((mine.at(-1)! - f.at) / 1000) : 0,
  };
});
/** Growth in MB an hour, for programs that ran at least 15 minutes, without their first 5. */
const growth = Object.entries(memory).flatMap(([k, v]) => {
  const x = v.filter((s) => s.age > 5);
  if (x.length < 10) return [];
  const ma = x.reduce((s, y) => s + y.age, 0) / x.length;
  const mb = x.reduce((s, y) => s + y.mb, 0) / x.length;
  const slope = x.reduce((s, y) => s + (y.age - ma) * (y.mb - mb), 0) / x.reduce((s, y) => s + (y.age - ma) ** 2, 0);
  return [
    {
      program: k.split('@')[0],
      minutes: Math.round(x.at(-1)!.age),
      mb: Math.round(x.at(-1)!.mb),
      growsMbPerHour: Math.round(slope * 60),
    },
  ];
});
for (const g of growth)
  if (g.minutes >= 15 && g.growsMbPerHour > MAX_GROWTH)
    problem(`${g.program} grows by ${g.growsMbPerHour} MB an hour (after ${g.minutes} minutes ${g.mb} MB)`);
/** The middle of the first and of the last quarter: single minutes jump, a leak doesn't. */
const middle = (x: number[]) => [...x].sort((a, b) => a - b)[Math.floor(x.length / 2)] ?? 0;
const quarter = Math.floor(minutes.length / 4);
const conns = minutes.map((m) => m.connections);
if (quarter >= 3 && middle(conns.slice(-quarter)) > middle(conns.slice(0, quarter)) * 1.5 + 5)
  problem(`database connections grew from ${middle(conns.slice(0, quarter))} to ${middle(conns.slice(-quarter))}`);
const total = count.ok + count.failed;
const result = {
  people: PEOPLE,
  tunnels: TUNNELS,
  minutes: minutes.length,
  requests: total,
  failed: count.failed,
  failedPercent: +((100 * count.failed) / total).toFixed(3),
  awayFromFaults: Object.fromEntries(strays),
  kinds: Object.fromEntries([...failedAs].sort((a, b) => b[1] - a[1]).slice(0, 15)),
  opened: count.opened,
  gigabytes: +(count.bytes / 1e9).toFixed(1),
  tunnelMegabytes: Math.round(count.tunnelBytes / 1e6),
  p95: pct(
    minutes.map((m) => m.p95).sort((a, b) => a - b),
    0.5,
  ),
  auditLogWhole: whole,
  back,
  growth: growth.length ? growth : 'not measured: this needs a run of more than 15 minutes',
  problems,
  saidByPrograms: Object.fromEntries([...seenErrors].sort((a, b) => b[1] - a[1]).slice(0, 20)),
};
if (process.env.SOAK_OUT) writeFileSync(process.env.SOAK_OUT, `${JSON.stringify({ result, minutes }, null, 1)}\n`);
console.log(JSON.stringify(result, null, 1));
ending = true;
for (const p of [...programs, apps]) p.proc?.kill('SIGTERM');
await sleep(2000);
for (const p of [...programs, apps]) p.proc?.kill('SIGKILL');
await db.close().catch(() => undefined);
await dropDatabase(PG!, name).catch(() => undefined);
rmSync(dir, { recursive: true, force: true });
process.exit(problems.length || strays.size ? 1 : 0);
