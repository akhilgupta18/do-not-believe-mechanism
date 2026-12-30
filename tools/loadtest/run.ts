/**
 * Load-test driver.  npm run loadtest  [-- --quick]
 *
 * Spawns the control plane (tools/loadtest/api.ts) and a real connector + private upstreams
 * (tools/loadtest/connector.ts) as SEPARATE processes, opens the web app through the full bound
 * launch flow over real HTTP, then runs each scenario and records throughput, latency percentiles,
 * errors, and peak RSS / CPU of the API and connector processes.
 *
 * Use a real PostgreSQL for meaningful numbers: DNB_LOADTEST_PG_URL=postgres://user@host:port/postgres
 * (a fresh database is created and dropped). Without it, the API uses in-memory PGlite.
 */
import { newConnectSecret } from '../../apps/cli/src/client.ts';
import { dropDatabase } from '../dropDatabase.ts';
import { spawn, type ChildProcess } from 'node:child_process';
import { Agent, request } from 'node:http';
import { createServer } from 'node:net';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { createInterface } from 'node:readline';
import WebSocket from 'ws';

const QUICK = process.argv.includes('--quick');
const DUR = QUICK ? 4_000 : 15_000;
const OUT = process.env.LT_OUT ?? 'docs/perf';

const freePort = () =>
  new Promise<number>((res) => {
    const s = createServer().listen(0, '127.0.0.1', () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => res(p));
    });
  });

// ---- processes -----------------------------------------------------------------------------------
function child(
  script: string,
  env: Record<string, string>,
): Promise<{ proc: ChildProcess; info: Record<string, unknown> }> {
  const proc = spawn(process.execPath, ['--import', 'tsx', script], {
    env: {
      ...process.env,
      DATABASE_URL: '',
      ...env,
    } /* never the database this shell happens to point at: demo accounts have published passwords */,
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  return new Promise((resolve, reject) => {
    const rl = createInterface({ input: proc.stdout! });
    rl.on('line', (l) => {
      try {
        const j = JSON.parse(l);
        if (j.ready) resolve({ proc, info: j });
      } catch {
        /* log line */
      }
    });
    proc.on('exit', (c) => reject(new Error(`${script} exited with ${c}`)));
  });
}
const rssMb = (pid: number) => {
  try {
    return Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))![1]) / 1024;
  } catch {
    return 0;
  }
};
const cpuTicks = (pid: number) => {
  try {
    const f = readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1]!.split(' ');
    return Number(f[11]) + Number(f[12]);
  } catch {
    return 0;
  }
};

// ---- tiny HTTP client --------------------------------------------------------------------------
interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  bytes: number;
  body: string;
}
function http(
  port: number,
  agent: Agent | undefined,
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: Buffer | string,
  keep = false,
): Promise<Res> {
  return new Promise((resolve, reject) => {
    const r = request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers: { ...headers, ...(body ? { 'content-length': String(Buffer.byteLength(body)) } : {}) },
        agent,
      },
      (res) => {
        let bytes = 0;
        const chunks: Buffer[] = [];
        res.on('data', (d: Buffer) => {
          bytes += d.length;
          if (keep) chunks.push(d);
        });
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            bytes,
            body: keep ? Buffer.concat(chunks).toString() : '',
          }),
        );
        res.on('error', reject);
      },
    );
    r.on('error', reject);
    r.setTimeout(60_000, () => r.destroy(new Error('client timeout')));
    if (body) r.write(body);
    r.end();
  });
}
const cookieOf = (h: Res['headers'], name: string) =>
  ([] as string[])
    .concat(h['set-cookie'] ?? [])
    .map((c) => c.split(';')[0]!)
    .find((c) => c.startsWith(`${name}=`));

// ---- scenario runner -----------------------------------------------------------------------------
interface Result {
  scenario: string;
  concurrency: number;
  seconds: number;
  requests: number;
  errors: number;
  rps: number;
  mbps: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  apiRssMb: number;
  connRssMb: number;
  apiCpuPct: number;
  connCpuPct: number;
  note?: string;
  errorSample?: string;
}
const pct = (a: number[], p: number) => (a.length ? a[Math.min(a.length - 1, Math.floor((p / 100) * a.length))]! : 0);

async function scenario(
  name: string,
  concurrency: number,
  durMs: number,
  one: (agent: Agent, i: number) => Promise<{ ok: boolean; bytes: number; err?: string }>,
  pids: { api: number; conn: number },
  note?: string,
): Promise<Result> {
  const agent = new Agent({ keepAlive: true, maxSockets: concurrency });
  const lat: number[] = [];
  let errors = 0;
  let bytes = 0;
  let errorSample: string | undefined;
  let peakApi = 0,
    peakConn = 0;
  const sampler = setInterval(() => {
    peakApi = Math.max(peakApi, rssMb(pids.api));
    peakConn = Math.max(peakConn, rssMb(pids.conn));
  }, 200);
  const c0 = { api: cpuTicks(pids.api), conn: cpuTicks(pids.conn) };
  const t0 = Date.now();
  const end = t0 + durMs;
  await Promise.all(
    Array.from({ length: concurrency }, async (_, w) => {
      for (let i = 0; Date.now() < end; i++) {
        const s = performance.now();
        try {
          const r = await one(agent, w * 1_000_000 + i);
          bytes += r.bytes;
          if (r.ok) lat.push(performance.now() - s);
          else {
            errors++;
            errorSample ??= r.err;
          }
        } catch (e) {
          errors++;
          errorSample ??= (e as Error).message;
        }
      }
    }),
  );
  const secs = (Date.now() - t0) / 1000;
  clearInterval(sampler);
  agent.destroy();
  const hz = 100; // USER_HZ
  lat.sort((a, b) => a - b);
  const r: Result = {
    scenario: name,
    concurrency,
    seconds: +secs.toFixed(1),
    requests: lat.length + errors,
    errors,
    rps: +(lat.length / secs).toFixed(1),
    mbps: +(bytes / 1048576 / secs).toFixed(1),
    p50: +pct(lat, 50).toFixed(1),
    p95: +pct(lat, 95).toFixed(1),
    p99: +pct(lat, 99).toFixed(1),
    max: +(lat.at(-1) ?? 0).toFixed(1),
    apiRssMb: Math.round(peakApi),
    connRssMb: Math.round(peakConn),
    apiCpuPct: Math.round(((cpuTicks(pids.api) - c0.api) / hz / secs) * 100),
    connCpuPct: Math.round(((cpuTicks(pids.conn) - c0.conn) / hz / secs) * 100),
    ...(note ? { note } : {}),
    ...(errorSample ? { errorSample: errorSample.slice(0, 160) } : {}),
  };
  console.log(
    `${name.padEnd(26)} c=${String(concurrency).padStart(3)} ${String(r.rps).padStart(8)} req/s ${String(r.mbps).padStart(7)} MB/s  p50 ${r.p50}ms p95 ${r.p95}ms p99 ${r.p99}ms  err ${errors}  rss api ${r.apiRssMb}MB conn ${r.connRssMb}MB  cpu api ${r.apiCpuPct}% conn ${r.connCpuPct}%`,
  );
  return r;
}

// ---- main ----------------------------------------------------------------------------------------
const [apiPort, httpPort, tcpPort] = [await freePort(), await freePort(), await freePort()];
let dbUrl = '',
  dropDb = async () => {};
if (process.env.DNB_LOADTEST_PG_URL) {
  const { default: pg } = await import('pg');
  const name = `dnb_load_${Date.now().toString(36)}`;
  const c = new pg.Client({ connectionString: process.env.DNB_LOADTEST_PG_URL });
  await c.connect();
  await c.query(`CREATE DATABASE ${name}`);
  await c.end();
  const u = new URL(process.env.DNB_LOADTEST_PG_URL);
  u.pathname = `/${name}`;
  dbUrl = u.toString();
  dropDb = () => dropDatabase(process.env.DNB_LOADTEST_PG_URL!, name);
}
const ports = { LT_API_PORT: String(apiPort), LT_HTTP_PORT: String(httpPort), LT_TCP_PORT: String(tcpPort) };
/** Whatever ends the test, its programs and its database go with it: also a program that didn't start, and Ctrl-C. */
const started: { proc: { kill: (s: NodeJS.Signals) => unknown } }[] = [];
async function cleanUp() {
  for (const x of started) x.proc.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 500));
  await dropDb();
}
const stop = (e?: unknown) => {
  if (e) console.error(e);
  void cleanUp().finally(() => process.exit(1));
};
process.on('uncaughtException', stop);
process.on('unhandledRejection', stop);
process.once('SIGINT', () => stop());
process.once('SIGTERM', () => stop());
const api = await child('tools/loadtest/api.ts', {
  ...ports,
  NODE_ENV: 'development',
  DNB_RATE_LIMIT_PER_MINUTE: '100000000',
  DNB_PERSON_MBIT: '0',
  DNB_SESSION_RATE_PER_MINUTE: '100000000',
  DNB_APP_SESSION_RATE_PER_MINUTE: '100000000',
  LT_SESSIONS: '50',
  ...(dbUrl ? { DATABASE_URL: dbUrl } : {}),
});
started.push(api);
const info = api.info as { enrollmentToken: string; sessions: string[]; device: string; db: string };
const conn = await child('tools/loadtest/connector.ts', { ...ports, LT_ENROLL: info.enrollmentToken });
started.push(conn);
const pids = { api: api.proc.pid!, conn: conn.proc.pid! };
const consoleHost = `localhost:${apiPort}`;
await new Promise((r) => setTimeout(r, 1500)); // first heartbeat + stream attach

// Open the web app through the bound launch flow for every session (real redirects, real cookies).
const csrf = 'loadtest-csrf';
async function openApp(session: string): Promise<string> {
  const base = {
    host: consoleHost,
    cookie: `dnb_session=${session}; dnb_csrf=${csrf}; dnb_device=${info.device}`,
    'x-csrf-token': csrf,
    'content-type': 'application/json',
  };
  const acc = await http(
    apiPort,
    undefined,
    'POST',
    '/api/portal/apps/app_grafana/access',
    base,
    JSON.stringify({}),
    true,
  );
  if (acc.status !== 201) throw new Error(`access ${acc.status} ${acc.body}`);
  const l = new URL(JSON.parse(acc.body).launch.url);
  const appHost = `${l.hostname}:${apiPort}`;
  const start = await http(apiPort, undefined, 'GET', l.pathname + l.search, { host: appHost });
  const nonce = cookieOf(start.headers, 'dnb_launch')!;
  const confirm = new URL(String(start.headers.location));
  const conf = await http(apiPort, undefined, 'GET', confirm.pathname + confirm.search, {
    host: consoleHost,
    cookie: base.cookie,
  });
  const fin = new URL(String(conf.headers.location));
  const finish = await http(apiPort, undefined, 'GET', fin.pathname + fin.search, { host: appHost, cookie: nonce });
  const app = cookieOf(finish.headers, 'dnb_app');
  if (!app) throw new Error(`launch failed: ${finish.status}`);
  return app;
}
const appCookies: string[] = [];
for (const s of info.sessions) appCookies.push(await openApp(s));
const appHost = `grafana.apps.localhost:${apiPort}`;
const appGet = (path: string, okBytes?: number) => async (agent: Agent, i: number) => {
  const r = await http(apiPort, agent, 'GET', path, { host: appHost, cookie: appCookies[i % appCookies.length]! });
  return {
    ok: r.status === 200 && (okBytes === undefined || r.bytes === okBytes),
    bytes: r.bytes,
    err: `HTTP ${r.status} (${r.bytes} bytes)`,
  };
};

const results: Result[] = [];
console.log(
  `\nDo Not Believe load test · ${cpus().length} vCPU · ${Math.round(totalmem() / 2 ** 30)} GB · db=${info.db} · ${DUR / 1000}s per scenario\n`,
);
results.push(
  await scenario(
    'portal: list apps',
    20,
    DUR,
    async (agent, i) => {
      const r = await http(apiPort, agent, 'GET', '/api/portal/apps', {
        host: consoleHost,
        cookie: `dnb_session=${info.sessions[i % info.sessions.length]}; dnb_device=${info.device}`,
      });
      return { ok: r.status === 200, bytes: r.bytes, err: `HTTP ${r.status}` };
    },
    pids,
    'policy evaluated for every app per call',
  ),
);
results.push(await scenario('proxy GET 1 KB', 50, DUR, appGet('/small', 1024), pids));
results.push(await scenario('proxy GET 1 KB (c=200)', 200, DUR, appGet('/small', 1024), pids));
results.push(await scenario('proxy GET 1 MB', 10, DUR, appGet('/bytes?n=1048576', 1048576), pids));
results.push(await scenario('proxy GET 8 MB', 4, DUR, appGet('/bytes?n=8388608', 8388608), pids));
results.push(
  await scenario(
    'proxy POST 2 MB upload',
    4,
    DUR,
    async (agent, i) => {
      const r = await http(
        apiPort,
        agent,
        'POST',
        '/echo',
        {
          host: appHost,
          cookie: appCookies[i % appCookies.length]!,
          'content-type': 'application/octet-stream',
          'sec-fetch-site': 'same-origin',
        },
        Buffer.alloc(2 * 1048576, 'u'),
        true,
      );
      return { ok: r.status === 200 && r.body.includes('2097152'), bytes: 2 * 1048576, err: `HTTP ${r.status}` };
    },
    pids,
  ),
);
results.push(await scenario('proxy GET 32 MB', 1, Math.min(DUR, 5000), appGet('/bytes?n=33554432', 33554432), pids));

// Native TCP through the WebSocket stream channel (the existing streaming path).
async function tcpThroughput(totalMb: number): Promise<Result> {
  const base = {
    host: consoleHost,
    cookie: `dnb_session=${info.sessions[0]}; dnb_csrf=${csrf}; dnb_device=${info.device}`,
    'x-csrf-token': csrf,
    'content-type': 'application/json',
  };
  const { verifier, challenge } = newConnectSecret(); // as dnb connect does
  const acc = await http(
    apiPort,
    undefined,
    'POST',
    '/api/portal/apps/app_echo/access',
    base,
    JSON.stringify({ connect: challenge }),
    true,
  );
  const code = JSON.parse(acc.body).launch.code;
  const ex = await http(
    apiPort,
    undefined,
    'POST',
    '/api/tunnel/exchange',
    { host: consoleHost, 'content-type': 'application/json' },
    JSON.stringify({ code, verifier }),
    true,
  );
  const token = JSON.parse(ex.body).token;
  const ws = new WebSocket(`ws://127.0.0.1:${apiPort}/api/tunnel/connect`, {
    headers: { authorization: `Bearer ${token}`, host: consoleHost },
  });
  await new Promise((r, j) => {
    ws.once('open', r);
    ws.once('error', j);
  });
  let peakApi = 0,
    peakConn = 0;
  const sampler = setInterval(() => {
    peakApi = Math.max(peakApi, rssMb(pids.api));
    peakConn = Math.max(peakConn, rssMb(pids.conn));
  }, 200);
  const c0 = { api: cpuTicks(pids.api), conn: cpuTicks(pids.conn) };
  const chunk = Buffer.alloc(64 * 1024, 't');
  const total = totalMb * 1048576;
  let sent = 0,
    got = 0;
  const t0 = performance.now();
  await new Promise<void>((resolve, reject) => {
    ws.on('error', reject);
    ws.on('close', () => reject(new Error(`the tunnel ended after ${got} of ${total} bytes`)));
    ws.on('message', (d: Buffer) => {
      got += d.length;
      if (got >= total) resolve();
      else pump();
    });
    const pump = () => {
      while (sent < total && sent - got < 4 * 1048576) {
        ws.send(chunk);
        sent += chunk.length;
      }
    };
    pump();
  });
  const secs = (performance.now() - t0) / 1000;
  clearInterval(sampler);
  ws.close();
  const r: Result = {
    scenario: `tcp stream echo ${totalMb} MB`,
    concurrency: 1,
    seconds: +secs.toFixed(1),
    requests: 1,
    errors: 0,
    rps: 0,
    mbps: +((2 * totalMb) / secs).toFixed(1),
    p50: 0,
    p95: 0,
    p99: 0,
    max: 0,
    apiRssMb: Math.round(peakApi),
    connRssMb: Math.round(peakConn),
    apiCpuPct: Math.round(((cpuTicks(pids.api) - c0.api) / 100 / secs) * 100),
    connCpuPct: Math.round(((cpuTicks(pids.conn) - c0.conn) / 100 / secs) * 100),
    note: 'MB/s counts both directions',
  };
  console.log(
    `${r.scenario.padEnd(26)}        ${String(r.mbps).padStart(7)} MB/s (both directions)  rss api ${r.apiRssMb}MB conn ${r.connRssMb}MB  cpu api ${r.apiCpuPct}% conn ${r.connCpuPct}%`,
  );
  return r;
}
results.push(await tcpThroughput(QUICK ? 32 : 256));

await cleanUp();

if (!QUICK) {
  mkdirSync(OUT, { recursive: true });
  const env = {
    vcpu: cpus().length,
    memGb: Math.round(totalmem() / 2 ** 30),
    node: process.version,
    db: info.db,
    secondsPerScenario: DUR / 1000,
  };
  writeFileSync(`${OUT}/loadtest-latest.json`, JSON.stringify({ env, results }, null, 2) + '\n');
  console.log(`\nwrote ${OUT}/loadtest-latest.json`);
}
const failed = results.filter((r) => r.errors > 0);
if (failed.length) console.error(`failed requests in: ${failed.map((r) => r.scenario).join(', ')}`);
process.exit(failed.length ? 1 : 0);
