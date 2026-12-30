import { openAsBlob } from 'node:fs';
import type { FastifyInstance } from 'fastify';
import { loadConfig, type Config } from '../../apps/api/src/config.ts';
import { createDb, migrate, type Db } from '../../apps/api/src/db/index.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { seedDemo, DEMO_PASSWORD, DEMO_DOMAIN } from '../../apps/api/src/db/seed.ts';

export { DEMO_PASSWORD, DEMO_DOMAIN };

export interface Harness {
  app: FastifyInstance;
  db: Db;
  config: Config;
  enrollmentToken: string;
  close: () => Promise<void>;
}

/**
 * Test database. Default: in-memory PGlite. With DNB_TEST_PG_URL=postgres://user@host:port/postgres the
 * suite runs against a REAL PostgreSQL server (the production `pg` driver): each call creates a fresh,
 * uniquely named database and dropping it is part of `close()`. `migrated`: start from the copy that globalSetup.ts
 * prepared, if there is one (without it, e.g. in tools/, the caller's migrate() does the work).
 */
export async function testDb(migrated = false): Promise<{ db: Db; drop: () => Promise<void> }> {
  const admin = process.env.DNB_TEST_PG_URL;
  const snapshot = migrated ? process.env.DNB_TEST_SNAPSHOT : undefined;
  const template = migrated ? process.env.DNB_TEST_PG_TEMPLATE : undefined;
  if (!admin) {
    const db = await createDb({ snapshot: snapshot ? await openAsBlob(snapshot) : undefined });
    return { db, drop: () => db.close() };
  }
  const { default: pg } = await import('pg');
  const name = `dnb_test_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const c = new pg.Client({ connectionString: admin });
  await c.connect();
  await c.query(`CREATE DATABASE ${name}${template ? ` TEMPLATE ${template}` : ''}`);
  await c.end();
  const url = new URL(admin);
  url.pathname = `/${name}`;
  const db = await createDb({ url: url.toString() });
  return {
    db,
    drop: async () => {
      await db.close();
      const c2 = new pg.Client({ connectionString: admin });
      await c2.connect();
      await c2.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await c2.end();
    },
  };
}

/** Fresh in-memory PostgreSQL (PGlite) + seeded demo tenant per test file. */
export async function createHarness(overrides: Partial<Config> = {}): Promise<Harness> {
  process.env.NODE_ENV = 'test';
  const config = loadConfig({
    demoMode: true,
    logLevel: 'silent',
    publicUrl: 'http://localhost:8080',
    webOrigin: 'http://localhost:5173',
    reverifySeconds: 0,
    ...overrides,
  });
  const { db, drop } = await testDb(true);
  await migrate(db);
  if (process.env.DNB_TEST_NO_RLS !== '1' && !(await db.enableRls()))
    throw new Error('row-level security role dnb_app unavailable in the test database');
  const seed = await seedDemo(db, config, { writeFiles: false });
  const app = await buildApp(config, db, { jobs: false });
  await app.ready();
  return {
    app,
    db,
    config,
    enrollmentToken: (seed as { enrollmentToken: string }).enrollmentToken,
    close: async () => {
      await app.close();
      await drop();
    },
  };
}

/** The token of an invitation link (carried in the URL fragment, never the query string). */
export const inviteToken = (url: string) => new URLSearchParams(new URL(url).hash.slice(1)).get('token');

/** Rate limits count per clock minute: a burst that crosses into the next one is two small bursts. Wait out the last seconds. */
export async function clearOfMinuteEnd(seconds = 8) {
  const left = 60_000 - (Date.now() % 60_000);
  if (left < seconds * 1000) await new Promise((r) => setTimeout(r, left + 50));
}

/** Minimal cookie-jar client that behaves like the browser console (CSRF header included). */
/**
 * Open a native TCP app as dnb connect does: the client's secret, the portal access with its hash, and the code the
 * portal shows. `exchange` needs the code AND the verifier.
 */
export async function launchTcp(
  c: Client,
  appId: string,
): Promise<{ status: number; body: any; code: string; verifier: string; sessionId: string }> {
  const { newConnectSecret } = await import('../../apps/cli/src/client.ts');
  const secret = newConnectSecret();
  const r = await c.post(`/api/portal/apps/${appId}/access`, { connect: secret.challenge });
  return {
    status: r.status,
    body: r.body,
    code: r.body?.launch?.code,
    verifier: secret.verifier,
    sessionId: r.body?.sessionId,
  };
}

/** As a person enrolls a computer: the agent's link (the hash of its secret), then the code the portal shows for it. */
export async function codeForAgent(
  agent: { beginEnroll(url: string): Promise<string> },
  url: string,
  c: Client,
): Promise<string> {
  const challenge = new URL(await agent.beginEnroll(url)).searchParams.get('enroll')!;
  const r = await c.post('/api/portal/devices/enrollments', { challenge });
  if (r.status !== 201) throw new Error(`enrollment code: HTTP ${r.status} ${JSON.stringify(r.body)}`);
  return r.body.code as string;
}

/** For tests that call POST /api/device-agent/enroll themselves: a secret, and the code issued for its hash. */
export async function enrollmentCode(
  c: Client,
): Promise<{ status: number; body: any; code: string; verifier: string; id: string }> {
  const { newConnectSecret } = await import('../../apps/cli/src/client.ts');
  const secret = newConnectSecret();
  const r = await c.post('/api/portal/devices/enrollments', { challenge: secret.challenge });
  return { status: r.status, body: r.body, code: r.body?.code, verifier: secret.verifier, id: r.body?.id };
}

export class Client {
  cookies = new Map<string, string>();
  /** Which host set a cookie: like a browser, it goes back only there. Those a test puts in by hand go everywhere. */
  private from = new Map<string, string>();
  private app: FastifyInstance;
  constructor(app: FastifyInstance) {
    this.app = app;
  }

  private absorb(setCookie: string | string[] | undefined, host: string) {
    for (const c of ([] as string[]).concat(setCookie ?? [])) {
      const [pair] = c.split(';');
      const i = pair!.indexOf('=');
      const k = pair!.slice(0, i),
        v = pair!.slice(i + 1);
      if (!v || /max-age=0|expires=thu, 01 jan 1970/i.test(c)) {
        this.cookies.delete(k);
        this.from.delete(k);
      } else {
        this.cookies.set(k, v);
        this.from.set(k, host);
      }
    }
  }
  cookieHeader(host?: string) {
    return [...this.cookies]
      .filter(([k]) => !host || (this.from.get(k) ?? host) === host)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async req(method: string, url: string, body?: unknown, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { ...headers };
    const host = headers.host ?? 'console';
    const mine = this.cookieHeader(host);
    if (mine) h.cookie = mine;
    if (method !== 'GET' && this.cookies.get('dnb_csrf') && !('x-csrf-token' in headers))
      h['x-csrf-token'] = this.cookies.get('dnb_csrf')!;
    // As a browser does on a page of the app. A test that sends one of the two itself speaks for another page ("" = an old browser).
    if (
      /\.apps\./.test(host) &&
      !['GET', 'HEAD'].includes(method) &&
      !('sec-fetch-site' in headers) &&
      !('origin' in headers)
    )
      h['sec-fetch-site'] = 'same-origin';
    const res = await this.app.inject({ method: method as 'GET', url, payload: body as object, headers: h });
    this.absorb(res.headers['set-cookie'], host);
    let json: any;
    try {
      json = res.json();
    } catch {
      json = undefined;
    }
    return { status: res.statusCode, body: json, text: res.body, headers: res.headers };
  }
  get(url: string) {
    return this.req('GET', url);
  }

  /** Request on an app origin (Host: <alias>.apps.localhost). */
  appReq(alias: string, method: string, path: string, body?: unknown) {
    return this.req(method, path, body, { host: `${alias}.apps.localhost:8080`, 'x-csrf-token': '' });
  }

  /**
   * Portal launch → bound launch flow: app origin /__dnb/start (nonce cookie) → console
   * /api/portal/launch/confirm (same user) → app origin /__dnb/finish → request `path` there.
   */
  async openApp(appId: string, path = '/') {
    const acc = await this.post(`/api/portal/apps/${appId}/access`, { next: path });
    if (acc.status !== 201) return { launch: acc, page: undefined };
    const u = new URL(acc.body.launch.url);
    const alias = u.hostname.split('.')[0]!;
    const start = await this.appReq(alias, 'GET', u.pathname + u.search);
    const confirmUrl = new URL(String(start.headers.location ?? ''), 'http://localhost:5173');
    if (start.status !== 302 || confirmUrl.pathname !== '/api/portal/launch/confirm')
      return { launch: acc, start, page: start, alias };
    const confirm = await this.get(confirmUrl.pathname + confirmUrl.search);
    if (confirm.status !== 302) return { launch: acc, start, confirm, page: confirm, alias };
    const fin = new URL(String(confirm.headers.location));
    const finish = await this.appReq(alias, 'GET', fin.pathname + fin.search);
    const page =
      finish.status === 302 && finish.headers.location?.toString().startsWith('/')
        ? await this.appReq(alias, 'GET', finish.headers.location.toString())
        : finish;
    return { launch: acc, start: finish, confirm, page, alias };
  }
  post(url: string, body: unknown = {}, headers?: Record<string, string>) {
    return this.req('POST', url, body, headers);
  }
  patch(url: string, body: unknown) {
    return this.req('PATCH', url, body);
  }
  put(url: string, body: unknown) {
    return this.req('PUT', url, body);
  }
  del(url: string) {
    return this.req('DELETE', url);
  }

  /** Full local-IdP sign-in including the TOTP step (via the demo-only code helper). */
  async login(user: string, opts: { mfa?: boolean } = { mfa: true }) {
    const email = user.includes('@') ? user : `${user}@${DEMO_DOMAIN}`;
    await this.get('/api/auth/session');
    const r = await this.post('/api/auth/login', { email, password: DEMO_PASSWORD });
    if (r.status !== 200) throw new Error(`login failed: ${r.status} ${JSON.stringify(r.body)}`);
    if (r.body.mfaRequired && opts.mfa !== false) {
      // Tests sign the same user in many times per 30s window; clear replay state (test-only shortcut).
      await this.app.deps.db.query('UPDATE users SET mfa_last_step = NULL WHERE lower(email) = lower($1)', [email]);
      const code = await this.get(`/api/dev/mfa-code?email=${encodeURIComponent(email)}`);
      const m = await this.post('/api/auth/mfa', { code: code.body.code });
      if (m.status !== 200) throw new Error(`mfa failed: ${JSON.stringify(m.body)}`);
    }
    return r.body;
  }
}

/** In-process connector: registers, heartbeats and serves tunnel jobs with a fake upstream. */
export class FakeConnector {
  secret = '';
  id = '';
  private gen = 0;
  served: { appId: string; method?: string; path?: string; headers?: Record<string, string>; bodyB64?: string }[] = [];
  private app: FastifyInstance;
  private upstream: (job: any) => {
    ok: boolean;
    status?: number;
    headers?: Record<string, string>;
    body?: string;
    error?: string;
  };
  constructor(
    app: FastifyInstance,
    upstream: (job: any) => {
      ok: boolean;
      status?: number;
      headers?: Record<string, string>;
      body?: string;
      error?: string;
    } = () => ({
      ok: true,
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: '<h1>hello from upstream</h1>',
    }),
  ) {
    this.app = app;
    this.upstream = upstream;
  }
  private auth() {
    return { authorization: `Bearer ${this.secret}` };
  }
  async register(token: string) {
    const r = await this.app.inject({
      method: 'POST',
      url: '/connector/v1/register',
      payload: { token, name: 'test-connector', hostname: 'test-host', version: '0.1.0' },
    });
    if (r.statusCode !== 201) throw new Error(`register failed ${r.body}`);
    this.secret = r.json().secret;
    this.id = r.json().connectorId;
    return r.json();
  }
  heartbeat(body: object = {}) {
    return this.app.inject({
      method: 'POST',
      url: '/connector/v1/heartbeat',
      payload: { version: '0.1.0', ...body },
      headers: this.auth(),
    });
  }
  start() {
    const my = ++this.gen; // a single poll loop per connector (a new poll supersedes the previous one)
    const loop = async () => {
      while (this.gen === my) {
        const r = await this.app.inject({ method: 'GET', url: '/connector/v1/poll?wait=1', headers: this.auth() });
        if (r.statusCode !== 200) {
          await new Promise((res) => setTimeout(res, 50));
          continue;
        }
        for (const job of r.json().jobs) {
          this.served.push({
            appId: job.appId,
            method: job.method,
            path: job.path,
            headers: job.headers,
            bodyB64: job.bodyB64,
          });
          const out = job.kind === 'probe' ? { ok: true, latencyMs: 3 } : this.upstream(job);
          await this.app.inject({
            method: 'POST',
            url: `/connector/v1/respond/${job.id}`,
            headers: this.auth(),
            payload: {
              ...out,
              bodyB64: 'body' in out && out.body ? Buffer.from(out.body).toString('base64') : undefined,
              body: undefined,
            },
          });
        }
      }
    };
    void loop();
  }
  stop() {
    this.gen++;
  }
}

/**
 * A verified identity check, written straight to the database: for tests about something else that need a
 * reset or a setup link. The checks themselves are tested through the API in tests/api/identity-checks.test.ts.
 */
export async function verifiedCheck(
  db: Db,
  userId: string,
  requestedBy: string,
  purpose: 'mfa_reset' | 'mfa_setup' | 'password_reset',
): Promise<string> {
  const id = `idc_test${Math.random().toString(36).slice(2, 12)}`;
  await db.query(
    `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, status, justification, expires_at)
                  SELECT $1, tenant_id, $2, $3, $4, 'second_admin', 'verified', 'test', now() + interval '10 minutes' FROM users WHERE id = $2`,
    [id, userId, requestedBy, purpose],
  );
  return id;
}
