import type { FastifyInstance } from 'fastify';
import { loadConfig, type Config } from '../../apps/api/src/config.ts';
import { createDb, migrate, type Db } from '../../apps/api/src/db/index.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { seedDemo, DEMO_PASSWORD, DEMO_DOMAIN } from '../../apps/api/src/db/seed.ts';

export { DEMO_PASSWORD, DEMO_DOMAIN };

export interface Harness { app: FastifyInstance; db: Db; config: Config; enrollmentToken: string; close: () => Promise<void> }

/** Fresh in-memory PostgreSQL (PGlite) + seeded demo tenant per test file. */
export async function createHarness(overrides: Partial<Config> = {}): Promise<Harness> {
  process.env.NODE_ENV = 'test';
  const config = loadConfig({ demoMode: true, logLevel: 'silent', publicUrl: 'http://localhost:8080', webOrigin: 'http://localhost:5173', ...overrides });
  const db = await createDb({});
  await migrate(db);
  const seed = await seedDemo(db, config, { writeFiles: false });
  const app = await buildApp(config, db, { jobs: false });
  await app.ready();
  return { app, db, config, enrollmentToken: (seed as { enrollmentToken: string }).enrollmentToken, close: async () => { await app.close(); await db.close(); } };
}

/** Minimal cookie-jar client that behaves like the browser console (CSRF header included). */
export class Client {
  cookies = new Map<string, string>();
  constructor(private app: FastifyInstance) {}

  private absorb(setCookie: string | string[] | undefined) {
    for (const c of ([] as string[]).concat(setCookie ?? [])) {
      const [pair] = c.split(';');
      const i = pair!.indexOf('=');
      const k = pair!.slice(0, i), v = pair!.slice(i + 1);
      if (!v || /max-age=0|expires=thu, 01 jan 1970/i.test(c)) this.cookies.delete(k); else this.cookies.set(k, v);
    }
  }
  cookieHeader() { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '); }

  async req(method: string, url: string, body?: unknown, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { ...headers };
    if (this.cookies.size) h.cookie = this.cookieHeader();
    if (method !== 'GET' && this.cookies.get('zt_csrf') && !('x-csrf-token' in headers)) h['x-csrf-token'] = this.cookies.get('zt_csrf')!;
    const res = await this.app.inject({ method: method as 'GET', url, payload: body as object, headers: h });
    this.absorb(res.headers['set-cookie']);
    let json: any; try { json = res.json(); } catch { json = undefined; }
    return { status: res.statusCode, body: json, text: res.body, headers: res.headers };
  }
  get(url: string) { return this.req('GET', url); }
  post(url: string, body: unknown = {}, headers?: Record<string, string>) { return this.req('POST', url, body, headers); }
  patch(url: string, body: unknown) { return this.req('PATCH', url, body); }
  put(url: string, body: unknown) { return this.req('PUT', url, body); }
  del(url: string) { return this.req('DELETE', url); }

  /** Full local-IdP sign-in including the TOTP step (via the demo-only code helper). */
  async login(user: string, opts: { mfa?: boolean } = { mfa: true }) {
    const email = user.includes('@') ? user : `${user}@${DEMO_DOMAIN}`;
    await this.get('/api/auth/session');
    const r = await this.post('/api/auth/login', { email, password: DEMO_PASSWORD });
    if (r.status !== 200) throw new Error(`login failed: ${r.status} ${JSON.stringify(r.body)}`);
    if (r.body.mfaRequired && opts.mfa !== false) {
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
  served: { appId: string; path?: string; headers?: Record<string, string> }[] = [];
  constructor(private app: FastifyInstance, private upstream: (job: any) => { ok: boolean; status?: number; headers?: Record<string, string>; body?: string; error?: string } = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: '<h1>hello from upstream</h1>' })) {}
  private auth() { return { authorization: `Bearer ${this.secret}` }; }
  async register(token: string) {
    const r = await this.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token, name: 'test-connector', hostname: 'test-host', version: '0.1.0' } });
    if (r.statusCode !== 201) throw new Error(`register failed ${r.body}`);
    this.secret = r.json().secret; this.id = r.json().connectorId;
    return r.json();
  }
  heartbeat(body: object = {}) { return this.app.inject({ method: 'POST', url: '/connector/v1/heartbeat', payload: { version: '0.1.0', ...body }, headers: this.auth() }); }
  start() {
    const my = ++this.gen; // a single poll loop per connector (a new poll supersedes the previous one)
    const loop = async () => {
      while (this.gen === my) {
        const r = await this.app.inject({ method: 'GET', url: '/connector/v1/poll?wait=1', headers: this.auth() });
        if (r.statusCode !== 200) { await new Promise((res) => setTimeout(res, 50)); continue; }
        for (const job of r.json().jobs) {
          this.served.push({ appId: job.appId, path: job.path, headers: job.headers });
          const out = job.kind === 'probe' ? { ok: true, latencyMs: 3 } : this.upstream(job);
          await this.app.inject({ method: 'POST', url: `/connector/v1/respond/${job.id}`, headers: this.auth(), payload: { ...out, bodyB64: 'body' in out && out.body ? Buffer.from(out.body).toString('base64') : undefined, body: undefined } });
        }
      }
    };
    void loop();
  }
  stop() { this.gen++; }
}
