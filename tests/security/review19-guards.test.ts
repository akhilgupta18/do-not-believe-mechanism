/**
 * Guards that worked but that no test watched (review of 2026-12-22): every one-time or temporary thing stops at its end,
 * sign-in is refused from another site, and the limits production starts with.
 */
import { requestLine } from '../../apps/api/src/app.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig } from '../../apps/api/src/config.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
import {
  Client,
  createHarness,
  DEMO_PASSWORD,
  FakeConnector,
  inviteToken,
  launchTcp,
  verifiedCheck,
  type Harness,
} from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
let fc: FakeConnector;
const as = async (u: string) => {
  const c = new Client(h.app);
  await c.login(u);
  return c;
};
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = await as('admin');
});
afterAll(async () => {
  fc.stop();
  await h.close();
});
const past = (table: string, col: string) =>
  h.db.query(`UPDATE ${table} SET ${col} = now() - interval '1 minute' WHERE ${col} > now()`);
const PASSWORD = 'Four-quiet-Lamps-27';

describe('at its end it stops working', () => {
  it('an invitation', async () => {
    const link = async (email: string) =>
      inviteToken(
        (await admin.post('/api/users/invite', { email, displayName: 'E', sendEmail: false })).body.inviteUrl,
      );
    const accept = async (token: string | null) =>
      (await new Client(h.app).post('/api/auth/accept-invite', { token, password: PASSWORD })).status;
    const old = await link('e1@corp.test');
    await past('users', 'invite_expires_at');
    expect(await accept(old)).toBe(404);
    expect(await accept(await link('e2@corp.test'))).toBe(200);
  });
  it('a password reset link', async () => {
    const link = async () =>
      new URLSearchParams(
        new URL(
          (
            await admin.post('/api/users/usr_bob/password-reset-link', {
              identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'password_reset'),
            })
          ).body.resetUrl,
        ).hash.slice(1),
      ).get('token');
    const use = async (token: string | null) =>
      (await new Client(h.app).post('/api/auth/password-reset', { token, password: PASSWORD })).status;
    const old = await link();
    await past('users', 'password_reset_expires_at');
    expect(await use(old)).toBe(404);
    expect(await use(await link())).toBe(200);
  });
  it("an agent's token, a delegation and a client credential", async () => {
    const ag = (await admin.post('/api/agents', { name: 'Ends', requireDpop: false })).body;
    await admin.post('/api/policies', {
      name: 'Ends',
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_grafana'] },
    });
    const tok = async (extra = {}) =>
      (
        await h.app.inject({
          method: 'POST',
          url: '/oauth2/token',
          payload: {
            grant_type: 'client_credentials',
            client_id: ag.credential.clientId,
            client_secret: ag.credential.clientSecret,
            ...extra,
          },
        })
      ).json().access_token as string;
    const hit = async (t: string) =>
      (
        await h.app.inject({
          method: 'GET',
          url: '/x',
          headers: { host: 'grafana.apps.localhost:8080', authorization: `Bearer ${t}` },
        })
      ).statusCode;
    const a = await tok();
    expect(await hit(a)).toBe(200);
    await past('agent_tokens', 'expires_at');
    expect(await hit(a)).toBe(401);
    const d = await (
      await as('alice')
    ).post('/api/portal/delegations', { agentId: ag.id, applications: ['app_grafana'], actions: ['read'] });
    const b = await tok({ delegation_id: d.body.id });
    expect(await hit(b)).toBe(200);
    await past('agent_delegations', 'expires_at');
    expect(await hit(b)).toBe(401);
    const c = await tok();
    expect(await hit(c)).toBe(200);
    await h.db.query(`UPDATE agent_credentials SET expires_at = now() - interval '1 minute' WHERE agent_id = $1`, [
      ag.id,
    ]);
    expect(await hit(c)).toBe(401);
    expect(await tok()).toBeUndefined();
  });
  it('the codes that open an app, in the browser and for dnb connect', async () => {
    const c = await as('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const a = await c.post('/api/portal/apps/app_grafana/access');
    await past('access_sessions', 'launch_code_expires_at');
    const u = new URL(a.body.launch.url);
    const start = await c.appReq('grafana', 'GET', u.pathname + u.search);
    const to = String(start.headers.location ?? '');
    const page =
      start.status === 302 && to.includes('/launch/confirm')
        ? await c.get(new URL(to, 'http://localhost:5173').pathname + new URL(to, 'http://localhost:5173').search)
        : start;
    expect(c.cookies.has('dnb_app')).toBe(false);
    expect(String(page.headers.location ?? '')).not.toContain('/__dnb/finish');
    // The second code (for the confirmation) and the third (for the app) end as well.
    for (const at of ['confirm', 'finish'] as const) {
      const b = await c.post('/api/portal/apps/app_grafana/access');
      const v = new URL(b.body.launch.url);
      const first = await c.appReq('grafana', 'GET', v.pathname + v.search);
      const next = new URL(String(first.headers.location), 'http://localhost:5173');
      expect(next.pathname).toBe('/api/portal/launch/confirm');
      if (at === 'confirm') {
        await past('access_sessions', 'launch_code_expires_at');
        expect(String((await c.get(next.pathname + next.search)).headers.location ?? '')).not.toContain(
          '/__dnb/finish',
        );
        continue;
      }
      const last = new URL(String((await c.get(next.pathname + next.search)).headers.location), 'http://localhost');
      expect(last.pathname).toBe('/__dnb/finish');
      await past('access_sessions', 'launch_code_expires_at');
      await c.appReq('grafana', 'GET', last.pathname + last.search);
      expect(c.cookies.has('dnb_app')).toBe(false);
    }
    const t = await launchTcp(c, 'app_echo');
    expect(t.status).toBe(201);
    await past('access_sessions', 'launch_code_expires_at');
    expect(
      (
        await h.app.inject({
          method: 'POST',
          url: '/api/tunnel/exchange',
          payload: { code: t.code, verifier: t.verifier },
        })
      ).statusCode,
    ).toBe(401);
  });
  it('a passkey challenge', async () => {
    const key = new SoftAuthenticator('http://localhost:5173');
    const c = await as('dave');
    expect(
      (
        await c.post('/api/auth/passkeys/register/verify', {
          response: key.create((await c.post('/api/auth/passkeys/register/options')).body),
        })
      ).status,
    ).toBe(201);
    const go = async (late: boolean) => {
      const n = new Client(h.app);
      await n.get('/api/auth/session');
      const o = (await n.post('/api/auth/passkeys/login/options')).body;
      const response = key.get(o);
      if (late) await past('webauthn_challenges', 'expires_at');
      return (await n.post('/api/auth/passkeys/login/verify', { response })).status;
    };
    expect([await go(true), await go(false)]).toEqual([401, 200]);
  });
});

it("nobody is signed in from another site's page", async () => {
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  for (const [url, body] of [
    ['/api/auth/login', { email: 'alice@demo.dnb.local', password: DEMO_PASSWORD }],
    ['/api/auth/accept-invite', { token: 'x'.repeat(30), password: PASSWORD }],
    ['/api/auth/password-reset', { token: 'x'.repeat(30), password: PASSWORD }],
  ] as const) {
    const r = await c.post(url, body, { origin: 'https://evil.test', 'x-csrf-token': c.cookies.get('dnb_csrf')! });
    expect([url, r.status]).toEqual([url, 403]);
  }
});

it('production refuses to start without https, and in demo mode', () => {
  const env = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  const start = (o: object) => () =>
    loadConfig({
      publicUrl: 'https://access.example.com',
      webOrigin: 'https://access.example.com',
      appsDomain: 'apps.example.com',
      databaseUrl: 'postgres://x@db/x',
      demoMode: false,
      ...o,
    } as never);
  const key = process.env.DNB_ENCRYPTION_KEY;
  process.env.DNB_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString('base64');
  try {
    expect(start({})).not.toThrow();
    expect(start({ publicUrl: 'http://access.example.com' })).toThrow(/https/i);
    expect(start({ demoMode: true })).toThrow(/demo/i);
  } finally {
    process.env.NODE_ENV = env;
    if (key === undefined) delete process.env.DNB_ENCRYPTION_KEY;
    else process.env.DNB_ENCRYPTION_KEY = key;
  }
});

it('one address cannot try many accounts: the sign-in ceiling', async () => {
  const s = await createHarness({ signInIpPerMinute: 5 });
  try {
    const codes: number[] = [];
    const c = new Client(s.app);
    await c.get('/api/auth/session');
    for (let i = 0; i < 8; i++)
      codes.push((await c.post('/api/auth/login', { email: `nobody${i}@demo.dnb.local`, password: 'wrong' })).status);
    expect(codes.slice(0, 5)).not.toContain(429);
    expect(codes.at(-1)).toBe(429);
  } finally {
    await s.close();
  }
});

it('long addresses are cut in the log, and values of parameters stay out of it', () => {
  const line = requestLine({ method: 'GET', url: `/${'a'.repeat(5000)}`, host: 'h'.repeat(900), ip: '::1' });
  expect(line.url).toHaveLength(501);
  expect(line.url.endsWith('…')).toBe(true);
  expect(line.host).toHaveLength(260);
  expect(requestLine({ method: 'GET', url: '/x?code=geheim' }).url).not.toContain('geheim');
});

it('an address that does not exist is limited like any other', async () => {
  const s = await createHarness({ rateLimitPerMinute: 5 });
  try {
    const codes: number[] = [];
    for (let i = 0; i < 8; i++) codes.push((await s.app.inject({ method: 'GET', url: '/api/nope' })).statusCode);
    expect(codes).toContain(404);
    expect(codes.at(-1)).toBe(429);
  } finally {
    await s.close();
  }
});

it('setting email up is no alert (it would hold back the next, real one); changing or switching things off is', async () => {
  const s = await createHarness({ smtpAllowedHosts: ['localhost:2525', 'localhost:2526'] });
  try {
    const a = new Client(s.app);
    await a.login('admin');
    const { ALERT_CATEGORIES } = await import('../../apps/api/src/services/alerts.ts');
    const mail = {
      host: 'localhost',
      port: 2525,
      security: 'none',
      username: '',
      fromAddress: 'it@corp.test',
      fromName: 'IT',
    };
    const alerts = (enabled: boolean) =>
      a.put('/api/settings/alerts', {
        enabled,
        toAdmins: true,
        extraRecipients: [],
        categories: [...ALERT_CATEGORIES],
      });
    const seen: string[] = [];
    for (const f of [
      () => a.put('/api/settings/email', mail),
      () => alerts(true),
      () => a.put('/api/settings/email', { ...mail, port: 2526 }),
      () => alerts(false),
    ]) {
      expect((await f()).status).toBe(200);
      seen.push(
        (await s.db.one<{ action: string }>(
          `SELECT action FROM audit_events WHERE action LIKE 'email.%' OR action LIKE 'alerts.%' ORDER BY seq DESC LIMIT 1`,
        ))!.action,
      );
    }
    expect(seen).toEqual([
      'email.settings_added',
      'alerts.settings_changed',
      'email.settings_changed',
      'alerts.turned_off',
    ]);
  } finally {
    await s.close();
  }
});
