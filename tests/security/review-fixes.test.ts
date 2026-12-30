/**
 * Regression tests for the findings of the 2026-11-24 code review. Each test names the finding.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { Client, createHarness, FakeConnector, type Harness, DEMO_DOMAIN, DEMO_PASSWORD } from '../helpers/harness.ts';
import { isPrivateAddress, assertSafeOutboundUrl } from '../../apps/api/src/lib/ssrf.ts';
import { loadConfig } from '../../apps/api/src/config.ts';
import { safeRelativePath } from '../../apps/api/src/services/proxy/rules.ts';
import { requestedScopes } from '../../apps/api/src/services/oidc.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';

let h: Harness;
let connector: FakeConnector;
let upstream: (job: any) => any = () => ({
  ok: true,
  status: 200,
  headers: { 'content-type': 'text/html' },
  body: 'ok',
});

// ---- Minimal mock OIDC provider (http on loopback; allowed via allowPrivateIdpUrls in tests) --------
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: Server;
let issuer = '';
let nextClaims: Record<string, unknown> = {};
let lastNonce = '';
const jwt = (claims: object) => {
  const hd = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1' })).toString('base64url');
  const pl = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${hd}.${pl}.${sign('sha256', Buffer.from(`${hd}.${pl}`), privateKey).toString('base64url')}`;
};

beforeAll(async () => {
  idp = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration')
      return res.end(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
        }),
      );
    if (req.url === '/jwks')
      return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' }] }));
    if (req.url === '/token')
      return res.end(
        JSON.stringify({
          id_token: jwt({
            iss: issuer,
            aud: 'dnb-client',
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 300,
            nonce: lastNonce,
            ...nextClaims,
          }),
        }),
      );
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
  issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;

  h = await createHarness({ allowPrivateIdpUrls: true });
  connector = new FakeConnector(h.app, (job) => upstream(job));
  await connector.register(h.enrollmentToken);
  await connector.heartbeat();
  connector.start();
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, group_mappings)
                    VALUES ('idp_mock', 'tnt_demo0000000000000000000000000', 'Mock IdP', 'oidc', true, $1, 'dnb-client', '[{"claim":"eng","groupId":"grp_engineering"}]')`,
    [issuer],
  );
});
afterAll(async () => {
  connector?.stop();
  idp?.close();
  await h?.close();
});

/** Run the OIDC flow end to end and return the callback redirect + the client. */
async function oidcLogin(claims: Record<string, unknown>) {
  const c = new Client(h.app);
  const start = await c.get('/api/auth/oidc/idp_mock/start');
  const loc = new URL(String(start.headers.location));
  lastNonce = loc.searchParams.get('nonce')!;
  nextClaims = claims;
  const cb = await c.get(
    `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=abc&state=${loc.searchParams.get('state')}`,
  );
  return { c, location: decodeURIComponent(String(cb.headers.location)) };
}

describe('OIDC account linking cannot take over accounts (finding: oidc.ts:149)', () => {
  it('refuses to link an IdP identity to a privileged local account by email', async () => {
    const { c, location } = await oidcLogin({ sub: 'attacker-1', email: `admin@${DEMO_DOMAIN}`, email_verified: true });
    expect(location).toBe('http://localhost:5173/login?error=admin_link_refused');
    expect((await c.get('/api/auth/session')).body.user).toBeNull();
  });
  it('refuses unverified emails, both for linking and for new accounts', async () => {
    expect((await oidcLogin({ sub: 'x1', email: `alice@${DEMO_DOMAIN}` })).location).toMatch(/error=unverified_email$/);
    expect((await oidcLogin({ sub: 'x2', email: 'newbie@corp.test', email_verified: false })).location).toMatch(
      /error=unverified_email$/,
    );
  });
  it('links a non-privileged account once (verified email), then resolves by subject only', async () => {
    const first = await oidcLogin({
      sub: 'alice-sub',
      email: `alice@${DEMO_DOMAIN}`,
      email_verified: true,
      groups: ['eng'],
    });
    expect(first.location).toBe('http://localhost:5173/');
    expect((await first.c.get('/api/auth/session')).body.user.email).toBe(`alice@${DEMO_DOMAIN}`);
    // A different subject claiming the same email is rejected: the account is bound to alice-sub.
    expect(
      (await oidcLogin({ sub: 'evil-sub', email: `alice@${DEMO_DOMAIN}`, email_verified: true })).location,
    ).toMatch(/error=identity_conflict$/);
    // The bound subject keeps working when the IdP reports a changed (verified, free) email, and the account follows it.
    const again = await oidcLogin({ sub: 'alice-sub', email: 'alice.renamed@corp.test', email_verified: true });
    expect((await again.c.get('/api/auth/session')).body.user.email).toBe('alice.renamed@corp.test');
    expect(
      await h.db.one(
        `SELECT details->>'from' AS was FROM audit_events WHERE action = 'user.email_changed' ORDER BY seq DESC LIMIT 1`,
      ),
    ).toEqual({ was: `alice@${DEMO_DOMAIN}` });
    // An address someone else has is never taken over: the account keeps its own.
    const taken = await oidcLogin({ sub: 'alice-sub', email: `bob@${DEMO_DOMAIN}`, email_verified: true });
    expect((await taken.c.get('/api/auth/session')).body.user.email).toBe('alice.renamed@corp.test');
    await h.db.query(`UPDATE users SET email = $1 WHERE id = 'usr_alice'`, [`alice@${DEMO_DOMAIN}`]); // later tests sign in as alice
  });
  it('provisions brand-new verified users with least privilege', async () => {
    const r = await oidcLogin({ sub: 'new-1', email: 'new.person@corp.test', email_verified: true, groups: ['eng'] });
    expect(r.location).toBe('http://localhost:5173/');
    const s = (await r.c.get('/api/auth/session')).body.user;
    expect(s.roles).toEqual(['user']);
  });
});

describe('real identity providers differ from the mock (finding: Keycloak check)', () => {
  it('asks for the non-standard "groups" scope only where it is supported, unless an admin chose the scopes', () => {
    const def = 'openid email profile groups';
    expect(requestedScopes(def, ['openid', 'email', 'profile'])).toBe('openid email profile');
    expect(requestedScopes(def, ['openid', 'groups'])).toBe(def);
    expect(requestedScopes(def, undefined)).toBe(def);
    expect(requestedScopes('openid groups email', ['openid'])).toBe('openid groups email');
  });
  it('a refusal by the provider reaches the test result and the audit log', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const refuse = async (c: Client, test: string) => {
      const loc = new URL(String((await c.get(`/api/auth/oidc/idp_mock/start${test}`)).headers.location));
      const state = loc.searchParams.get('state');
      return String(
        (
          await c.get(
            `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?error=invalid_scope&error_description=Invalid+scopes&state=${state}`,
          )
        ).headers.location,
      );
    };
    expect(await refuse(admin, '?test=1')).toMatch(/identity-providers\/idp_mock\?test=failed$/);
    expect(
      (await h.db.one<{ r: unknown }>(`SELECT last_test_result AS r FROM identity_providers WHERE id = 'idp_mock'`))!.r,
    ).toEqual({ ok: false, error: 'Your identity provider returned: invalid_scope: Invalid scopes' });
    expect(await refuse(new Client(h.app), '')).toMatch(/login\?error=sso_failed$/);
    expect(await h.db.one(`SELECT action, result, reason FROM audit_events ORDER BY seq DESC LIMIT 1`)).toEqual({
      action: 'auth.login',
      result: 'failure',
      reason: 'Your identity provider returned: invalid_scope: Invalid scopes',
    });
  });
});

describe('identity provider down: people get a page that says so, not a raw API error', () => {
  beforeAll(async () => {
    const dead = createServer();
    await new Promise<void>((r) => dead.listen(0, '127.0.0.1', () => r()));
    const { port } = dead.address() as { port: number };
    await new Promise((r) => dead.close(r));
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id)
                      VALUES ('idp_dead', 'tnt_demo0000000000000000000000000', 'Dead IdP', 'oidc', true, $1, 'dnb-client')`,
      [`http://127.0.0.1:${port}`],
    );
  });
  it('sign-in goes back to the sign-in page, where the emergency link is', async () => {
    const r = await new Client(h.app).get('/api/auth/oidc/idp_dead/start');
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe('http://localhost:5173/login?error=idp_unreachable');
  });
  it("an admin's test login goes back to the provider page with the reason", async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const r = await admin.get('/api/auth/oidc/idp_dead/start?test=1');
    expect(r.headers.location).toBe('http://localhost:5173/admin/identity-providers/idp_dead?test=failed');
    const row = await h.db.one<{ last_test_result: { ok: boolean; error: string } }>(
      `SELECT last_test_result FROM identity_providers WHERE id = 'idp_dead'`,
    );
    expect(row!.last_test_result).toMatchObject({
      ok: false,
      error: expect.stringContaining('Could not reach the identity provider'),
    });
  });
  it('an unknown provider is still a plain 404', async () => {
    expect((await new Client(h.app).get('/api/auth/oidc/idp_nope/start')).status).toBe(404);
  });
});

describe('MFA brute force and replay (finding: auth.ts:114)', () => {
  const startLogin = async (user: string) => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    await h.db.query(`UPDATE users SET mfa_last_step = NULL WHERE email = $1`, [`${user}@${DEMO_DOMAIN}`]);
    await c.post('/api/auth/login', { email: `${user}@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    return c;
  };
  it('cancels the sign-in after 5 wrong codes, even if the 6th is right', async () => {
    const c = await startLogin('carol');
    for (let i = 0; i < 4; i++) expect((await c.post('/api/auth/mfa', { code: '000000' })).status).toBe(401);
    const fifth = await c.post('/api/auth/mfa', { code: '000000' });
    expect(fifth.body.error.message).toMatch(/Too many incorrect codes/);
    const code = (await c.get(`/api/dev/mfa-code?email=carol@${DEMO_DOMAIN}`)).body.code;
    expect((await c.post('/api/auth/mfa', { code })).status).toBe(401);
  });
  it('rejects a code that was already used', async () => {
    const a = await startLogin('dave');
    const secretCode = (await a.get(`/api/dev/mfa-code?email=dave@${DEMO_DOMAIN}`)).body.code;
    expect((await a.post('/api/auth/mfa', { code: secretCode })).status).toBe(200);
    const b = new Client(h.app);
    await b.get('/api/auth/session');
    await b.post('/api/auth/login', { email: `dave@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    const r = await b.post('/api/auth/mfa', { code: secretCode });
    expect(r.status).toBe(401);
    expect(r.body.error.message).toMatch(/already used/);
  });
});

describe('redirect targets (finding: session.tsx:77, server-side twin)', () => {
  it('only same-origin relative paths survive', () => {
    for (const bad of [
      '//evil.com',
      '/\t/evil.com',
      '/\\evil.com',
      '/\n/evil.com',
      'https://evil.com',
      'javascript:alert(1)',
      ' /x',
    ])
      expect(safeRelativePath(bad), JSON.stringify(bad)).toBeNull();
    expect(safeRelativePath('/docs?a=1#b')).toBe('/docs?a=1#b');
  });
});

describe('geo header is never trusted implicitly (finding: portal.ts:22)', () => {
  it('ignores X-DNB-Geo-Country unless DNB_GEO_HEADER is configured', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    // Geo-block policy denies KP. A spoofed header must not change anything either way.
    const r = await c.req('POST', '/api/portal/apps/app_grafana/access', {}, { 'x-dnb-geo-country': 'KP' });
    expect(r.status).toBe(201);
  });
  it('honours the header only when explicitly configured', async () => {
    const h2 = await createHarness({ geoHeader: 'x-edge-country' });
    try {
      const fc = new FakeConnector(h2.app);
      await fc.register(h2.enrollmentToken);
      await fc.heartbeat();
      const c = new Client(h2.app);
      await c.login('alice');
      await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
      const r = await c.req('POST', '/api/portal/apps/app_grafana/access', {}, { 'x-edge-country': 'KP' });
      expect(r.status).toBe(403);
      expect(r.body.error.details.code).toBe('LOCATION_BLOCKED');
    } finally {
      await h2.close();
    }
  });
});

describe('SSRF guard (finding: ssrf.ts:16)', () => {
  it('classifies IPv4-mapped/compatible IPv6 and reserved ranges as private', () => {
    for (const ip of [
      '::ffff:a9fe:a9fe',
      '::ffff:169.254.169.254',
      '::ffff:7f00:1',
      '::127.0.0.1',
      '172.20.1.1',
      '100.64.0.1',
      '64:ff9b::a9fe:a9fe',
      'fd00::1',
    ])
      expect(isPrivateAddress(ip), ip).toBe(true);
    for (const ip of ['8.8.8.8', '2606:4700::1111', '::ffff:808:808']) expect(isPrivateAddress(ip), ip).toBe(false);
  });
  it('rejects bracketed mapped-IPv6 metadata URLs', async () => {
    await expect(assertSafeOutboundUrl('https://[::ffff:a9fe:a9fe]/', false)).rejects.toThrow(/public addresses/);
  });
});

describe('device posture is evaluated live (finding: context.ts:91)', () => {
  it('a tightened posture profile applies on the next request without a device check-in', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await c.post('/api/portal/apps/app_grafana/access')).status).toBe(201);
    const s = await admin.patch('/api/settings', { posture: { minOsVersions: { macos: '99.0' } } });
    expect(s.body.devicesRechecked).toBeGreaterThan(0);
    const r = await c.post('/api/portal/apps/app_grafana/access');
    expect(r.status).toBe(403);
    expect(r.body.error.details.reasons.join(' ')).toMatch(/minimum OS version/);
    await admin.patch('/api/settings', { posture: { minOsVersions: { macos: '14.0' } } });
  });
  it('a device that stopped checking in is no longer "healthy" at access time', async () => {
    await h.db.query(`UPDATE devices SET last_checkin_at = now() - interval '30 days' WHERE id = 'dev_alice_mbp'`);
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const r = await c.post('/api/portal/apps/app_gitlab/access'); // requires a *healthy* device
    expect(r.status).toBe(403);
    expect(r.body.error.details.reasons.join(' ')).toMatch(/recent check-in/);
    await h.db.query(`UPDATE devices SET last_checkin_at = now() WHERE id = 'dev_alice_mbp'`);
  });
});

describe('device removal (finding: devices.ts:115)', () => {
  it('removing another device keeps this browser registered', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const cur = await c.post('/api/portal/devices', {
      name: 'Work laptop',
      osType: 'macos',
      osVersion: '26.0',
      diskEncrypted: true,
      edrRunning: true,
    });
    const cookie = c.cookies.get('dnb_device');
    // second device registered from "another browser"
    const other = new Client(h.app);
    await other.login('carol');
    const old = await other.post('/api/portal/devices', {
      name: 'Old PC',
      osType: 'windows',
      osVersion: '10.0.22631',
      diskEncrypted: true,
      edrRunning: true,
    });
    const del = await c.del(`/api/portal/devices/${old.body.id}`);
    expect(del.status).toBe(200);
    expect(c.cookies.get('dnb_device')).toBe(cookie);
    expect((await c.get('/api/portal/devices')).body.items.find((d: any) => d.id === cur.body.id).current).toBe(true);
  });
});

describe('tunnel payloads and cookies (findings: connectors.ts:174, connector Set-Cookie)', () => {
  it('serves responses larger than the 1 MiB API body limit', async () => {
    const big = 'x'.repeat(2 * 1024 * 1024);
    upstream = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/plain' }, body: big });
    const c = new Client(h.app);
    await c.login('erin');
    await c.post('/api/portal/devices/dev_erin_pc/use-demo');
    const { page } = await c.openApp('app_wiki');
    expect(page!.status).toBe(200);
    expect(page!.text.length).toBe(big.length);
  });
  it('forwards every upstream cookie, host-only, and never lets an app set platform cookies', async () => {
    upstream = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: 'ok' });
    const origStart = connector.start.bind(connector);
    void origStart;
    // Patch the fake connector's response to include several cookies.
    upstream = () => ({
      ok: true,
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: 'ok',
      setCookies: ['a=1; Path=/; Domain=apps.localhost', 'b=2; Path=/', 'dnb_session=evil; Path=/'],
    });
    const c = new Client(h.app);
    await c.login('erin');
    await c.post('/api/portal/devices/dev_erin_pc/use-demo');
    const { page } = await c.openApp('app_wiki');
    const set = ([] as string[]).concat(page!.headers['set-cookie'] as string[]);
    expect(set.some((x) => x.startsWith('a=1'))).toBe(true);
    expect(set.some((x) => x.startsWith('b=2'))).toBe(true);
    expect(set.some((x) => /domain=/i.test(x))).toBe(false);
    expect(set.some((x) => x.startsWith('dnb_session'))).toBe(false);
  });
});

describe('connector enrollment for HA (finding: helm values replicas=2)', () => {
  it('a token allows exactly the requested number of registrations', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const t = await a.post('/api/connector-groups/cg_aws/enrollment-token', { replicas: 2 });
    expect(t.body.kubernetes).toContain('kind: StatefulSet');
    expect(t.body.kubernetes).toContain('volumeClaimTemplates');
    const reg = () => h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token: t.body.token } });
    expect((await reg()).statusCode).toBe(201);
    expect((await reg()).statusCode).toBe(201);
    expect((await reg()).statusCode).toBe(401);
  });
});

describe('tenant scoping and unique aliases (findings: apps PATCH, alias lookup)', () => {
  it("cannot point an app at another tenant's connector group or owner", async () => {
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_x', 'X', 'x') ON CONFLICT DO NOTHING`);
    await h.db.query(
      `INSERT INTO connector_groups (id, tenant_id, name) VALUES ('cg_foreign', 'tnt_x', 'Foreign') ON CONFLICT DO NOTHING`,
    );
    const a = new Client(h.app);
    await a.login('admin');
    expect((await a.patch('/api/apps/app_wiki', { connectorGroupId: 'cg_foreign' })).status).toBe(400);
  });
  it('aliases are globally unique because they are hostnames', async () => {
    await h.db.query(
      `INSERT INTO applications (id, tenant_id, name, app_type, protocol, internal_host, internal_port, public_alias) VALUES ('app_x', 'tnt_x', 'X wiki', 'web', 'http', 'x', 80, 'xwiki') ON CONFLICT DO NOTHING`,
    );
    const a = new Client(h.app);
    await a.login('admin');
    const r = await a.post('/api/apps', {
      name: 'Dup',
      appType: 'web',
      internalHost: 'dup.internal',
      publicAlias: 'xwiki',
      connectorGroupId: 'cg_hq',
    });
    expect(r.status).toBe(409);
  });
});

describe('device facts are not self-reported outside demo mode (finding: devices checkin)', () => {
  it('browser check-in is refused and registration does not trust submitted controls', async () => {
    const prod = await createHarness({ demoMode: false });
    try {
      const c = new Client(prod.app);
      await c.get('/api/auth/session');
      await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
      // Outside the demo, devices are only registered by the device agent (review 4, DV-12).
      const reg = await c.post('/api/portal/devices', {
        name: 'Claimed',
        osType: 'macos',
        osVersion: '26.0',
        diskEncrypted: true,
        edrRunning: true,
      });
      expect(reg.status).toBe(403);
      const ci = await c.post(`/api/portal/devices/dev_x/checkin`, {
        osType: 'macos',
        osVersion: '26.0',
        diskEncrypted: true,
        edrRunning: true,
      });
      expect(ci.status).toBe(403);
    } finally {
      await prod.close();
    }
  });
});

describe('lockout and admin hierarchy (findings: lockout reset, super admin protection)', () => {
  it('an expired lockout starts a fresh failure count', async () => {
    await h.db.query(
      `UPDATE users SET failed_logins = 5, locked_until = now() - interval '1 minute' WHERE id = 'usr_bob'`,
    );
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: 'typo' });
    const u = await h.db.one<{ failed_logins: number; locked_until: Date | null }>(
      `SELECT failed_logins, locked_until FROM users WHERE id = 'usr_bob'`,
    );
    expect(u).toMatchObject({ failed_logins: 1, locked_until: null });
    expect((await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).status).toBe(
      200,
    );
  });
  it('a security admin cannot disable, delete or sign out a super admin', async () => {
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ('tnt_demo0000000000000000000000000', 'usr_carol', 'security_admin') ON CONFLICT DO NOTHING`,
    );
    const c = new Client(h.app);
    await c.login('carol');
    expect((await c.patch('/api/users/usr_admin', { status: 'disabled' })).status).toBe(403);
    expect((await c.del('/api/users/usr_admin')).status).toBe(403);
    expect((await c.post('/api/users/usr_admin/revoke-sessions')).status).toBe(403);
    expect((await c.patch('/api/users/usr_bob', { displayName: 'Bob F.' })).status).toBe(200);
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
  });
});

describe('production configuration (per-app origins)', () => {
  it('refuses to start without an apps domain, or with the console inside it', () => {
    const env = { ...process.env };
    try {
      Object.assign(process.env, {
        NODE_ENV: 'production',
        DATABASE_URL: 'postgres://x',
        DNB_ENCRYPTION_KEY: Buffer.alloc(32).toString('base64'),
        PUBLIC_URL: 'https://access.example.com',
        DNB_DEMO_MODE: 'false',
      });
      delete process.env.DNB_APPS_DOMAIN;
      expect(() => loadConfig()).toThrow(/DNB_APPS_DOMAIN/);
      process.env.DNB_APPS_DOMAIN = 'example.com';
      expect(() => loadConfig()).toThrow(/must not be inside/);
      process.env.DNB_APPS_DOMAIN = 'apps.example.com';
      expect(loadConfig().appsDomain).toBe('apps.example.com');
    } finally {
      process.env = env;
    }
  });
  it('TOTP helper sanity', () => expect(totp('JBSWY3DPEHPK3PXP', 0)).toMatch(/^\d{6}$/));
});
