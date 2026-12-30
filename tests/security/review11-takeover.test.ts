/**
 * Step 1 of the 2026-12-15 review: account takeover. Each test names what it guards.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { Client, createHarness, type Harness, DEMO_DOMAIN, DEMO_PASSWORD, verifiedCheck } from '../helpers/harness.ts';
import { isSharedIssuer } from '../../apps/api/src/services/federation.ts';
import { issuerKey } from '../../apps/api/src/services/oidc.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: Server;
let issuer = '';
let nextClaims: Record<string, unknown> = {};
let lastNonce = '';
let tokenCalls = 0;
const jwt = (claims: object) => {
  const hd = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1' })).toString('base64url');
  const pl = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${hd}.${pl}.${sign('sha256', Buffer.from(`${hd}.${pl}`), privateKey).toString('base64url')}`;
};
const lastAudit = (action: string) =>
  h.db.one<{ result: string; reason: string | null; details: any }>(
    `SELECT result, reason, details FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY seq DESC LIMIT 1`,
    [T, action],
  );
/** Make the signed-in session of `c` older than the 30 minutes that sensitive changes need. */
const stale = (c: Client) =>
  h.db
    .query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions ORDER BY created_at DESC LIMIT 1)`,
    )
    .then(() => c);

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
    if (req.url === '/token') tokenCalls++;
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
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_t11', $1, 'Mock IdP', 'oidc', true, $2, 'dnb-client')`,
    [T, issuer],
  );
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  idp?.close();
  await h?.close();
});

/** Start at the provider; returns the browser, the authorization URL and the callback path we registered. */
async function startOidc(claims: Record<string, unknown>) {
  const c = new Client(h.app);
  const loc = new URL(String((await c.get('/api/auth/oidc/idp_t11/start')).headers.location));
  lastNonce = loc.searchParams.get('nonce')!;
  nextClaims = claims;
  return {
    c,
    loc,
    path: new URL(loc.searchParams.get('redirect_uri')!).pathname,
    state: loc.searchParams.get('state')!,
  };
}

describe('OIDC mix-up: one callback address per provider, and the issuer is checked', () => {
  it('the redirect URI names the organization and the issuer', async () => {
    const { path } = await startOidc({});
    expect(path).toBe(`/api/auth/oidc/callback/${T}/${issuerKey(issuer)}`);
  });
  it("an answer at another organization's address is refused", async () => {
    const claims = { sub: 'mix-1', email: `mix@${DEMO_DOMAIN}`, email_verified: true };
    const s = await startOidc(claims);
    expect(
      String(
        (
          await s.c.get(
            `/api/auth/oidc/callback/tnt_other000000000000000000000000/${issuerKey(issuer)}?code=a&state=${s.state}`,
          )
        ).headers.location,
      ),
    ).toMatch(/\/login\?error=/);
    expect(await lastAudit('auth.login')).toMatchObject({
      result: 'failure',
      reason: expect.stringContaining('mix-up'),
    });
  });
  it('an answer at the address of another provider of the same organization is refused, and its code is not sent on', async () => {
    const s = await startOidc({ sub: 'mix-3', email: `mix3@${DEMO_DOMAIN}`, email_verified: true });
    const r = await s.c.get(
      `/api/auth/oidc/callback/${T}/${issuerKey('https://login.corp.example')}?code=a&state=${s.state}`,
    );
    expect(String(r.headers.location)).toMatch(/\/login\?error=/);
    expect((await s.c.get('/api/auth/session')).body.user ?? null).toBeNull();
    expect(await lastAudit('auth.login')).toMatchObject({
      result: 'failure',
      reason: expect.stringContaining('mix-up'),
    });
    expect(tokenCalls).toBe(0);
    expect(issuerKey('https://login.corp.example/')).toBe(issuerKey('https://login.corp.example'));
  });
  it('an iss parameter from another provider is refused (RFC 9207)', async () => {
    const s = await startOidc({ sub: 'mix-2', email: `mix2@${DEMO_DOMAIN}`, email_verified: true });
    const r = await s.c.get(`${s.path}?code=a&state=${s.state}&iss=${encodeURIComponent('https://evil.example')}`);
    expect(String(r.headers.location)).toMatch(/\/login\?error=/);
    expect((await s.c.get('/api/auth/session')).body.user ?? null).toBeNull();
  });
});

describe('who may get a new account through single sign-on', () => {
  it('shared issuers are recognised', () => {
    expect(isSharedIssuer('https://accounts.google.com')).toBe(true);
    expect(isSharedIssuer('https://login.microsoftonline.com/common/v2.0')).toBe(true);
    expect(isSharedIssuer('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0')).toBe(true);
    expect(isSharedIssuer('https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0')).toBe(false);
    expect(isSharedIssuer('https://acme.okta.com')).toBe(false);
  });
  it("a provider's allowed domains limit new accounts; only super admins with a fresh sign-in change them", async () => {
    const bad = await admin.patch('/api/identity-providers/idp_t11', { allowedDomains: ['not a domain'] });
    expect(bad.status).toBe(400);
    const ok = await admin.patch('/api/identity-providers/idp_t11', { allowedDomains: ['Corp.Example'] });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    let s = await startOidc({ sub: 'dom-1', email: 'someone@elsewhere.example', email_verified: true });
    expect(String((await s.c.get(`${s.path}?code=a&state=${s.state}`)).headers.location)).toContain(
      'error=domain_not_allowed',
    );
    s = await startOidc({ sub: 'dom-2', email: 'new@corp.example', email_verified: true });
    expect(String((await s.c.get(`${s.path}?code=a&state=${s.state}`)).headers.location)).toBe(
      'http://localhost:5173/',
    );

    const sec = new Client(h.app);
    await sec.login('carol');
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_carol', 'security_admin') ON CONFLICT DO NOTHING`,
      [T],
    );
    const r = await sec.patch('/api/identity-providers/idp_t11', { allowedDomains: ['evil.example'] });
    expect(r.status).toBe(403);
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
    await h.db.query(`UPDATE identity_providers SET allowed_domains = '{}' WHERE id = 'idp_t11'`);
  });
});

describe('admin powers need a fresh MFA sign-in', () => {
  it('inviting an administrator, and creating a SCIM token, with a two-hour-old session', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    await stale(c);
    const inv = await c.post('/api/users/invite', {
      email: `newadmin@${DEMO_DOMAIN}`,
      displayName: 'New Admin',
      roles: ['security_admin'],
    });
    expect(inv.body?.error?.code, JSON.stringify(inv.body)).toBe('REAUTH_REQUIRED');
    const scim = await c.post('/api/scim-tokens', { name: 'Okta' });
    expect(scim.body?.error?.code, JSON.stringify(scim.body)).toBe('REAUTH_REQUIRED');
    const roles = await c.put('/api/users/usr_bob/roles', { roles: ['user', 'auditor'] });
    expect(roles.body?.error?.code).toBe('REAUTH_REQUIRED');
  });
});

describe('emergency sign-in can not hand out lasting access', () => {
  let bg: Client;
  beforeAll(async () => {
    const c = (await admin.post('/api/emergency-access', { label: 'Office safe' })).body;
    bg = new Client(h.app);
    await bg.get('/api/auth/session');
    expect(
      (
        await bg.post('/api/auth/emergency', {
          organization: c.organization,
          account: c.account,
          password: c.password,
          code: totp(c.totpSecret),
        })
      ).status,
    ).toBe(200);
  });
  it('no help-desk resets, connector enrollment or password links', async () => {
    const me = (await h.db.one<{ id: string }>(
      `SELECT id FROM users WHERE kind = 'break_glass' ORDER BY created_at DESC LIMIT 1`,
    ))!.id;
    // With a verified check, so that only the emergency session is a reason to refuse; and said so.
    const check = (purpose: 'mfa_reset' | 'mfa_setup' | 'password_reset') =>
      verifiedCheck(h.db, 'usr_alice', me, purpose);
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_alice'`);
    for (const r of [
      await bg.post('/api/users/usr_alice/identity-checks', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'checked their ID in person',
      }),
      await bg.post('/api/identity-checks/idc_x/code', { code: '123456' }),
      await bg.post('/api/users/usr_alice/reset-mfa', { identityCheckId: await check('mfa_reset') }),
      await bg.post('/api/users/usr_alice/mfa-setup-link', { identityCheckId: await check('mfa_setup') }),
      await bg.post('/api/users/usr_alice/password-reset-link', { identityCheckId: await check('password_reset') }),
      await bg.post('/api/users/usr_alice/end-recovery'),
      await bg.del('/api/users/usr_alice/sso-link'),
      await bg.post('/api/connector-groups/cg_hq/enrollment-token', {}),
    ]) {
      expect(r.status).toBe(403);
      expect(r.body.error.message).toMatch(/^Emergency sessions cannot/);
    }
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_alice'`);
  });
});

describe('locks and sessions', () => {
  it('signing in again ends the session the browser had before', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    const first = await h.db.one<{ id: string }>(
      `SELECT id FROM user_sessions WHERE user_id = 'usr_alice' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
    );
    await c.login('alice');
    expect(
      await h.db.one(`SELECT revoked_at IS NOT NULL AS ended FROM user_sessions WHERE id = $1`, [first!.id]),
    ).toEqual({ ended: true });
  });
  it('a correct MFA code does not open an account locked for wrong codes meanwhile', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect(
      (await c.post('/api/auth/login', { email: `dave@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).body.mfaRequired,
    ).toBe(true);
    await h.db.query(
      `UPDATE users SET mfa_last_step = NULL, mfa_locked_until = now() + interval '15 minutes' WHERE id = 'usr_dave'`,
    );
    const code = (await c.get(`/api/dev/mfa-code?email=dave@${DEMO_DOMAIN}`)).body.code;
    expect((await c.post('/api/auth/mfa', { code })).status).toBe(401);
    expect((await c.get('/api/auth/session')).body.user ?? null).toBeNull();
    await h.db.query(`UPDATE users SET mfa_locked_until = NULL, mfa_failures = 0 WHERE id = 'usr_dave'`);
  });
  it('the right password does not open a locked account', async () => {
    await h.db.query(`UPDATE users SET locked_until = now() + interval '15 minutes' WHERE id = 'usr_bob'`);
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).status).not.toBe(
      200,
    );
    await h.db.query(`UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = 'usr_bob'`);
  });
});

describe('self-service recovery is limited per account', () => {
  it('after five starts in a day, recovery pauses and the security team hears of it', async () => {
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, purpose, method, status, expires_at)
                      SELECT 'idc_lim' || g, $1, 'usr_alice', 'self_recovery', 'email', 'cancelled', now() FROM generate_series(1, 5) g`,
      [T],
    );
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect(
      (await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).body.mfaRequired,
    ).toBe(true);
    const r = await c.post('/api/auth/recovery/start');
    expect(r.status, JSON.stringify(r.body)).toBe(409);
    expect(r.body.error.details.reason).toBe('RECOVERY_PAUSED');
    expect(await lastAudit('user.recovery_paused')).toMatchObject({ result: 'failure' });
    expect(
      await h.db.one(
        `SELECT count(*)::int AS n FROM risk_signals WHERE user_id = 'usr_alice' AND kind = 'recovery_attempts' AND resolved_at IS NULL`,
      ),
    ).toEqual({ n: 1 });
    await h.db.query(`DELETE FROM identity_checks WHERE id LIKE 'idc_lim%'`);
  });
});

describe('passwords', () => {
  const NEW = 'a-new-long-passphrase-42';
  it('changing your own password needs the current one, and signs you out everywhere else', async () => {
    const other = new Client(h.app);
    await other.login('bob');
    const me = new Client(h.app);
    await me.login('bob');
    expect(
      (await me.post('/api/auth/password', { currentPassword: 'wrong-password-123', newPassword: NEW })).status,
    ).toBe(400);
    expect(
      (await me.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: 'contains-bob-name-1' }))
        .status,
    ).toBe(400);
    const r = await me.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: NEW });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body.otherSessionsEnded).toBeGreaterThanOrEqual(1);
    expect((await other.get('/api/auth/session')).body.user ?? null).toBeNull();
    expect((await me.get('/api/auth/session')).body.user.email).toBe(`bob@${DEMO_DOMAIN}`);
    expect(await lastAudit('user.password_changed')).toMatchObject({ result: 'success' });
  });
  it('with a second factor, a stale session can not change the password', async () => {
    const c = new Client(h.app);
    await c.login('erin');
    await stale(c);
    expect(
      (await c.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: NEW })).body.error.code,
    ).toBe('REAUTH_REQUIRED');
  });
  it('help-desk reset: only after an identity check, the link works once, and ends every session', async () => {
    const erin = new Client(h.app);
    await erin.login('erin');
    expect(
      (await admin.post('/api/users/usr_erin/password-reset-link', { identityCheckId: 'idc_none' })).status,
    ).not.toBe(200);
    const check = await verifiedCheck(h.db, 'usr_erin', 'usr_admin', 'password_reset');
    const link = await admin.post('/api/users/usr_erin/password-reset-link', { identityCheckId: check });
    expect(link.status, JSON.stringify(link.body)).toBe(200);
    const token = new URLSearchParams(new URL(link.body.resetUrl).hash.slice(1)).get('token')!;
    expect(new URL(link.body.resetUrl).pathname).toBe('/reset-password');
    const anon = new Client(h.app);
    expect((await anon.post('/api/auth/password-reset', { token, password: NEW })).status).toBe(200);
    expect((await anon.post('/api/auth/password-reset', { token, password: `${NEW}-2` })).status).toBe(404);
    expect((await erin.get('/api/auth/session')).body.user ?? null).toBeNull();
    expect(await h.db.one(`SELECT recovery_until > now() AS waiting FROM users WHERE id = 'usr_erin'`)).toEqual({
      waiting: true,
    });
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await c.post('/api/auth/login', { email: `erin@${DEMO_DOMAIN}`, password: NEW })).status).toBe(200);
  });
});
