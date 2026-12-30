import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';

/** Linking an account to single sign-on from the Security page: the only way for administrators (docs/guides/single-sign-on.md). */
const T = 'tnt_demo0000000000000000000000000';
const ADMIN = `admin@${DEMO_DOMAIN}`;
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: Server;
let issuer = '';
let claims: Record<string, unknown> = {};
let h: Harness;
let admin: Client;
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const LINKED = 'http://localhost:5173/portal/security?sso=linked';
const failed = (code: string) => `http://localhost:5173/portal/security?sso_error=${code}`;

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
      return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1' }] }));
    const body = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ iss: issuer, aud: 'c', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300, amr: ['mfa'], ...claims })}`;
    res.end(
      JSON.stringify({ id_token: `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}` }),
    );
  });
  await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
  issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
  h = await createHarness({ allowPrivateIdpUrls: true });
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_a', $1, 'Acme SSO', 'oidc', true, $2, 'c'), ('idp_b', $1, 'Other SSO', 'oidc', true, $2, 'c'), ('idp_off', $1, 'Off', 'oidc', false, $2, 'c')`,
    [T, issuer],
  );
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  idp?.close();
  await h?.close();
});

/** The provider's side of the flow, then our callback in the browser `c`. */
async function callback(c: Client, url: string, who: Record<string, unknown>) {
  const u = new URL(url);
  claims = { ...who, nonce: u.searchParams.get('nonce') };
  return String(
    (
      await c.get(
        `${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`,
      )
    ).headers.location,
  );
}
async function link(c: Client, who: Record<string, unknown>, providerId = 'idp_a') {
  const r = await c.post('/api/auth/sso-link', { providerId });
  expect(r.status, r.text).toBe(200);
  return callback(c, r.body.url, who);
}
async function signIn(who: Record<string, unknown>, providerId = 'idp_a') {
  const c = new Client(h.app);
  const start = await c.get(`/api/auth/oidc/${providerId}/start`);
  return {
    location: await callback(c, String(start.headers.location), who),
    user: (await c.get('/api/auth/session')).body.user,
  };
}
const identity = (id = 'usr_admin') => h.db.one(`SELECT idp_id, external_id FROM users WHERE id = $1`, [id]);

describe('link my account to single sign-on', () => {
  it('passwords cannot be turned off while no super admin can sign in with single sign-on', async () => {
    const r = await admin.patch('/api/settings', { localLoginEnabled: false });
    expect(r.status).toBe(400);
    expect(r.body.error.message).toMatch(/No super admin can sign in with single sign-on/);
  });

  it('refuses another email address, and links nothing', async () => {
    expect(await link(admin, { sub: 'mallory', email: 'mallory@corp.test', email_verified: true })).toBe(
      failed('link_email_mismatch'),
    );
    expect(await identity()).toEqual({ idp_id: null, external_id: null });
    expect(await h.db.one(`SELECT 1 FROM users WHERE email = 'mallory@corp.test'`)).toBeUndefined();
    expect(
      await h.db.one(`SELECT result FROM audit_events WHERE action = 'user.idp_linked' ORDER BY seq DESC LIMIT 1`),
    ).toEqual({ result: 'failure' });
  });

  it('needs a recent MFA sign-in, the CSRF token, a provider that is on, and no emergency session', async () => {
    expect(
      (await admin.req('POST', '/api/auth/sso-link', { providerId: 'idp_a' }, { 'x-csrf-token': '' })).status,
    ).toBe(403);
    expect((await admin.post('/api/auth/sso-link', { providerId: 'idp_off' })).status).toBe(404);
    expect((await new Client(h.app).get('/api/auth/sso-link')).status).toBe(401);
    const old = new Client(h.app);
    await old.login('admin');
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    expect((await old.post('/api/auth/sso-link', { providerId: 'idp_a' })).body.error.code).toBe('REAUTH_REQUIRED');
    const e = (await admin.post('/api/emergency-access', { label: 'Safe' })).body;
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    expect(
      (
        await bg.post('/api/auth/emergency', {
          organization: e.organization,
          account: e.account,
          password: e.password,
          code: totp(e.totpSecret),
        })
      ).status,
    ).toBe(200);
    expect((await bg.post('/api/auth/sso-link', { providerId: 'idp_a' })).status).toBe(403);
    expect((await bg.get('/api/auth/sso-link')).body).toEqual({ linked: null, providers: [] });
  });

  it('a session that ended in the meantime links nothing', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.post('/api/auth/sso-link', { providerId: 'idp_a' });
    await h.db.query(
      `UPDATE user_sessions SET revoked_at = now() WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1)`,
    );
    expect(await callback(c, r.body.url, { sub: 'ada', email: ADMIN })).toBe(failed('sso_expired'));
    expect(await identity()).toEqual({ idp_id: null, external_id: null });
  });

  it('links an administrator (no email_verified needed: both sides are proven), who can then sign in and turn passwords off', async () => {
    expect((await signIn({ sub: 'ada', email: ADMIN, email_verified: true })).location).toMatch(
      /error=admin_link_refused$/,
    );
    expect(await link(admin, { sub: 'ada', email: ADMIN.toUpperCase() })).toBe(LINKED);
    expect((await admin.get('/api/auth/sso-link')).body).toEqual({
      linked: { id: 'idp_a', name: 'Acme SSO', enabled: true },
      providers: [
        { id: 'idp_a', name: 'Acme SSO' },
        { id: 'idp_b', name: 'Other SSO' },
      ],
    });
    expect(
      await h.db.one(
        `SELECT result, actor_label, details->>'by' AS by FROM audit_events WHERE action = 'user.idp_linked' ORDER BY seq DESC LIMIT 1`,
      ),
    ).toEqual({ result: 'success', actor_label: ADMIN, by: 'self' });
    expect((await signIn({ sub: 'ada', email: ADMIN })).user).toMatchObject({
      email: ADMIN,
      roles: expect.arrayContaining(['super_admin']),
    });
    expect((await admin.patch('/api/settings', { localLoginEnabled: false })).status).toBe(200);
  });

  it('with passwords off, the only provider super admins use cannot be turned off, even if another one is on', async () => {
    const r = await admin.patch('/api/identity-providers/idp_a', { enabled: false });
    expect(r.status).toBe(409);
    expect(r.body.error.message).toMatch(/Super admins sign in only with this/);
    expect((await admin.del('/api/identity-providers/idp_a')).status).toBe(409);
  });

  it('an identity that belongs to someone else is refused; moving to another provider replaces the link', async () => {
    await h.db.query(`UPDATE users SET idp_id = 'idp_b', external_id = 'taken' WHERE id = 'usr_bob'`);
    expect(await link(admin, { sub: 'taken', email: ADMIN }, 'idp_b')).toBe(failed('identity_conflict'));
    expect(await identity()).toEqual({ idp_id: 'idp_a', external_id: 'ada' });
    expect(await link(admin, { sub: 'ada-b', email: ADMIN }, 'idp_b')).toBe(LINKED);
    expect((await signIn({ sub: 'ada-b', email: ADMIN }, 'idp_b')).user?.email).toBe(ADMIN);
    expect((await signIn({ sub: 'ada', email: ADMIN, email_verified: true })).user).toBeNull();
    expect((await admin.patch('/api/identity-providers/idp_a', { enabled: false })).status).toBe(200);
  });

  it('cancelling at the provider returns to the Security page', async () => {
    const u = new URL((await admin.post('/api/auth/sso-link', { providerId: 'idp_b' })).body.url);
    expect(
      (
        await admin.get(
          `${new URL(u.searchParams.get('redirect_uri')!).pathname}?error=access_denied&state=${u.searchParams.get('state')}`,
        )
      ).headers.location,
    ).toBe(failed('sso_failed'));
  });
});
