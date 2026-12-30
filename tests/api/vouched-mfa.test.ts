import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { mfaSessionCount } from '../../apps/api/src/services/identityChecks.ts';
import { canVouchForMfa, mfaVouched } from '../../apps/api/src/services/federation.ts';

/** "Everyone who signs in here has used a second factor": for providers that don't report it (docs/guides/single-sign-on.md). */
const T = 'tnt_demo0000000000000000000000000';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: Server;
let issuer = '';
let claims: Record<string, unknown> = {};
let h: Harness;
let admin: Client;
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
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
    const body = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ iss: issuer, aud: 'c', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300, ...claims })}`;
    res.end(
      JSON.stringify({ id_token: `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}` }),
    );
  });
  await new Promise<void>((r) => {
    idp.listen(0, '127.0.0.1', () => r());
  });
  issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
  h = await createHarness({ allowPrivateIdpUrls: true });
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, allowed_domains) VALUES
    ('idp_q', $1, 'Quiet SSO', 'oidc', true, $2, 'c', '{}'), ('idp_goog', $1, 'Google', 'oidc', true, 'https://accounts.google.com', 'c', '{acme.example}'),
    ('idp_ms', $1, 'Microsoft', 'oidc', true, 'https://login.microsoftonline.com/common/v2.0', 'c', '{}')`,
    [T, issuer],
  );
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled) VALUES ('idp_s', $1, 'ADFS', 'saml', true)`,
    [T],
  );
  await h.db.query(
    `UPDATE users SET idp_id = 'idp_q', external_id = 'q-' || id WHERE id IN ('usr_alice', 'usr_admin')`,
  );
});
afterAll(async () => {
  idp?.close();
  await h?.close();
});
beforeEach(async () => {
  admin = new Client(h.app);
  await admin.login('admin');
  await h.db.query(`UPDATE identity_providers SET trust_mfa = (id = 'idp_q')`);
});

async function signIn(who = 'alice', extra: Record<string, unknown> = {}) {
  const c = new Client(h.app);
  const u = new URL(String((await c.get('/api/auth/oidc/idp_q/start')).headers.location));
  claims = {
    sub: `q-usr_${who}`,
    email: `${who}@${DEMO_DOMAIN}`,
    email_verified: true,
    nonce: u.searchParams.get('nonce'),
    ...extra,
  };
  await c.get(`${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`);
  return c;
}
const strength = async (c: Client) => (await c.get('/api/auth/session')).body.user?.authStrength;

describe('a provider that requires a second factor but does not say so', () => {
  it('counts as password only, until a super admin says otherwise; then it counts as MFA, and the log says why', async () => {
    await h.db.query(`UPDATE identity_providers SET trust_mfa = false`);
    expect(await strength(await signIn())).toBe('password');
    expect((await admin.patch('/api/identity-providers/idp_q', { trustMfa: true })).status).toBe(200);
    expect(await strength(await signIn())).toBe('mfa');
    const log = await h.db.one<{ details: Record<string, unknown> }>(
      `SELECT details FROM audit_events WHERE action = 'auth.login' AND result = 'success' ORDER BY seq DESC LIMIT 1`,
    );
    expect(log!.details).toMatchObject({ authStrength: 'mfa', mfaVouched: true });
  });
  it('a provider that does report is believed, whatever was said about it', async () => {
    expect(await strength(await signIn('alice', { amr: ['pwd'] }))).toBe('password');
    expect(await strength(await signIn('alice', { amr: [] }))).toBe('password');
    expect(await strength(await signIn('alice', { amr: ['hwk'] }))).toBe('password'); // a key alone is one factor
    expect(await strength(await signIn('alice', { amr: ['otp'] }))).toBe('password');
    expect(await strength(await signIn('alice', { amr: ['pwd', 'otp'] }))).toBe('mfa');
    expect(await strength(await signIn('alice', { amr: ['fido', 'mfa'] }))).toBe('phishing_resistant');
  });
  it('is not enough for sensitive changes: nobody knows when the second factor was used', async () => {
    const c = await signIn('admin');
    expect(await strength(c)).toBe('mfa');
    const r = await c.patch('/api/identity-providers/idp_goog', { trustMfa: true });
    expect(r.status, r.text).toBe(403);
    expect(r.body.error.message).toMatch(/passkey/);
    expect((await c.post('/api/auth/passkeys/register/options')).status).toBe(403);
    expect(
      (
        await (
          await signIn('admin', { amr: ['mfa'], auth_time: Math.floor(Date.now() / 1000) })
        ).post('/api/auth/passkeys/register/options')
      ).status,
    ).toBe(200);
  });
  it('does not prove to the help desk that the person still holds a second factor', async () => {
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_alice'`);
    await signIn();
    expect(await mfaSessionCount(h.db, 'usr_alice', 60)).toBe(0);
    await signIn('alice', { amr: ['mfa'] });
    expect(await mfaSessionCount(h.db, 'usr_alice', 60)).toBe(1);
    const c = await signIn();
    expect((await c.get('/api/auth/session')).body.user.mfaVouched).toBe(true);
    expect(
      (await c.post('/api/portal/identity-checks/none/decision', { approve: true })).body.error.details.reason,
    ).toBe('MFA_SESSION_REQUIRED');
    await h.db.query(`UPDATE users SET mfa_enrolled = true WHERE id = 'usr_alice'`);
    expect((await c.post('/api/portal/devices/dev_alice_mbp/report-lost')).status).toBe(403);
  });
  it('taken back, it ends for people who are signed in on that word, and for nobody else', async () => {
    const c = await signIn();
    const own = await signIn('alice', { amr: ['mfa'] });
    expect((await admin.patch('/api/identity-providers/idp_q', { trustMfa: false })).status).toBe(200);
    expect(await strength(c)).toBe('password');
    expect(await strength(own)).toBe('mfa');
    expect(await strength(admin)).toBe('mfa');
  });
  it('does not carry over to another provider address', async () => {
    const id = 'idp_q';
    await h.db.query(`UPDATE users SET idp_id = 'idp_q' WHERE id = 'usr_alice'`);
    expect((await admin.patch(`/api/identity-providers/${id}`, { clientId: 'other' })).status).toBe(200);
    expect(
      (await h.db.one<{ t: boolean }>(`SELECT trust_mfa AS t FROM identity_providers WHERE id = $1`, [id]))!.t,
    ).toBe(false);
    await h.db.query(`UPDATE identity_providers SET client_id = 'c', enabled = true WHERE id = $1`, [id]);
  });
  it('the test login shows whether the provider reports it', async () => {
    const r = await admin.post('/api/identity-providers/idp_q/test');
    const u = new URL(String((await admin.get(r.body.testUrl)).headers.location));
    claims = { sub: 't', email: `t@${DEMO_DOMAIN}`, nonce: u.searchParams.get('nonce') };
    await admin.get(
      `${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`,
    );
    expect((await admin.get('/api/identity-providers/idp_q')).body.last_test_result).toMatchObject({
      ok: true,
      authStrength: 'mfa',
      mfaVouched: true,
      mfaReported: false,
    });
  });
});

describe('who may say it, and about whom', () => {
  it('only a super admin', async () => {
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_alice', 'security_admin')`,
      [T],
    );
    const alice = new Client(h.app);
    await alice.login('alice');
    const r = await alice.patch('/api/identity-providers/idp_q', { trustMfa: false });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_alice' AND role_key = 'security_admin'`);
    expect(r.status).toBe(403);
    expect(r.body.error.message).toMatch(/super admin/i);
  });
  it("at Google, only accounts of the company's own Workspace", async () => {
    await h.db.query(`UPDATE identity_providers SET trust_mfa = true WHERE id = 'idp_goog'`);
    expect(await mfaVouched(h.db, 'idp_goog', 'ACME.example')).toBe(true);
    for (const hd of [undefined, 'evil.example', '', 1])
      expect(await mfaVouched(h.db, 'idp_goog', hd), String(hd)).toBe(false);
    await h.db.query(`UPDATE identity_providers SET allowed_domains = '{}' WHERE id = 'idp_goog'`);
    expect(await mfaVouched(h.db, 'idp_goog', 'unknown.example')).toBe(false);
  });
  it("not about an address that signs in any company's accounts, nor about SAML", async () => {
    for (const id of ['idp_ms', 'idp_s'])
      expect((await admin.patch(`/api/identity-providers/${id}`, { trustMfa: true })).status, id).toBe(400);
    await h.db.query(`UPDATE identity_providers SET trust_mfa = true WHERE id = 'idp_ms'`);
    expect(await mfaVouched(h.db, 'idp_ms', undefined)).toBe(false);
    expect(canVouchForMfa('https://accounts.google.com')).toBe(true);
    expect(canVouchForMfa('https://acme.okta.com')).toBe(true);
    expect(
      (
        await admin.post('/api/identity-providers', {
          name: 'M',
          kind: 'oidc',
          issuerUrl: 'https://login.microsoftonline.com/common/v2.0',
          clientId: 'c',
          trustMfa: true,
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await admin.post('/api/identity-providers', {
          name: 'Own',
          kind: 'oidc',
          issuerUrl: issuer,
          clientId: 'c2',
          trustMfa: true,
        })
      ).status,
    ).toBe(201);
  });
});
