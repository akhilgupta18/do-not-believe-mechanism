import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { Client, createHarness, FakeConnector, DEMO_DOMAIN, verifiedCheck, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { redact } from '../../apps/api/src/lib/audit.ts';
import { redactQuery } from '../../apps/api/src/services/proxy/rules.ts';

const T = 'tnt_demo0000000000000000000000000';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let h: Harness;
let admin: Client;
const servers: Server[] = [];
let claims: Record<string, unknown> = {};
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const provider = async () => {
  let issuer = '';
  const s = createServer((req, res) => {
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
  servers.push(s);
  await new Promise<void>((r) => {
    s.listen(0, '127.0.0.1', () => r());
  });
  issuer = `http://127.0.0.1:${(s.address() as { port: number }).port}`;
  return issuer;
};
const sso = async (id: string, cl: Record<string, unknown>, q = '', c = new Client(h.app)) => {
  const u = new URL(String((await c.get(`/api/auth/oidc/${id}/start${q}`)).headers.location));
  claims = { nonce: u.searchParams.get('nonce'), ...cl };
  const r = await c.get(
    `${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`,
  );
  return { c, location: String(r.headers.location), who: (await c.get('/api/auth/session')).body.user };
};
beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  for (const s of servers) s.close();
  await h?.close();
});

/** Accounts and providers: fixes of the review of 2026-12-24. */
describe('accounts and providers', () => {
  it('the fifth recovery of a day works (limit is five starts)', async () => {
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, purpose, method, status, expires_at) SELECT 'idc_l' || g, $1, 'usr_alice', 'self_recovery', 'email', 'cancelled', now() FROM generate_series(1, 4) g`,
      [T],
    );
    const c = new Client(h.app);
    await c.login('alice', { mfa: false });
    const s = await c.post('/api/auth/recovery/start');
    expect(s.status, JSON.stringify(s.body)).toBe(201);
    const code = (await c.get(`/api/dev/identity-code?email=alice@${DEMO_DOMAIN}`)).body.code;
    const r = await c.post('/api/auth/recovery/code', { code });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
  });

  it('another issuer with the same subject must not open the account linked at the old one', async () => {
    const one = await provider();
    const two = await provider();
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_b', $1, 'B', 'oidc', true, $2, 'c')`,
      [T, one],
    );
    expect((await sso('idp_b', { sub: '7', email: 'first@corp.example', email_verified: true })).who.email).toBe(
      'first@corp.example',
    );
    const p = await admin.patch('/api/identity-providers/idp_b', { issuerUrl: two });
    expect(p.status, JSON.stringify(p.body)).toBe(200);
    await sso('idp_b', { sub: '1', email: 'x@corp.example', email_verified: true }, '?test=1', admin);
    expect((await admin.patch('/api/identity-providers/idp_b', { enabled: true })).status).toBe(200);
    const id = (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = 'first@corp.example'`))!.id;
    expect(p.body.unlinked).toBe(1);
    const old = await sso('idp_b', { sub: '99', email: 'first@corp.example', email_verified: true });
    expect(old.who?.id).toBe(id); // linked again by email

    const other = await sso('idp_b', { sub: '7', email: 'second@corp.example', email_verified: true });

    expect(other.who?.id).not.toBe(id);
  });

  it('an administrator who came through a vouched provider has some way to a strong sign-in', async () => {
    const iss = await provider();
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, trust_mfa) VALUES ('idp_c', $1, 'C', 'oidc', true, $2, 'c', true)`,
      [T, iss],
    );
    const { c, who } = await sso('idp_c', { sub: 'c1', email: 'newadmin@corp.example', email_verified: true });
    expect((await admin.put(`/api/users/${who.id}/roles`, { roles: ['user', 'security_admin'] })).status).toBe(200);
    expect((await c.post('/api/auth/passkeys/register/options')).status).toBe(403);
    const link = await admin.post(`/api/users/${who.id}/mfa-setup-link`, {
      identityCheckId: await verifiedCheck(h.db, who.id, 'usr_admin', 'mfa_setup'),
    });
    expect(link.status, link.text).toBe(200);
    const setupToken = new URLSearchParams(new URL(link.body.setupUrl).hash.slice(1)).get('mfa-setup');
    expect((await c.post('/api/auth/mfa/setup-link', { setupToken: 'dnbms_wrong-wrong' })).status).toBe(403);
    expect((await c.post('/api/auth/mfa/setup-link', { setupToken })).status).toBe(200);
    const auth = new SoftAuthenticator('http://localhost:5173');
    const o = await c.post('/api/auth/passkeys/register/options');
    expect(o.status, o.text).toBe(200);
    expect(
      (await c.post('/api/auth/passkeys/register/verify', { response: auth.create(o.body), name: 'First' })).status,
    ).toBe(201);
    expect((await c.post('/api/auth/passkeys/register/options')).status).toBe(403); // the first one only
    expect(
      (
        await (
          await sso('idp_c', { sub: 'c2', email: 'other@corp.example', email_verified: true })
        ).c.post('/api/auth/mfa/setup-link', { setupToken })
      ).status,
    ).toBe(403);
  });

  it('a passkey being added does not survive a reset that finished meanwhile', async () => {
    const thief = new Client(h.app);
    await thief.login('carol');
    const auth = new SoftAuthenticator('http://localhost:5173');
    const o = await thief.post('/api/auth/passkeys/register/options');
    expect(o.status).toBe(200);
    const check = await verifiedCheck(h.db, 'usr_carol', 'usr_admin', 'mfa_reset');
    const db = h.db as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const own = Object.hasOwn(db, 'one');
    const orig = db.one!;
    let hit!: () => void;
    let go!: () => void;
    const reached = new Promise<void>((r) => {
      hit = r;
    });
    const gate = new Promise<void>((r) => {
      go = r;
    });
    db.one = async function (...a: unknown[]) {
      const v = await orig.apply(this, a);
      if (String(a[0]).startsWith('DELETE FROM webauthn_challenges')) {
        if (own) db.one = orig;
        else delete db.one;
        hit();
        await gate;
      }
      return v;
    };
    const add = thief.post('/api/auth/passkeys/register/verify', { response: auth.create(o.body), name: 'Thief' });
    await reached;
    const reset = await admin.post('/api/users/usr_carol/reset-mfa', { identityCheckId: check });
    expect(reset.status, JSON.stringify(reset.body)).toBe(200);
    go();
    const added = await add;
    const k = new Client(h.app);
    await k.get('/api/auth/session');
    const lo = await k.post('/api/auth/passkeys/login/options');
    const l = await k.post('/api/auth/passkeys/login/verify', { response: auth.get(lo.body) });
    expect(l.status).not.toBe(200);
  });

  it('a silent sign-in at a provider that sends no auth_time is not "recent"', async () => {
    const iss = await provider();
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_f', $1, 'F', 'oidc', true, $2, 'c')`,
      [T, iss],
    );
    const { c } = await sso('idp_f', {
      sub: 'f1',
      email: 'silent@corp.example',
      email_verified: true,
      amr: ['pwd', 'mfa'],
    });
    const r = await c.post('/api/auth/passkeys/register/options');
    expect(r.status).toBe(403);
  });

  it('two first sign-ins of one person at the same moment both work', async () => {
    const iss = await provider();
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_h', $1, 'H', 'oidc', true, $2, 'c')`,
      [T, iss],
    );
    const { resolveFederatedUser } = await import('../../apps/api/src/services/federation.ts');
    const p = {
      idp: { id: 'idp_h', tenant_id: T, name: 'H' },
      subject: 'h1',
      email: 'twice@corp.example',
      name: 'T',
      emailVerified: true,
      mappedGroups: [],
    };
    const r = await Promise.allSettled([resolveFederatedUser(h.app.deps, p), resolveFederatedUser(h.app.deps, p)]);
    expect(r.every((x) => x.status === 'fulfilled')).toBe(true);
  });

  it('with passwords off, an emergency session can switch off the only provider (someone took it over)', async () => {
    await h.db.query(`UPDATE identity_providers SET enabled = false`);
    await h.db.query(`UPDATE identity_providers SET enabled = true WHERE id = 'idp_c'`);
    const c = (await admin.post('/api/emergency-access', {})).body;
    await h.db.query(
      `UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || '{"localLoginEnabled": false}'::jsonb WHERE id = $1`,
      [T],
    );
    const k = new Client(h.app);
    await k.get('/api/auth/session');
    expect(
      (
        await k.post('/api/auth/emergency', {
          organization: c.organization,
          account: c.account,
          password: c.password,
          code: totp(c.totpSecret),
        })
      ).status,
    ).toBe(200);
    const r = await k.patch('/api/identity-providers/idp_c', { enabled: false });
    const s = await k.patch('/api/settings', { localLoginEnabled: true });
    expect(r.status).toBe(200);
  });

  it('switching a provider off can sign out its people; deleting it takes back its word about second factors', async () => {
    const iss = await provider();
    await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled": true}'::jsonb WHERE id = $1`, [
      T,
    ]);
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, trust_mfa) VALUES ('idp_x', $1, 'X', 'oidc', true, $2, 'c', true), ('idp_y', $1, 'Y', 'oidc', true, $2, 'c', true)`,
      [T, iss],
    );
    const x = await sso('idp_x', { sub: 'x1', email: 'x1@corp.example', email_verified: true });
    const y = await sso('idp_y', { sub: 'y1', email: 'y1@corp.example', email_verified: true });
    const user = async (c: Client) => (await c.get('/api/auth/session')).body.user;
    expect((await admin.patch('/api/identity-providers/idp_x', { enabled: false })).body.signedOut).toBe(0);
    expect(await user(x.c)).toBeTruthy();
    expect((await admin.patch('/api/identity-providers/idp_x', { enabled: false, signOut: true })).body.signedOut).toBe(
      1,
    );
    expect(await user(x.c)).toBeNull();
    expect((await user(y.c)).authStrength).toBe('mfa');
    expect((await admin.del('/api/identity-providers/idp_y')).status).toBe(200);
    expect((await user(y.c)).authStrength).toBe('password');
  });
  it('lasting power needs a recent sign-in: AI agents, their credentials, and weaker settings', async () => {
    const old = new Client(h.app);
    await old.login('admin');
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '5 hours' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    const ag = await admin.post('/api/agents', { name: 'Fresh' });
    expect(ag.status).toBe(201);
    for (const r of [
      await old.post('/api/agents', { name: 'Stale' }),
      await old.post(`/api/agents/${ag.body.id}/credentials`),
      await old.patch(`/api/agents/${ag.body.id}`, { requireDpop: false }),
      await old.patch('/api/settings', { enforceGuardrails: false }),
      await old.patch('/api/settings', { recoveryCooloffHours: 0 }),
    ])
      expect([r.status, r.body.error.code]).toEqual([403, 'REAUTH_REQUIRED']);
    expect((await old.patch('/api/settings', { supportContact: 'help@corp.example' })).status).toBe(200);
    expect((await admin.patch('/api/settings', { recoveryCooloffHours: 0 })).status).toBe(200);
    expect(
      await h.db.one(
        `SELECT reason FROM audit_events WHERE action = 'settings.protection_loosened' ORDER BY seq DESC LIMIT 1`,
      ),
    ).toMatchObject({ reason: expect.stringContaining('waiting time after a reset') });
  });
  it("the idle time-out closes apps too, and an app request doesn't wake an idle session", async () => {
    const f = new FakeConnector(h.app);
    await f.register(h.enrollmentToken);
    await f.heartbeat();
    f.start();
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await c.openApp('app_wiki');
    f.stop();
    await h.db.query(
      `UPDATE user_sessions SET last_seen_at = now() - interval '61 minutes' WHERE user_id = 'usr_alice'`,
    );
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now + 61 * 60_000);
    try {
      await h.db.query(`UPDATE access_sessions SET expires_at = now() + interval '5 hours'`);
      const r = await h.app.inject({
        method: 'GET',
        url: '/',
        headers: { host: 'wiki.apps.localhost:8080', cookie: c.cookieHeader() },
      });
      expect(r.statusCode).toBe(302);
    } finally {
      clock.mockRestore();
    }
    expect(
      (await h.db.one<{ idle: boolean }>(
        `SELECT bool_and(last_seen_at < now() - interval '60 minutes') AS idle FROM user_sessions WHERE user_id = 'usr_alice'`,
      ))!.idle,
    ).toBe(true);
  });
  it('audit details keep dates, counts and ids; a query without names is hidden whole', () => {
    const at = new Date('2026-01-02T03:04:05Z');
    expect(
      redact({ at, tokensRevoked: 3, tokenId: `atk_${'a'.repeat(32)}`, token: 'secret', clientSecret: 'x' }),
    ).toEqual({
      at,
      tokensRevoked: 3,
      tokenId: `atk_${'a'.repeat(32)}`,
      token: '[REDACTED]',
      clientSecret: '[REDACTED]',
    });
    expect(redactQuery('/x?abc-secret')).toBe('/x?…');
    expect(redactQuery('/x?a=1&b=2')).toBe('/x?a=…&b=…');
  });
});
