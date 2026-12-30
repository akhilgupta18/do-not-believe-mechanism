/**
 * Step 3 of the 2026-12-15 review: lock-outs, passkeys, resets, identity providers, SCIM and what each role sees.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  clearOfMinuteEnd,
  Client,
  createHarness,
  FakeConnector,
  type Harness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  verifiedCheck,
} from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
import { claim, tokenAuth } from '../../apps/api/src/services/oidc.ts';
import { authnInstant, parseIdpMetadata, xmlText } from '../../apps/api/src/services/saml.ts';
import { attrPath } from '../../apps/api/src/routes/scim.ts';
import { riskScore } from '../../apps/api/src/services/context.ts';

const T = 'tnt_demo0000000000000000000000000';
const ORIGIN = 'http://localhost:5173';
let h: Harness;
let admin: Client;
let fc: FakeConnector;
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const count = async (sql: string, p: unknown[] = []) =>
  (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM (${sql}) x`, p))!.n;

// ---- a mock OpenID provider whose discovery, token answer and id_token claims each test can change ----------------
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
let idp: Server;
let issuer = '';
let claims: Record<string, unknown> = {};
let nonce = '';
const authMethods: string[] | undefined = undefined;
let tokenHeaders: IncomingHttpHeaders = {};
let tokenBody = '';
const jwt = (c: object) => {
  const hd = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1' })).toString('base64url');
  const pl = Buffer.from(JSON.stringify(c)).toString('base64url');
  return `${hd}.${pl}.${sign('sha256', Buffer.from(`${hd}.${pl}`), privateKey).toString('base64url')}`;
};

beforeAll(async () => {
  idp = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration')
      return res.end(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize?realm=%2Fstaff`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          ...(authMethods ? { token_endpoint_auth_methods_supported: authMethods } : {}),
        }),
      );
    if (req.url === '/jwks')
      return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' }] }));
    if (req.url === '/token') {
      tokenHeaders = req.headers;
      let b = '';
      req.on('data', (c) => {
        b += c;
      });
      req.on('end', () => {
        tokenBody = b;
        res.end(
          JSON.stringify({
            id_token: jwt({
              iss: issuer,
              aud: 'dnb-client',
              iat: Math.floor(Date.now() / 1000),
              exp: Math.floor(Date.now() / 1000) + 300,
              nonce,
              ...claims,
            }),
          }),
        );
      });
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
  issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
  h = await createHarness({
    allowPrivateIdpUrls: true,
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    signInDiscoveryMissesPerMinute: 30,
  });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, client_secret_enc, claim_mappings) VALUES ('idp_13', $1, 'Mock', 'oidc', true, $2, 'dnb-client', NULL, '{"groups":"https://acme.example/groups"}')`,
    [T, issuer],
  );
  admin = await as('admin');
});
afterAll(async () => {
  fc?.stop();
  idp?.close();
  await h?.close();
});

async function sso(c: Record<string, unknown>, fresh = false) {
  const b = new Client(h.app);
  const loc = new URL(String((await b.get(`/api/auth/oidc/idp_13/start${fresh ? '?fresh=1' : ''}`)).headers.location));
  nonce = loc.searchParams.get('nonce')!;
  claims = c;
  const back = await b.get(
    `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=x&state=${loc.searchParams.get('state')}`,
  );
  return { b, loc, location: String(back.headers.location) };
}

describe('lock-outs and passkeys', () => {
  async function addPasskey(c: Client, auth: SoftAuthenticator, name: string) {
    const opts = await c.post('/api/auth/passkeys/register/options');
    return c.post('/api/auth/passkeys/register/verify', { response: auth.create(opts.body), name });
  }
  const passkeyLogin = async (c: Client, response: unknown) => {
    await c.get('/api/auth/session');
    return c.post('/api/auth/passkeys/login/verify', { response });
  };
  const assertion = async (c: Client, auth: SoftAuthenticator) =>
    auth.get((await c.post('/api/auth/passkeys/login/options')).body);

  it('"cloned passkey" is raised only after a real signature, and once per passkey while open', async () => {
    const auth = new SoftAuthenticator(ORIGIN, { frozenCounter: true });
    const dave = await as('dave');
    expect((await addPasskey(dave, auth, 'Key 13')).status).toBe(201);
    await h.db.query(`UPDATE webauthn_credentials SET counter = 5 WHERE name = 'Key 13'`);
    const clones = () =>
      count(`SELECT 1 FROM risk_signals WHERE user_id = 'usr_dave' AND kind = 'passkey_clone' AND status = 'open'`);
    // Someone who knows only the credential id: a forged signature raises nothing.
    const c1 = new Client(h.app);
    await c1.get('/api/auth/session');
    const forged = await assertion(c1, auth);
    forged.response.signature = Buffer.from('not a signature').toString('base64url');
    expect((await passkeyLogin(c1, forged)).status).toBe(401);
    expect(await clones()).toBe(0);
    // The real key with a counter that did not go up: refused, one signal, not one per try.
    for (let i = 0; i < 3; i++) {
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      expect((await passkeyLogin(c, await assertion(c, auth))).status).toBe(401);
    }
    expect(await clones()).toBe(1);
  });

  it('a passkey sign-in leaves the password lock and its count alone', async () => {
    const auth = new SoftAuthenticator(ORIGIN);
    const erin = await as('erin');
    await addPasskey(erin, auth, 'Erin key');
    await h.db.query(
      `UPDATE users SET failed_logins = 4, locked_until = now() + interval '10 minutes' WHERE id = 'usr_erin'`,
    );
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await passkeyLogin(c, await assertion(c, auth))).status).toBe(200);
    expect(
      await h.db.one(`SELECT failed_logins, locked_until > now() AS locked FROM users WHERE id = 'usr_erin'`),
    ).toEqual({ failed_logins: 4, locked: true });
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_erin'`);
  });

  it('repeated MFA locks keep one open signal per account', async () => {
    await h.db.query(`DELETE FROM risk_signals WHERE user_id = 'usr_carol' AND kind = 'mfa_bruteforce'`);
    for (let round = 0; round < 2; round++) {
      await h.db.query(
        `UPDATE users SET mfa_failures = 0, mfa_locked_until = NULL, locked_until = NULL, failed_logins = 0 WHERE id = 'usr_carol'`,
      );
      for (let i = 0; i < 12; i++) {
        const c = new Client(h.app);
        await c.get('/api/auth/session');
        const p = await c.post('/api/auth/login', { email: `carol@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
        if (!p.body?.mfaRequired) break;
        await c.post('/api/auth/mfa', { code: '000000' });
        await c.post('/api/auth/mfa', { code: '000001' });
      }
    }
    expect(
      await count(
        `SELECT 1 FROM risk_signals WHERE user_id = 'usr_carol' AND kind = 'mfa_bruteforce' AND status = 'open'`,
      ),
    ).toBe(1);
    await h.db.query(
      `UPDATE users SET mfa_failures = 0, mfa_locked_until = NULL, locked_until = NULL, failed_logins = 0 WHERE id = 'usr_carol'`,
    );
    await h.db.query(`DELETE FROM risk_signals WHERE user_id = 'usr_carol'`);
  });

  it("a step-up keeps the person's running app sessions (and so their tunnels)", async () => {
    const c = await as('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await c.openApp('app_grafana')).page?.status).toBe(200);
    const open = () =>
      count(
        `SELECT 1 FROM access_sessions s JOIN user_sessions u ON u.id = s.user_session_id WHERE s.user_id = 'usr_alice' AND s.terminated_at IS NULL AND u.revoked_at IS NULL`,
      );
    const before = await open();
    expect(before).toBeGreaterThan(0);
    expect((await c.post('/api/auth/step-up', { method: 'security_key' })).status).toBe(200);
    expect(await open()).toBe(before);
  });
});

describe('resets', () => {
  it('the help-desk reset also removes passkeys and any setup link still out there', async () => {
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, name) VALUES ('wac_bob', $1, 'usr_bob', 'cred-bob', 'AA', 0, 'Phone')`,
      [T],
    );
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_setup_token_hash = 'old-link', mfa_setup_expires_at = now() + interval '1 day' WHERE id = 'usr_bob'`,
    );
    const r = await admin.post('/api/users/usr_bob/reset-mfa', {
      identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'mfa_reset'),
    });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(await count(`SELECT 1 FROM webauthn_credentials WHERE user_id = 'usr_bob'`)).toBe(0);
    expect(
      await h.db.one(
        `SELECT mfa_setup_token_hash IS DISTINCT FROM 'old-link' AS replaced FROM users WHERE id = 'usr_bob'`,
      ),
    ).toEqual({ replaced: true });
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_bob'`);
  });
  it('an emergency account is not blocked by the signal its own sign-in raised', async () => {
    const before = (await riskScore(h.db, T, 'usr_dave')).score;
    await h.db.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ('risk_bg13', $1, 'usr_dave', 'break_glass_used', 'critical', 'test', 'platform')`,
      [T],
    );
    await h.db.query(`SELECT pg_notify('dnb_invalidate', 'all')`).catch(() => undefined);
    expect((await riskScore(h.db, T, 'usr_dave')).score).toBe(before);
    await h.db.query(`DELETE FROM risk_signals WHERE id = 'risk_bg13'`);
  });
});

describe('what an app owner sees', () => {
  it("a person's page without devices, app sessions, risk, passkeys or lock state; emergency accounts without names", async () => {
    const carol = await as('carol');
    const u = (await carol.get('/api/users/usr_alice')).body;
    expect(u.email).toBe(`alice@${DEMO_DOMAIN}`);
    expect(u).toMatchObject({
      devices: [],
      sessions: [],
      risk: [],
      passkeys: [],
      failed_logins: 0,
      locked_until: null,
    });
    expect((await admin.get('/api/users/usr_alice')).body.devices.length).toBeGreaterThan(0);
    const c = (await admin.post('/api/emergency-access', { label: 'Safe 13' })).body;
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    const { totp } = await import('../../apps/api/src/lib/crypto.ts');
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
    const seen = (await carol.get('/api/emergency-access/status')).body;
    expect(seen.activeSessions.length).toBeGreaterThan(0);
    expect(JSON.stringify(seen)).not.toContain(c.account);
    expect(JSON.stringify((await admin.get('/api/emergency-access/status')).body)).toContain(c.account);
  });
});

describe('identity providers', () => {
  it("keeps the provider's own parameters, sends the secret as it asks, reads a dotted claim name and a single group as text", async () => {
    await h.db.query(
      `UPDATE identity_providers SET client_secret_enc = $2, group_mappings = '[{"claim":"eng","groupId":"grp_engineering"}]' WHERE id = $1`,
      ['idp_13', await h.app.deps.keys.encrypt(T, 'idp.client_secret', 's3cret pass')],
    );
    const r = await sso({
      sub: 'sub-13a',
      email: 'thirteen@corp.example',
      email_verified: true,
      'https://acme.example/groups': 'eng',
      auth_time: Math.floor(Date.now() / 1000) - 7200,
    });
    expect(r.loc.searchParams.get('realm')).toBe('/staff');
    expect(r.loc.searchParams.get('max_age')).toBe(String(365 * 24 * 3600));
    expect(tokenHeaders.authorization).toBe(`Basic ${Buffer.from('dnb-client:s3cret+pass').toString('base64')}`);
    expect(tokenBody).not.toContain('client_secret');
    expect(r.location).toBe('http://localhost:5173/');
    const id = (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = 'thirteen@corp.example'`))!.id;
    expect(
      await count(`SELECT 1 FROM group_memberships WHERE user_id = $1 AND group_id = 'grp_engineering'`, [id]),
    ).toBe(1);
    // Signed in at the provider two hours ago: not a recent sign-in, whatever this session's age.
    expect(
      await h.db.one(
        `SELECT created_at < now() - interval '1 hour' AS old FROM user_sessions WHERE user_id = $1 ORDER BY expires_at DESC LIMIT 1`,
        [id],
      ),
    ).toEqual({ old: true });
    // A provider that takes the secret only in the form (discovery is cached here, so as a unit).
    expect(
      tokenAuth({ token_endpoint_auth_methods_supported: ['client_secret_post'] }, 'dnb-client', 's3cret pass'),
    ).toEqual({ headers: {}, body: { client_id: 'dnb-client', client_secret: 's3cret pass' } });
  });
  it('"sign in again" asks the provider to prompt', async () => {
    const r = await sso({ sub: 'sub-13a', email: 'thirteen@corp.example', email_verified: true }, true);
    expect(r.loc.searchParams.get('prompt')).toBe('login');
    expect(r.loc.searchParams.get('max_age')).toBe('0');
  });
  it('a link to a deleted provider counts as none; admins can remove a link; a deleted person is not created again', async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, deleted_at) VALUES ('idp_old', $1, 'Old', 'oidc', false, 'https://old.example', 'x', now())`,
      [T],
    );
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, idp_id, external_id) VALUES ('usr_moved', $1, 'moved@corp.example', 'Moved', 'active', 'idp_old', 'old-sub')`,
      [T],
    );
    await h.db.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_moved', 'user')`, [
      T,
    ]);
    expect((await sso({ sub: 'new-sub', email: 'moved@corp.example', email_verified: true })).location).toBe(
      'http://localhost:5173/',
    );
    expect(await h.db.one(`SELECT idp_id, external_id FROM users WHERE id = 'usr_moved'`)).toEqual({
      idp_id: 'idp_13',
      external_id: 'new-sub',
    });
    expect((await admin.del('/api/users/usr_moved/sso-link')).status).toBe(200);
    expect(await h.db.one(`SELECT idp_id, external_id FROM users WHERE id = 'usr_moved'`)).toEqual({
      idp_id: null,
      external_id: null,
    });
    expect((await admin.del('/api/users/usr_moved')).status).toBe(200);
    expect((await sso({ sub: 'new-sub', email: 'moved@corp.example', email_verified: true })).location).toContain(
      'error=account_removed',
    );
  });
  it('helpers', () => {
    expect(claim({ 'a.b': 1, a: { b: 2 } }, 'a.b')).toBe(1);
    expect(claim({ a: { b: 2 } }, 'a.b')).toBe(2);
    expect(tokenAuth({}, 'id', '')).toEqual({ headers: {}, body: { client_id: 'id' } });
    expect(xmlText('https://idp.example/sso?tenant=7&amp;app=dnb')).toBe('https://idp.example/sso?tenant=7&app=dnb');
    expect(xmlText('&amp;lt;')).toBe('&lt;');
    expect(
      authnInstant('<Assertion><AuthnStatement AuthnInstant="2026-12-16T08:00:00Z"/></Assertion>')?.toISOString(),
    ).toBe('2026-12-16T08:00:00.000Z');
    const cert = 'MIIBszCCAVmgAwIBAgIUQ';
    const meta = parseIdpMetadata(
      `<EntityDescriptor entityID="https://idp.example/?a=1&amp;b=2"><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo><X509Data><X509Certificate>${cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso?tenant=7&amp;app=dnb"/></IDPSSODescriptor></EntityDescriptor>`,
    );
    expect(meta).toMatchObject({
      entityId: 'https://idp.example/?a=1&b=2',
      ssoUrl: 'https://idp.example/sso?tenant=7&app=dnb',
    });
    expect(attrPath('urn:ietf:params:scim:schemas:core:2.0:User:active')).toBe('active');
  });
  it('accepts the long standard Entra claim names as mappings', async () => {
    const r = await admin.patch('/api/identity-providers/idp_13', {
      claimMappings: { email: 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress' },
    });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    await h.db.query(
      `UPDATE identity_providers SET claim_mappings = '{"groups":"https://acme.example/groups"}' WHERE id = 'idp_13'`,
    );
  });
});

describe('SCIM', () => {
  let token = '';
  beforeAll(async () => {
    token = (await admin.post('/api/scim-tokens', { name: 'IdP 13' })).body.token;
  });
  const scim = (method: string, url: string, body?: unknown) =>
    h.app
      .inject({
        method: method as 'GET',
        url: `/scim/v2${url}`,
        payload: body as object,
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
      })
      .then((r) => ({ status: r.statusCode, body: r.body ? r.json() : undefined }));

  it("full attribute paths work, standard ones we don't keep are ignored, unknown ones are refused", async () => {
    const u = (await scim('POST', '/Users', { userName: 'scim13@corp.example', displayName: 'S 13' })).body;
    expect(
      (
        await scim('PATCH', `/Users/${u.id}`, {
          Operations: [{ op: 'replace', path: 'urn:ietf:params:scim:schemas:core:2.0:User:active', value: false }],
        })
      ).body.active,
    ).toBe(false);
    expect(
      (await scim('PATCH', `/Users/${u.id}`, { Operations: [{ op: 'replace', path: 'title', value: 'Engineer' }] }))
        .status,
    ).toBe(200);
    expect(
      (
        await scim('PATCH', `/Users/${u.id}`, {
          Operations: [
            {
              op: 'replace',
              path: 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department',
              value: 'IT',
            },
          ],
        })
      ).status,
    ).toBe(200);
    const bad = await scim('PATCH', `/Users/${u.id}`, { Operations: [{ op: 'replace', path: 'activ', value: true }] });
    expect(bad.status).toBe(400);
    expect(bad.body.scimType).toBe('invalidPath');
  });
  it("re-enables only what provisioning disabled; an administrator's decision stands", async () => {
    const u = (await scim('POST', '/Users', { userName: 'scim13b@corp.example' })).body;
    expect((await admin.patch(`/api/users/${u.id}`, { status: 'disabled' })).status).toBe(200);
    expect(
      (await scim('PATCH', `/Users/${u.id}`, { Operations: [{ op: 'replace', value: { active: true } }] })).body.active,
    ).toBe(false);
    await scim('PATCH', `/Users/${u.id}`, { Operations: [{ op: 'replace', value: { active: false } }] }); // already off: nothing changes hands
    expect(await h.db.one(`SELECT disabled_by FROM users WHERE id = $1`, [u.id])).toEqual({ disabled_by: 'admin' });
    const v = (await scim('POST', '/Users', { userName: 'scim13c@corp.example' })).body;
    await scim('PATCH', `/Users/${v.id}`, { Operations: [{ op: 'replace', path: 'active', value: false }] });
    expect(
      (await scim('PATCH', `/Users/${v.id}`, { Operations: [{ op: 'replace', path: 'active', value: true }] })).body
        .active,
    ).toBe(true);
  });
  it('someone who never accepted the invitation stays invited, also when an administrator enables them again', async () => {
    const inv = await admin.post('/api/users/invite', { email: 'invitee13@corp.example', displayName: 'Invitee' });
    const id = inv.body.id ?? inv.body.user?.id;
    expect(
      (await scim('PATCH', `/Users/${id}`, { Operations: [{ op: 'replace', path: 'active', value: true }] })).status,
    ).toBe(200);
    expect(await h.db.one(`SELECT status FROM users WHERE id = $1`, [id])).toEqual({ status: 'invited' });
    await admin.patch(`/api/users/${id}`, { status: 'disabled' });
    await admin.patch(`/api/users/${id}`, { status: 'active' });
    expect(await h.db.one(`SELECT status FROM users WHERE id = $1`, [id])).toEqual({ status: 'invited' });
  });
  it('groups: name and members together, sign-in memberships taken over, no deletion under a deny policy', async () => {
    const a = (await scim('POST', '/Users', { userName: 'scim13d@corp.example' })).body;
    const g = (await scim('POST', '/Groups', { displayName: 'SCIM 13' })).body;
    await h.db.query(
      `INSERT INTO group_memberships (tenant_id, group_id, user_id, source) VALUES ($1, $2, $3, 'idp')`,
      [T, g.id, a.id],
    );
    const both = await scim('PATCH', `/Groups/${g.id}`, {
      Operations: [{ op: 'replace', value: { displayName: 'SCIM 13 renamed', members: [{ value: a.id }] } }],
    });
    expect(both.body.displayName).toBe('SCIM 13 renamed');
    expect(
      await h.db.one(`SELECT source FROM group_memberships WHERE group_id = $1 AND user_id = $2`, [g.id, a.id]),
    ).toEqual({ source: 'scim' });
    await scim('PATCH', `/Groups/${g.id}`, { Operations: [{ op: 'remove', path: `members[value eq "${a.id}"]` }] });
    expect(await count(`SELECT 1 FROM group_memberships WHERE group_id = $1`, [g.id])).toBe(0);
    expect(
      (
        await admin.post('/api/policies', {
          name: 'Block SCIM 13',
          effect: 'deny',
          subjects: { groups: [g.id] },
          targets: { all: true },
        })
      ).status,
    ).toBe(201);
    expect((await scim('DELETE', `/Groups/${g.id}`)).status).toBe(409);
    const local = await admin.post('/api/groups', { name: 'Local 13' });
    await admin.post('/api/policies', {
      name: 'Block local 13',
      effect: 'deny',
      subjects: { groups: [local.body.id] },
      targets: { all: true },
    });
    const r = await admin.del(`/api/groups/${local.body.id}`);
    expect(r.status).toBe(409);
    expect(r.body.error.details.reason).toBe('GROUP_IN_DENY_POLICY');
  });
});

describe('which organizations exist', () => {
  it('misses on /api/auth/session?org= count against the same tight budget', async () => {
    await clearOfMinuteEnd();
    let limited = false;
    for (let i = 0; i < 40 && !limited; i++)
      limited = (await new Client(h.app).get(`/api/auth/session?org=nope-${i}`)).status === 429;
    expect(limited).toBe(true);
  });
});
