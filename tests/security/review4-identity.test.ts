/**
 * Fourth security review: identity, sign-in and sessions (ID-1 … ID-15).
 * Regression tests: each asserts the SECURE behaviour that the fix introduced.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';

// ---- Fake OIDC IdPs (no network): the SSRF-safe fetch is replaced by an in-memory router ----------
const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...(keys.publicKey.export({ format: 'jwk' }) as object), kid: 'k1', alg: 'RS256', use: 'sig' };
const idps: Record<string, { sub: string; email: string; amr?: string[] }> = {};
let lastNonce = '';
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(iss: string, aud: string, claims: Record<string, unknown>) {
  const hd = b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' });
  const p = b64({
    iss,
    aud,
    exp: Math.floor(Date.now() / 1000) + 300,
    iat: Math.floor(Date.now() / 1000),
    nonce: lastNonce,
    ...claims,
  });
  return `${hd}.${p}.${cryptoSign('sha256', Buffer.from(`${hd}.${p}`), keys.privateKey).toString('base64url')}`;
}
vi.mock('../../apps/api/src/lib/ssrf.ts', async (orig) => {
  const real = await orig<typeof import('../../apps/api/src/lib/ssrf.ts')>();
  return {
    ...real,
    safeFetchJson: async (url: string, _ap: boolean, init: { body?: URLSearchParams } = {}) => {
      const u = new URL(url);
      const iss = `${u.protocol}//${u.host}`;
      if (u.pathname === '/.well-known/openid-configuration')
        return {
          issuer: iss,
          authorization_endpoint: `${iss}/authorize`,
          token_endpoint: `${iss}/token`,
          jwks_uri: `${iss}/jwks`,
        };
      if (u.pathname === '/jwks') return { keys: [jwk] };
      if (u.pathname === '/token') {
        const who = idps[iss]!;
        const clientId = String(init.body?.get('client_id'));
        return {
          id_token: idToken(iss, clientId, {
            sub: who.sub,
            email: who.email,
            email_verified: true,
            amr: who.amr ?? ['pwd'],
          }),
        };
      }
      throw new Error(`unexpected fetch ${url}`);
    },
  };
});

import { authnClassRefs } from '../../apps/api/src/services/saml.ts';
import { Client, createHarness, DEMO_PASSWORD, type Harness, inviteToken, verifiedCheck } from '../helpers/harness.ts';

const D = 'demo.dnb.local';
let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});

/** OIDC start → callback round trip (test login or real sign-in). */
async function oidcRoundTrip(c: Client, idpId: string, test = false) {
  const start = await c.get(`/api/auth/oidc/${idpId}/start${test ? '?test=1' : ''}`);
  if (start.status !== 302) return { start, cb: undefined };
  const loc = new URL(String(start.headers.location));
  lastNonce = loc.searchParams.get('nonce')!;
  const cb = await c.get(
    `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=abc&state=${loc.searchParams.get('state')}`,
  );
  return { start, cb };
}
/** Create, test and enable an OIDC IdP as `admin`. */
async function enabledIdp(admin: Client, issuer: string, sub: string, email: string) {
  idps[issuer] = { sub, email };
  const id = (
    await admin.post('/api/identity-providers', {
      name: `IdP ${issuer}`,
      kind: 'oidc',
      issuerUrl: issuer,
      clientId: 'cid',
    })
  ).body.id as string;
  expect(String((await oidcRoundTrip(admin, id, true)).cb!.headers.location)).toMatch(/test=success/);
  expect((await admin.patch(`/api/identity-providers/${id}`, { enabled: true })).status).toBe(200);
  return id;
}
const reset = (id: string) =>
  h.db.query(
    `UPDATE users SET failed_logins = 0, locked_until = NULL, mfa_failures = 0, mfa_last_step = NULL WHERE id = $1`,
    [id],
  );

describe('review 4: identity', () => {
  it('ID-1: CSRF/Origin is decided on the matched route (percent-encoded /api paths are not exempt)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    for (const url of [
      '/api/users/usr_erin/revoke-sessions',
      '/%61pi/users/usr_erin/revoke-sessions',
      '/%61%70%69/users/usr_erin/revoke-sessions',
    ]) {
      const r = await admin.req('POST', url, undefined, { 'x-csrf-token': '', origin: 'https://evil.example' });
      expect(r.status, url).toBe(403);
      expect(r.body.error.code).toBe('CSRF_FAILED');
    }
    // Same-origin without the token is refused too; with it, the action works.
    expect(
      (await admin.req('POST', '/%61pi/users/usr_erin/revoke-sessions', undefined, { 'x-csrf-token': '' })).status,
    ).toBe(403);
    expect((await admin.post('/%61pi/users/usr_erin/revoke-sessions')).status).toBe(200);
  });

  it('ID-2: concurrent wrong passwords are all counted and lock the account', async () => {
    await reset('usr_bob');
    const rs = await Promise.all(
      Array.from({ length: 12 }, () =>
        new Client(h.app).post('/api/auth/login', { email: `bob@${D}`, password: 'wrong-password-123' }),
      ),
    );
    expect(rs.every((r) => r.status === 401)).toBe(true);
    const u = await h.db.one<{ failed_logins: number; locked_until: Date | null }>(
      `SELECT failed_logins, locked_until FROM users WHERE id = 'usr_bob'`,
    );
    expect(u!.failed_logins).toBeGreaterThanOrEqual(5);
    expect(new Date(u!.locked_until!).getTime()).toBeGreaterThan(Date.now());
    expect(
      (await new Client(h.app).post('/api/auth/login', { email: `bob@${D}`, password: DEMO_PASSWORD })).status,
    ).toBe(401);
    expect(
      await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM risk_signals WHERE user_id = 'usr_bob' AND kind = 'failed_logins'`,
      ),
    ).toEqual({ n: 1 });
    await reset('usr_bob');
  });

  it('ID-3: the per-account MFA lock ends every pending sign-in and is enforced on /api/auth/mfa', async () => {
    await reset('usr_erin');
    const pend = Array.from({ length: 4 }, () => new Client(h.app));
    for (const c of pend) {
      await c.get('/api/auth/session');
      expect((await c.post('/api/auth/login', { email: `erin@${D}`, password: DEMO_PASSWORD })).body.mfaRequired).toBe(
        true,
      );
    }
    for (const c of pend.slice(0, 2)) for (let i = 0; i < 5; i++) await c.post('/api/auth/mfa', { code: '000000' });
    expect(
      await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM user_sessions WHERE user_id = 'usr_erin' AND state = 'mfa_pending' AND revoked_at IS NULL`,
      ),
    ).toEqual({ n: 0 });
    const code = (await new Client(h.app).get(`/api/dev/mfa-code?email=erin@${D}`)).body.code;
    expect((await pend[3]!.post('/api/auth/mfa', { code })).status).toBe(401);
    expect((await pend[3]!.get('/api/auth/session')).body.user).toBeNull();
    // A pending session that predates a lock is also refused once the account is locked.
    await reset('usr_erin');
    const late = new Client(h.app);
    await late.get('/api/auth/session');
    await late.post('/api/auth/login', { email: `erin@${D}`, password: DEMO_PASSWORD });
    await h.db.query(`UPDATE users SET locked_until = now() + interval '15 minutes' WHERE id = 'usr_erin'`);
    const code2 = (await new Client(h.app).get(`/api/dev/mfa-code?email=erin@${D}`)).body.code;
    expect((await late.post('/api/auth/mfa', { code: code2 })).status).toBe(401);
    await reset('usr_erin');
  });

  it('ID-4: only a super admin can change which IdP a connection trusts (no security_admin → super_admin takeover)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const idp = await enabledIdp(admin, 'https://okta.example.com', 'okta-admin-sub', `admin@${D}`);
    await h.db.query(`UPDATE users SET idp_id = $1, external_id = 'okta-admin-sub' WHERE id = 'usr_admin'`, [idp]);
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, 'usr_alice', 'security_admin', 'test' FROM users WHERE id = 'usr_alice' ON CONFLICT DO NOTHING`,
    );
    const alice = new Client(h.app);
    await alice.login('alice');
    for (const change of [
      { issuerUrl: 'https://evil.example.net' },
      { clientId: 'other' },
      { samlCert: 'x'.repeat(300) },
      { samlSsoUrl: 'https://evil.example.net/sso' },
      { samlIdpEntityId: 'evil' },
    ]) {
      const r = await alice.patch(`/api/identity-providers/${idp}`, change);
      expect(r.status, JSON.stringify(change)).toBe(403);
    }
    const row = await h.db.one<{ issuer_url: string; enabled: boolean }>(
      `SELECT issuer_url, enabled FROM identity_providers WHERE id = $1`,
      [idp],
    );
    expect(row).toEqual({ issuer_url: 'https://okta.example.com', enabled: true });
    // The legitimate super admin may still re-point it (and must re-test before enabling).
    idps['https://okta-new.example.com'] = { sub: 'x', email: `admin@${D}` };
    const sa = await admin.patch(`/api/identity-providers/${idp}`, { issuerUrl: 'https://okta-new.example.com' });
    expect(sa.body).toMatchObject({ retestRequired: true, disabled: true });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_alice' AND role_key = 'security_admin'`);
    await h.db.query(`UPDATE users SET idp_id = NULL, external_id = NULL WHERE id = 'usr_admin'`);
  });

  it("ID-6: SCIM may change only SCIM-managed groups, never administrators' or console memberships", async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const tok = (await admin.post('/api/scim-tokens', { name: 'okta' })).body.token as string;
    const scim = (method: string, url: string, payload?: object) =>
      h.app.inject({
        method: method as 'GET',
        url,
        payload,
        headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/scim+json' },
      });
    const m = (await scim('POST', '/scim/v2/Users', { userName: `mallory@${D}`, active: true })).json();
    expect(
      (
        await scim('PATCH', '/scim/v2/Groups/grp_sre', {
          Operations: [{ op: 'add', path: 'members', value: [{ value: m.id }] }],
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await scim('PATCH', '/scim/v2/Groups/grp_all_staff', {
          Operations: [{ op: 'remove', path: 'members[value eq "usr_admin"]' }],
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (await scim('PUT', '/scim/v2/Groups/grp_engineering', { displayName: 'Engineering', members: [] })).statusCode,
    ).toBe(403);
    expect((await scim('DELETE', '/scim/v2/Groups/grp_finance')).statusCode).toBe(403);
    expect(
      await h.db.one(`SELECT 1 FROM group_memberships WHERE group_id = 'grp_sre' AND user_id = $1`, [m.id]),
    ).toBeFalsy();
    expect(
      await h.db.one(`SELECT 1 FROM group_memberships WHERE group_id = 'grp_all_staff' AND user_id = 'usr_admin'`),
    ).toBeTruthy();
    expect(await h.db.one(`SELECT 1 FROM groups WHERE id = 'grp_finance' AND deleted_at IS NULL`)).toBeTruthy();
    // In its own group: admins can't be added or removed, console-added members survive a replace.
    const g = (
      await scim('POST', '/scim/v2/Groups', {
        displayName: 'Okta Pushed',
        members: [{ value: m.id }, { value: 'usr_admin' }],
      })
    ).json();
    expect(
      await h.db.one(`SELECT 1 FROM group_memberships WHERE group_id = $1 AND user_id = 'usr_admin'`, [g.id]),
    ).toBeFalsy();
    expect((await admin.put(`/api/groups/${g.id}/members`, { userIds: ['usr_bob', 'usr_admin'] })).status).toBe(200);
    expect((await scim('PUT', `/scim/v2/Groups/${g.id}`, { displayName: 'Okta Pushed', members: [] })).statusCode).toBe(
      200,
    );
    expect(
      (
        await scim('PATCH', `/scim/v2/Groups/${g.id}`, {
          Operations: [{ op: 'remove', path: 'members', value: [{ value: 'usr_bob' }, { value: 'usr_admin' }] }],
        })
      ).statusCode,
    ).toBe(200);
    const left = (
      await h.db.query<{ user_id: string }>(
        `SELECT user_id FROM group_memberships WHERE group_id = $1 ORDER BY user_id`,
        [g.id],
      )
    ).map((r) => r.user_id);
    expect(left).toEqual(['usr_admin', 'usr_bob']);
  });

  it('ID-7: a locked account answers exactly like a wrong password (no enumeration)', async () => {
    await reset('usr_carol');
    const tryN = async (email: string) => {
      let last;
      for (let i = 0; i < 6; i++)
        last = await new Client(h.app).post('/api/auth/login', { email, password: 'nope-nope-nope-1' });
      return last!;
    };
    const known = await tryN(`carol@${D}`),
      unknown = await tryN(`nobody@${D}`);
    expect(known.status).toBe(unknown.status);
    expect(known.body.error).toMatchObject({ code: unknown.body.error.code, message: unknown.body.error.message });
    expect(known.body.error.message).not.toMatch(/locked/i);
    await reset('usr_carol');
  });

  it('ID-8: an mfa_pending session learns nothing about roles or permissions', async () => {
    await reset('usr_dave');
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await c.post('/api/auth/login', { email: `dave@${D}`, password: DEMO_PASSWORD })).body.mfaRequired).toBe(
      true,
    );
    const s = (await c.get('/api/auth/session')).body;
    expect(s.mfaPending).toBe(true);
    expect(s.user.roles).toEqual([]);
    expect(s.user.permissions).toEqual([]);
    expect(s.isAdmin).toBe(false);
  });

  it('ID-9: an OIDC flow started before the IdP was disabled creates no session', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const idp = await enabledIdp(admin, 'https://okta9.example.com', 'sub-9', `nine@${D}`);
    const c = new Client(h.app);
    const start = await c.get(`/api/auth/oidc/${idp}/start`);
    expect(start.status).toBe(302);
    await h.db.query(`UPDATE identity_providers SET enabled = false WHERE id = $1`, [idp]);
    const loc = new URL(String(start.headers.location));
    lastNonce = loc.searchParams.get('nonce')!;
    const cb = await c.get(
      `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=abc&state=${loc.searchParams.get('state')}`,
    );
    expect(String(cb.headers.location)).toMatch(/\/login\?error=provider_disabled/);
    expect((await c.get('/api/auth/session')).body.user).toBeNull();
    expect(await h.db.one(`SELECT 1 FROM users WHERE email = $1`, [`nine@${D}`])).toBeFalsy();
  });

  it('ID-10: SAML auth strength reads only AuthnStatement/AuthnContextClassRef', () => {
    const xml = (attr: string, ref: string) =>
      `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:AttributeStatement><saml:Attribute Name="displayName"><saml:AttributeValue><![CDATA[${attr}]]></saml:AttributeValue></saml:Attribute></saml:AttributeStatement><saml:AuthnStatement><saml:AuthnContext><saml:AuthnContextClassRef>${ref}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
    expect(
      authnClassRefs(
        xml('Bob AuthnContextClassRef>smartcard', 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'),
      ),
    ).toEqual(['urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport']);
    expect(authnClassRefs(xml('x', 'urn:oasis:names:tc:SAML:2.0:ac:classes:X509'))).toEqual([
      'urn:oasis:names:tc:SAML:2.0:ac:classes:X509',
    ]);
  });

  it("ID-12: the MFA-setup rate limit is keyed on the real session cookie (junk look-alike cookies don't reset it)", async () => {
    const c = new Client(h.app);
    await c.login('bob', { mfa: false });
    const real = c.cookies.get('dnb_session')!;
    const codes: number[] = [];
    for (let i = 0; i < 11; i++) {
      // First in the jar, so that it is really sent, and before the real one.
      c.cookies = new Map([['xdnb_session', `junk${i}`], ...[...c.cookies].filter(([k]) => k !== 'xdnb_session')]);
      expect(c.cookieHeader()).toMatch(new RegExp(`^xdnb_session=junk${i}; .*dnb_session=`));
      const r = await c.req('POST', '/api/auth/mfa/enroll', {}, { 'x-csrf-token': c.cookies.get('dnb_csrf')! });
      codes.push(r.status);
    }
    expect(real).toBeTruthy();
    expect(codes.at(-1)).toBe(429);
  });

  it('ID-13: a pending authenticator setup can only be confirmed by the session that started it', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const link = (
      await admin.post('/api/users/usr_bob/mfa-setup-link', {
        identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'mfa_setup'),
      })
    ).body.setupUrl as string;
    const real = new Client(h.app);
    await real.login('bob', { mfa: false });
    expect((await real.post('/api/auth/mfa/enroll', { setupToken: link.split('#mfa-setup=')[1] })).status).toBe(200);
    const thief = new Client(h.app);
    await thief.login('bob', { mfa: false });
    for (let i = 0; i < 6; i++)
      expect((await thief.post('/api/auth/mfa/enroll/verify', { code: '000000' })).status).toBe(400);
    const u = await h.db.one<{ p: string | null; n: number }>(
      `SELECT mfa_pending_secret_enc AS p, mfa_pending_attempts AS n FROM users WHERE id = 'usr_bob'`,
    );
    expect(u!.p).not.toBeNull(); // the real user's setup survives
    expect(u!.n).toBe(0);
  });

  it('ID-14: removing the authenticator also discards a pending setup', async () => {
    await reset('usr_carol');
    const c = new Client(h.app);
    await c.login('carol');
    expect((await c.post('/api/auth/mfa/enroll')).status).toBe(200); // replace (recent MFA sign-in)
    expect((await c.del('/api/auth/mfa')).status).toBe(200);
    const u = await h.db.one<{ p: string | null; s: string | null }>(
      `SELECT mfa_pending_secret_enc AS p, mfa_pending_session_id AS s FROM users WHERE id = 'usr_carol'`,
    );
    expect(u).toEqual({ p: null, s: null });
  });

  it('ID-15: one account per IdP identity (unique idp_id + external_id)', async () => {
    const idp = (await h.db.one<{ id: string }>(`SELECT id FROM identity_providers LIMIT 1`))!.id;
    await h.db.query(`UPDATE users SET idp_id = $1, external_id = 'dup-sub' WHERE id = 'usr_bob'`, [idp]);
    await expect(
      h.db.query(`UPDATE users SET idp_id = $1, external_id = 'dup-sub' WHERE id = 'usr_erin'`, [idp]),
    ).rejects.toThrow();
    await h.db.query(`UPDATE users SET idp_id = NULL, external_id = NULL WHERE id = 'usr_bob'`);
  });
});

describe('review 4: SSO-only tenants', () => {
  let s: Harness;
  let ssoAdmin: Client; // signed in before password sign-in was turned off
  beforeAll(async () => {
    s = await createHarness();
  });
  afterAll(async () => {
    await s?.close();
  });

  async function ssoOnly() {
    const admin = new Client(s.app);
    await admin.login('admin');
    idps['https://sso.example.com'] = { sub: 'sso-bob', email: `bob@${D}` };
    const id = (
      await admin.post('/api/identity-providers', {
        name: 'SSO',
        kind: 'oidc',
        issuerUrl: 'https://sso.example.com',
        clientId: 'c',
      })
    ).body.id as string;
    const t = await admin.get(`/api/auth/oidc/${id}/start?test=1`);
    const loc = new URL(String(t.headers.location));
    lastNonce = loc.searchParams.get('nonce')!;
    await admin.get(
      `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=x&state=${loc.searchParams.get('state')}`,
    );
    expect((await admin.patch(`/api/identity-providers/${id}`, { enabled: true })).status).toBe(200);
    await s.db.query(`UPDATE users SET idp_id = $1, external_id = 'sso-admin' WHERE id = 'usr_admin'`, [id]); // a super admin must be able to use it
    expect((await admin.patch('/api/settings', { localLoginEnabled: false })).status).toBe(200);
    return { admin, id };
  }

  it("ID-5: rotating the client secret keeps the IdP enabled; the last IdP can't be disabled or deleted", async () => {
    const { admin, id } = await ssoOnly();
    ssoAdmin = admin;
    const rot = await admin.patch(`/api/identity-providers/${id}`, { clientSecret: 'new-secret' });
    expect(rot.body).toMatchObject({ retestRequired: false, disabled: false });
    expect((await new Client(s.app).get(`/api/auth/oidc/${id}/start`)).status).toBe(302);
    expect((await admin.patch(`/api/identity-providers/${id}`, { enabled: false })).status).toBe(409);
    expect((await admin.del(`/api/identity-providers/${id}`)).status).toBe(409);
    expect(
      await s.db.one(`SELECT 1 FROM identity_providers WHERE id = $1 AND enabled AND deleted_at IS NULL`, [id]),
    ).toBeTruthy();
    // SAML counts for the SSO-only guard: with password sign-in back on, an enabled SAML IdP alone allows turning it off.
    expect((await admin.patch('/api/settings', { localLoginEnabled: true })).status).toBe(200);
    await s.db.query(`UPDATE identity_providers SET enabled = false WHERE id = $1`, [id]);
    await s.db
      .query(`INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, saml_sso_url, saml_idp_cert, claim_mappings, group_mappings)
                      SELECT 'idp_${'5'.repeat(32)}', tenant_id, 'SAML', 'saml', true, 'https://saml.example.com/sso', 'x', '{}'::jsonb, '[]'::jsonb FROM users WHERE id = 'usr_admin'`);
    await s.db.query(`UPDATE users SET idp_id = 'idp_${'5'.repeat(32)}' WHERE id = 'usr_admin'`);
    expect((await admin.patch('/api/settings', { localLoginEnabled: false })).status).toBe(200);
    await s.db.query(`UPDATE identity_providers SET enabled = true WHERE id = $1`, [id]);
  });

  it('ID-11: accepting an invitation in an SSO-only tenant activates the account without a password session (super admins excepted)', async () => {
    const admin = ssoAdmin;
    const inv = await admin.post('/api/users/invite', { email: `newbie@${D}`, displayName: 'Newbie' });
    expect(inv.status).toBe(201);
    const c = new Client(s.app);
    await c.get('/api/auth/session');
    const r = await c.post('/api/auth/accept-invite', {
      token: inviteToken(inv.body.inviteUrl),
      password: 'a-long-Passphrase-2026!',
    });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, ssoRequired: true });
    expect(c.cookies.get('dnb_session')).toBeUndefined();
    expect((await c.get('/api/auth/session')).body.user).toBeNull();
    expect(await s.db.one(`SELECT 1 FROM users WHERE email = $1 AND status = 'active'`, [`newbie@${D}`])).toBeTruthy();
    // Break-glass: an invited super admin still gets a session.
    const inv2 = await admin.post('/api/users/invite', {
      email: `root2@${D}`,
      displayName: 'Root Two',
      roles: ['super_admin'],
    });
    const c2 = new Client(s.app);
    await c2.get('/api/auth/session');
    const r2 = await c2.post('/api/auth/accept-invite', {
      token: inviteToken(inv2.body.inviteUrl),
      password: 'a-long-Passphrase-2026!',
    });
    expect(r2.body.ssoRequired).toBeUndefined();
    expect((await c2.get('/api/auth/session')).body.user.email).toBe(`root2@${D}`);
  });
});
