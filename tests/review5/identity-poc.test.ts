/**
 * Review 5 — identity, sign-in and sessions: proof-of-concept tests for NEW suspected findings.
 * Each test asserts the CURRENT (buggy) behaviour, so a passing test = finding confirmed.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...(keys.publicKey.export({ format: 'jwk' }) as object), kid: 'k1', alg: 'RS256', use: 'sig' };
const idps: Record<string, { sub: string; email: string; groups?: string[] }> = {};
let lastNonce = '';
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(iss: string, aud: string, claims: Record<string, unknown>) {
  const hd = b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' });
  const p = b64({ iss, aud, exp: Math.floor(Date.now() / 1000) + 300, nonce: lastNonce, ...claims });
  return `${hd}.${p}.${cryptoSign('sha256', Buffer.from(`${hd}.${p}`), keys.privateKey).toString('base64url')}`;
}
vi.mock('../../apps/api/src/lib/ssrf.ts', async (orig) => {
  const real = await orig<typeof import('../../apps/api/src/lib/ssrf.ts')>();
  return {
    ...real,
    safeFetchJson: async (url: string, _ap: boolean, init: { body?: URLSearchParams } = {}) => {
      const u = new URL(url); const iss = `${u.protocol}//${u.host}`;
      if (u.pathname === '/.well-known/openid-configuration') return { issuer: iss, authorization_endpoint: `${iss}/authorize`, token_endpoint: `${iss}/token`, jwks_uri: `${iss}/jwks` };
      if (u.pathname === '/jwks') return { keys: [jwk] };
      if (u.pathname === '/token') {
        const w = idps[iss]!;
        return { id_token: idToken(iss, String(init.body?.get('client_id')), { sub: w.sub, email: w.email, email_verified: true, groups: w.groups ?? [] }) };
      }
      throw new Error(`unexpected fetch ${url}`);
    },
  };
});

import { authCache } from '../../apps/api/src/services/authCache.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

const D = 'demo.dnb.local';
async function round(c: Client, idp: string, test = false) {
  const start = await c.get(`/api/auth/oidc/${idp}/start${test ? '?test=1' : ''}`);
  if (start.status !== 302) return { start, cb: undefined };
  const loc = new URL(String(start.headers.location)); lastNonce = loc.searchParams.get('nonce')!;
  return { start, cb: await c.get(`/api/auth/oidc/callback?code=x&state=${loc.searchParams.get('state')}`) };
}
async function enabledIdp(h: Harness, admin: Client, issuer: string, extra: object = {}) {
  idps[issuer] ??= { sub: 'test', email: `t@${D}` };
  const id = (await admin.post('/api/identity-providers', { name: issuer, kind: 'oidc', issuerUrl: issuer, clientId: 'c', ...extra })).body.id as string;
  await round(admin, id, true);
  expect((await admin.patch(`/api/identity-providers/${id}`, { enabled: true })).status).toBe(200);
  return id;
}

describe('ID5-1: in an SSO-only tenant, administrator accounts have no way to sign in', () => {
  let h: Harness; beforeAll(async () => { h = await createHarness(); }); afterAll(async () => { await h?.close(); });
  it('an invited security admin is activated (ssoRequired) but SSO refuses to link the account; nothing else works', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    const idp = await enabledIdp(h, admin, 'https://sso.example.com');
    expect((await admin.patch('/api/settings', { localLoginEnabled: false })).status).toBe(200);
    const inv = await admin.post('/api/users/invite', { email: `secadm@${D}`, displayName: 'Sec Adm', roles: ['security_admin'] });
    const c = new Client(h.app); await c.get('/api/auth/session');
    expect((await c.post('/api/auth/accept-invite', { token: new URL(inv.body.inviteUrl).searchParams.get('token'), password: 'a-long-Passphrase-2026!' })).body.ssoRequired).toBe(true);
    idps['https://sso.example.com'] = { sub: 'secadm-sub', email: `secadm@${D}` };
    const r = await round(c, idp);
    expect(String(r.cb!.headers.location)).toMatch(/error=admin_link_refused/);
    expect((await c.post('/api/auth/login', { email: `secadm@${D}`, password: 'a-long-Passphrase-2026!' })).status).toBe(401);
    // The same is true for the super admin who switched password sign-in off, once their session ends.
    idps['https://sso.example.com'] = { sub: 'admin-sub', email: `admin@${D}` };
    expect(String((await round(new Client(h.app), idp)).cb!.headers.location)).toMatch(/error=admin_link_refused/);
  });
});

describe('ID5-2..5', () => {
  let h: Harness; beforeAll(async () => { h = await createHarness(); }); afterAll(async () => { await h?.close(); });

  it('ID5-2: every SSO sign-in with mapped groups flushes the whole tenant\'s authorization cache, even when nothing changed', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    idps['https://grp.example.com'] = { sub: 'g-bob', email: `jit-user@${D}`, groups: ['eng', 'all'] };
    const idp = await enabledIdp(h, admin, 'https://grp.example.com', { groupMappings: [{ claim: 'eng', groupId: 'grp_engineering' }, { claim: 'all', groupId: 'grp_all_staff' }] });
    await round(new Client(h.app), idp); // first sign-in (JIT)
    await new Promise((r) => setTimeout(r, 50));
    const before = authCache(h.db).stats.invalidations;
    await round(new Client(h.app), idp); // identical second sign-in: memberships unchanged
    await new Promise((r) => setTimeout(r, 50));
    expect(authCache(h.db).stats.invalidations - before).toBeGreaterThanOrEqual(1); // one tenant-wide flush per sign-in (NOTIFYs collapse per transaction)
  });

  it('ID5-3: a user deleted in the console is silently re-created by the next SSO sign-in (with IdP groups)', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    const idp = (await h.db.one<{ id: string }>(`SELECT id FROM identity_providers WHERE issuer_url = 'https://grp.example.com'`))!.id;
    const old = (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = $1`, [`jit-user@${D}`]))!.id;
    expect((await admin.del(`/api/users/${old}`)).status).toBe(200);
    const c = new Client(h.app); await round(c, idp);
    const s = (await c.get('/api/auth/session')).body;
    expect(s.user.email).toBe(`jit-user@${D}`);
    expect(s.user.id).not.toBe(old);
    expect(await h.db.one(`SELECT 1 FROM group_memberships WHERE user_id = $1 AND group_id = 'grp_engineering'`, [s.user.id])).toBeTruthy();
  });

  it('ID5-4: a security admin re-enables an IdP a super admin switched off, using the old test result', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    const idp = (await h.db.one<{ id: string }>(`SELECT id FROM identity_providers WHERE issuer_url = 'https://grp.example.com'`))!.id;
    expect((await admin.patch(`/api/identity-providers/${idp}`, { enabled: false })).status).toBe(200);
    await h.db.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, 'usr_alice', 'security_admin', 't' FROM users WHERE id = 'usr_alice'`);
    const alice = new Client(h.app); await alice.login('alice');
    expect((await alice.patch(`/api/identity-providers/${idp}`, { enabled: true })).status).toBe(200);
    expect(await h.db.one(`SELECT 1 FROM identity_providers WHERE id = $1 AND enabled`, [idp])).toBeTruthy();
  });

  it('ID5-5: re-pointing the only IdP of an SSO-only tenant disables it with no guard (everyone else locked out)', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    await h.db.query(`UPDATE identity_providers SET enabled = false`);
    const idp = await enabledIdp(h, admin, 'https://only.example.com');
    expect((await admin.patch('/api/settings', { localLoginEnabled: false })).status).toBe(200);
    idps['https://only2.example.com'] = { sub: 'z', email: `z@${D}` };
    const r = await admin.patch(`/api/identity-providers/${idp}`, { issuerUrl: 'https://only2.example.com' });
    expect(r.body).toMatchObject({ disabled: true });
    expect(await h.db.one(`SELECT 1 FROM identity_providers WHERE enabled AND deleted_at IS NULL`)).toBeFalsy();
    expect((await admin.patch(`/api/identity-providers/${idp}`, { enabled: false })).status).toBe(200); // the guard only covers explicit disable of an ENABLED one
  });
});
