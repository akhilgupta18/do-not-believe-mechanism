/** Fixes of the review of 2026-12-23: access that must end, and nobody locked out. */
import { newCsr, signed } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  codeForAgent,
  createHarness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  verifiedCheck,
  type Harness,
} from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { passwordGate } from '../../apps/api/src/lib/passwordGate.ts';
import { createUserSession } from '../../apps/api/src/routes/auth.ts';
import { holdCookie, releaseHeld } from '../../apps/api/src/services/proxy/cookies.ts';
import { resolveFederatedUser } from '../../apps/api/src/services/federation.ts';

const HDR = 'x-client-cert';
let h: Harness;
let T: string;
let url = '';
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: HDR });
  T = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_admin'`))!.tenant_id;
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
});
afterAll(async () => {
  await h?.close();
});

const as = async (n: string) => {
  const c = new Client(h.app);
  await c.login(n);
  return c;
};
const fresh = async () => {
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  return c;
};
const login = async (email: string, password: string) =>
  (await (await fresh()).post('/api/auth/login', { email, password })).status;
/** The next call of a function finishes its work and then waits: whatever happens until `release` overtakes the request. */
const pauseOnce = (obj: object, name: string) => {
  const o = obj as Record<string, (...a: unknown[]) => Promise<unknown>>;
  const own = Object.hasOwn(o, name);
  const orig = o[name]!;
  let release!: () => void;
  let hit!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  const reached = new Promise<void>((r) => {
    hit = r;
  });
  o[name] = async function (...a: unknown[]) {
    if (own) o[name] = orig;
    else delete o[name];
    const v = await orig.apply(this, a);
    hit();
    await gate;
    return v;
  };
  return { reached, release };
};
type Sealed = { id: string; organization: string; account: string; password: string; totpSecret: string };
const emergency = async (c: Sealed) => {
  const k = await fresh();
  return {
    k,
    answer: k.post('/api/auth/emergency', {
      organization: c.organization,
      account: c.account,
      password: c.password,
      code: totp(c.totpSecret),
    }),
  };
};
const role = (id: string, key: string) =>
  h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'test') ON CONFLICT DO NOTHING`,
    [T, id, key],
  );
const age = (id: string) =>
  h.db.query(`UPDATE user_sessions SET created_at = now() - interval '5 hours' WHERE user_id = $1`, [id]);

describe('requests that are overtaken by a reset', () => {
  it('a password change does not replace the password of a reset that finished meanwhile', async () => {
    await h.db.query(`UPDATE users SET mfa_enrolled = false, mfa_secret_enc = NULL WHERE id = 'usr_bob'`);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_bob'`);
    const thief = await as('bob');
    const admin = await as('admin');
    // Begun before the help desk gave out the link (which ends the old password at once).
    const p = pauseOnce(passwordGate, 'run');
    const change = thief.post('/api/auth/password', {
      currentPassword: DEMO_PASSWORD,
      newPassword: 'Evil-chosen-Pass-99',
    });
    await p.reached;
    const link = await admin.post('/api/users/usr_bob/password-reset-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'password_reset'),
    });
    const token = new URLSearchParams(new URL(link.body.resetUrl).hash.slice(1)).get('token');
    expect(
      (await (await fresh()).post('/api/auth/password-reset', { token, password: 'Four-quiet-Lamps-27' })).status,
    ).toBe(200);
    p.release();
    expect((await change).status).toBe(409);
    expect([
      await login(`bob@${DEMO_DOMAIN}`, 'Four-quiet-Lamps-27'),
      await login(`bob@${DEMO_DOMAIN}`, 'Evil-chosen-Pass-99'),
    ]).toEqual([200, 401]);
  });

  it('an authenticator code does not finish a sign-in that a reset has ended', async () => {
    const admin = await as('admin');
    const k = new Client(h.app);
    await k.login('dave', { mfa: false });
    await h.db.query(`UPDATE users SET mfa_last_step = NULL WHERE id = 'usr_dave'`);
    const code = (await k.get(`/api/dev/mfa-code?email=dave@${DEMO_DOMAIN}`)).body.code;
    const p = pauseOnce(h.app.deps.keys, 'decrypt');
    const answer = k.post('/api/auth/mfa', { code });
    await p.reached;
    expect(
      (
        await admin.post('/api/users/usr_dave/reset-mfa', {
          identityCheckId: await verifiedCheck(h.db, 'usr_dave', 'usr_admin', 'mfa_reset'),
        })
      ).status,
    ).toBe(200);
    p.release();
    expect((await answer).status).toBe(401);
    expect(await h.db.query(`SELECT 1 FROM user_sessions WHERE user_id = 'usr_dave' AND revoked_at IS NULL`)).toEqual(
      [],
    );
  });

  it('an emergency sign-in does not survive a reseal', async () => {
    const admin = await as('admin');
    const c = (await admin.post('/api/emergency-access', {})).body as Sealed;
    const p = pauseOnce(passwordGate, 'run');
    const e = await emergency(c);
    await p.reached;
    expect((await admin.post(`/api/emergency-access/${c.id}/reseal`)).status).toBe(200);
    p.release();
    expect((await e.answer).status).toBe(401);
    expect((await admin.get('/api/emergency-access')).body.activeSessions).toEqual([]);
  });
});

it('a disabled administrator and a provider need a recent sign-in, and are out of reach for an emergency session', async () => {
  const admin = await as('admin');
  await role('usr_bob', 'security_admin');
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled) VALUES ('idp_del', $1, 'Corp', 'oidc', true)`,
    [T],
  );
  expect((await admin.patch('/api/users/usr_bob', { status: 'disabled' })).status).toBe(200);
  const c = (await admin.post('/api/emergency-access', {})).body as Sealed;
  const e = await emergency(c);
  expect((await e.answer).status).toBe(200);
  const tries = async (k: Client) => [
    (await k.patch('/api/users/usr_bob', { status: 'active' })).body.error?.code,
    (await k.del('/api/identity-providers/idp_del')).body.error?.code,
  ];
  expect(await tries(e.k)).toEqual(['FORBIDDEN', 'FORBIDDEN']);
  expect((await e.k.patch('/api/identity-providers/idp_del', { enabled: false })).status).toBe(200);
  await age('usr_admin');
  expect(await tries(admin)).toEqual(['REAUTH_REQUIRED', 'REAUTH_REQUIRED']);
  const again = await as('admin');
  expect(await tries(again)).toEqual([undefined, undefined]);
  await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_bob' AND role_key <> 'user'`);
});

it('the last super admin is the last one who can really sign in', async () => {
  // Carol is a super admin on paper: no password, no passkey, no provider. She is signed in for now.
  await h.db.query(`UPDATE users SET password_hash = NULL, external_id = NULL, idp_id = NULL WHERE id = 'usr_carol'`);
  await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_carol'`);
  await role('usr_carol', 'super_admin');
  const k = await fresh();
  k.cookies.set(
    'dnb_session',
    (
      await createUserSession(h.db, {
        tenantId: T,
        userId: 'usr_carol',
        authStrength: 'mfa',
        state: 'active',
        ip: '127.0.0.1',
        ttlMinutes: 60,
      })
    ).token,
  );
  expect((await k.del('/api/users/usr_admin')).body.error?.details?.reason).toBe('LAST_SUPER_ADMIN');
  // The administrator now signs in only through a provider: it can't be unlinked, switched off or deleted.
  const admin = await as('admin');
  const before = (await h.db.one<{ password_hash: string }>(`SELECT password_hash FROM users WHERE id = 'usr_admin'`))!
    .password_hash;
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled) VALUES ('idp_only', $1, 'Only', 'oidc', true)`,
    [T],
  );
  await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_admin'`);
  await h.db.query(
    `UPDATE users SET password_hash = NULL, idp_id = 'idp_only', external_id = 'sub-1' WHERE id = 'usr_admin'`,
  );
  for (const r of [
    await admin.del('/api/users/usr_admin/sso-link'),
    await admin.patch('/api/identity-providers/idp_only', { enabled: false }),
    await admin.del('/api/identity-providers/idp_only'),
  ])
    expect([r.status, r.body.error?.details?.reason]).toEqual([409, 'LAST_SUPER_ADMIN']);
  await h.db.query(`UPDATE users SET password_hash = $1 WHERE id = 'usr_admin'`, [before]);
  expect((await admin.patch('/api/identity-providers/idp_only', { enabled: false })).status).toBe(200);
});

it('a provider that says "not confirmed" is believed, also about an address its directory provisioned', async () => {
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, allowed_domains) VALUES ('idp_okta', $1, 'Okta', 'oidc', true, '{demo.dnb.local}')`,
    [T],
  );
  await h.db.query(
    `INSERT INTO scim_tokens (id, tenant_id, name, token_hash, idp_id) VALUES ('sct_1', $1, 'Okta', 'x', 'idp_okta')`,
    [T],
  );
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status, provisioned_by, scim_token_id) VALUES ('usr_new', $1, 'new@demo.dnb.local', 'New', 'active', 'scim', 'sct_1')`,
    [T],
  );
  const signIn = (subject: string, emailRefused: boolean) =>
    resolveFederatedUser(h.app.deps, {
      idp: { id: 'idp_okta', tenant_id: T, name: 'Okta' },
      subject,
      email: 'new@demo.dnb.local',
      name: 'New',
      emailVerified: false,
      emailRefused,
      mappedGroups: [],
    });
  await expect(signIn('mallory', true)).rejects.toThrow(/did not confirm/);
  expect((await signIn('new', false)).id).toBe('usr_new');
});

it('signing out of an app signs out, also when the app clears its cookie without HttpOnly', () => {
  const clear = ['token=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT'].map((c) => holdCookie(c, true));
  expect(releaseHeld(clear, 'theme=dark; __Host-h.token=jwt')).toEqual([
    '__Host-h.token=; Path=/; Secure; HttpOnly; Max-Age=0',
  ]);
  expect(releaseHeld(clear, 'token=jwt')).toEqual([]); // nothing held
  expect(releaseHeld([...clear, holdCookie('token=new; HttpOnly', true)], '__Host-h.token=jwt')).toEqual([]); // cleared and set again
});

it("a copy of a device's files cannot renew once the device uses its new certificate, and people hear of it", async () => {
  const facts = {
    osType: 'macos' as const,
    osVersion: '26.1',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
  };
  const a = new DeviceAgent({
    stateDir: tempDir('r20-'),
    log: () => undefined,
    collect: async () => ({ ...facts, hostname: 'm', evidence: {} }),
  });
  const { deviceId } = await a.enroll(url, await codeForAgent(a, url, await as('alice')), 'Laptop');
  const token = a.state!.token;
  const first = a.state!.certPem!;
  const post = (p: string, body: object, cert: string) =>
    h.app.inject({
      method: 'POST',
      url: `/api/device-agent/${p}`,
      payload: body,
      headers: {
        ...signed({
          token,
          certPem: cert,
          path: `/api/device-agent/${p}`,
          payload: body,
          keyPem: cert === a.state!.certPem ? a.state!.keyPem : undefined,
        }),
        [HDR]: encodeURIComponent(cert),
      },
    });
  const csr = () => newCsr();
  const renew = async (cert: string) => {
    const r = await post('certificate', { csr: await csr() }, cert);
    return { status: r.statusCode, cert: r.json().certificate as string };
  };
  expect((await renew(first)).status).toBe(200);
  const real = await renew(first);
  expect(real.status).toBe(200); // the first answer was lost
  expect((await post('checkin', facts, real.cert)).statusCode).toBe(200);
  expect((await renew(first)).status).toBe(401);
  expect((await post('checkin', facts, real.cert)).statusCode).toBe(200);
  expect(
    await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'device.old_certificate_used' AND target_id = $1`, [
      deviceId,
    ]),
  ).toHaveLength(1);
});
