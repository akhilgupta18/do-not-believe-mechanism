import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness, DEMO_DOMAIN, DEMO_PASSWORD } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';

let h: Harness;
const ORIGIN = 'http://localhost:5173';
beforeAll(async () => {
  h = await createHarness();
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
});
afterAll(async () => {
  await h?.close();
});

async function addPasskey(c: Client, auth: SoftAuthenticator, name = 'Laptop') {
  const opts = await c.post('/api/auth/passkeys/register/options');
  expect(opts.status, JSON.stringify(opts.body)).toBe(200);
  expect(opts.body.authenticatorSelection).toMatchObject({ residentKey: 'required', userVerification: 'required' });
  return c.post('/api/auth/passkeys/register/verify', { response: auth.create(opts.body), name });
}
async function passkeyLogin(c: Client, auth: SoftAuthenticator) {
  await c.get('/api/auth/session');
  const opts = await c.post('/api/auth/passkeys/login/options');
  return c.post('/api/auth/passkeys/login/verify', { response: auth.get(opts.body) });
}

describe('passkeys', () => {
  it('a recently MFA-authenticated user adds a passkey, then signs in passwordlessly at phishing-resistant strength', async () => {
    const auth = new SoftAuthenticator(ORIGIN);
    const c = new Client(h.app);
    await c.login('carol');
    const reg = await addPasskey(c, auth, 'MacBook Touch ID');
    expect(reg.status).toBe(201);
    expect((await c.get('/api/auth/passkeys')).body.items.map((p: any) => p.name)).toEqual(['MacBook Touch ID']);

    const fresh = new Client(h.app);
    const login = await passkeyLogin(fresh, auth);
    expect(login.status, JSON.stringify(login.body)).toBe(200);
    const s = (await fresh.get('/api/auth/session')).body.user;
    expect(s).toMatchObject({ email: `carol@${DEMO_DOMAIN}`, authStrength: 'phishing_resistant' });

    // Phishing-resistant strength unlocks apps that require it (SRE → SSH bastion, privileged template).
    await fresh.post('/api/portal/devices/dev_carol_mbp/use-demo');
    const acc = await fresh.post('/api/portal/apps/app_bastion/access');
    expect(acc.status, JSON.stringify(acc.body)).toBe(200); // granted: the portal says to start dnb connect
    expect(acc.body.launch).toMatchObject({ kind: 'ssh', step: 'start' });
  });

  it('a password-only session cannot add a passkey (no escalation from a stolen password)', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    const r = await c.post('/api/auth/passkeys/register/options');
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('REAUTH_REQUIRED');
  });

  it('an old MFA session must sign in again before adding a passkey', async () => {
    const c = new Client(h.app);
    await c.login('dave');
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_dave' AND revoked_at IS NULL`,
    );
    expect((await c.post('/api/auth/passkeys/register/options')).body.error.code).toBe('REAUTH_REQUIRED');
  });

  it('challenges are single-use; a registration challenge works only in the session that asked for it', async () => {
    // A sign-in challenge is not tied to a session (there is none yet): WebAuthn binds the answer to our origin instead.
    const auth = new SoftAuthenticator(ORIGIN);
    const c = new Client(h.app);
    await c.login('alice');
    const opts = await c.post('/api/auth/passkeys/register/options');
    const resp = auth.create(opts.body);
    const other = new Client(h.app);
    await other.login('alice'); // the same person, another browser
    expect((await other.post('/api/auth/passkeys/register/verify', { response: resp })).status).toBe(400);
    const again = await c.post('/api/auth/passkeys/register/options');
    const resp2 = auth.create(again.body);
    expect((await c.post('/api/auth/passkeys/register/verify', { response: resp2 })).status).toBe(201);
    expect((await c.post('/api/auth/passkeys/register/verify', { response: resp2 })).status).toBe(400); // replay
    const login = await c.post('/api/auth/passkeys/login/options');
    const assertion = auth.get(login.body, resp2.id);
    const fresh = async () => {
      const x = new Client(h.app);
      await x.get('/api/auth/session');
      return x;
    };
    expect((await (await fresh()).post('/api/auth/passkeys/login/verify', { response: assertion })).status).toBe(200);
    expect((await (await fresh()).post('/api/auth/passkeys/login/verify', { response: assertion })).status).toBe(401); // replay
  });

  it('rejects assertions from another origin (phishing site), and a registration without user verification', async () => {
    const good = new SoftAuthenticator(ORIGIN);
    const c = new Client(h.app);
    await c.login('erin');
    await addPasskey(c, good);
    // Same key material presented through a look-alike origin.
    const phish = Object.assign(Object.create(Object.getPrototypeOf(good)), good, {
      origin: 'https://login-acme.example',
    });
    expect((await passkeyLogin(new Client(h.app), phish)).status).toBe(401);
    const noUv = new SoftAuthenticator(ORIGIN, { userVerified: false });
    const c2 = new Client(h.app);
    await c2.login('admin');
    const opts = await c2.post('/api/auth/passkeys/register/options');
    expect((await c2.post('/api/auth/passkeys/register/verify', { response: noUv.create(opts.body) })).status).toBe(
      400,
    );
  });

  it('a cloned authenticator (non-increasing counter) is refused and raises a risk signal', async () => {
    const auth = new SoftAuthenticator(ORIGIN, { frozenCounter: true });
    const c = new Client(h.app);
    await c.login('admin');
    await addPasskey(c, auth, 'YubiKey');
    // first use: counter 0 → accepted only if counter increases; frozen at 0 stays acceptable per spec,
    // so bump it to simulate a key that has been used, then replay an older counter value.
    await h.db.query(`UPDATE webauthn_credentials SET counter = 5 WHERE name = 'YubiKey'`);
    const r = await passkeyLogin(new Client(h.app), auth);
    expect(r.status).toBe(401);
    const risk = await h.db.query(`SELECT * FROM risk_signals WHERE kind = 'passkey_clone'`);
    expect(risk).toHaveLength(1);
  });

  it('users can remove their passkeys; admins can revoke them; everything is audited', async () => {
    const auth = new SoftAuthenticator(ORIGIN);
    const c = new Client(h.app);
    await c.login('alice');
    const reg = await addPasskey(c, auth, 'Phone');
    expect((await c.del(`/api/auth/passkeys/${reg.body.id}`)).status).toBe(200);
    const reg2 = await addPasskey(c, auth, 'Phone 2');
    const revoked = (await h.db.one<{ c: string }>(
      `SELECT credential_id AS c FROM webauthn_credentials WHERE id = $1`,
      [reg2.body.id],
    ))!.c;
    const admin = new Client(h.app);
    await admin.login('admin');
    const detail = await admin.get('/api/users/usr_alice');
    expect(detail.body.passkeys.map((p: any) => p.name)).toContain('Phone 2');
    expect((await admin.del(`/api/users/usr_alice/passkeys/${reg2.body.id}`)).status).toBe(200);
    const x = new Client(h.app);
    await x.get('/api/auth/session');
    const o = await x.post('/api/auth/passkeys/login/options'); // with the revoked one, not the one removed before
    expect((await x.post('/api/auth/passkeys/login/verify', { response: auth.get(o.body, revoked) })).status).toBe(401);
    const actions = (await admin.get('/api/audit?action=passkey.')).body.items.map((e: any) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['passkey.registered', 'passkey.removed', 'passkey.revoked']));
  });
});
