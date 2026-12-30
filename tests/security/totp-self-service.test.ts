/**
 * Self-service authenticator-app (TOTP) MFA and the admin reset (design-doc gap 2).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { Client, createHarness, type Harness, inviteToken, verifiedCheck } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});

const settle = () => new Promise((r) => setTimeout(r, 50));
const BOB = 'usr_bob'; // seeded with a password and no MFA
const tokenOf = (url: string) => url.split('#mfa-setup=')[1]!;

describe('first enrollment needs more than the password (R16)', () => {
  it('a password-only session cannot enroll a first authenticator', async () => {
    const thief = new Client(h.app);
    await thief.login('bob');
    expect((await thief.get('/api/auth/mfa/status')).body).toMatchObject({
      enrolled: false,
      available: true,
      needsSetupLink: true,
    });
    const r = await thief.post('/api/auth/mfa/enroll');
    expect(r.status).toBe(403);
    expect(r.body.error.details?.reason).toBe('MFA_SETUP_LINK_REQUIRED');
    expect(
      (await h.db.one<{ p: string | null }>(`SELECT mfa_pending_secret_enc AS p FROM users WHERE id = $1`, [BOB]))!.p,
    ).toBeNull();
    expect(
      await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'user.mfa_enroll_refused' AND target_id = $1`, [BOB]),
    ).toBeTruthy();
    expect(
      (await thief.post('/api/auth/mfa/enroll', { setupToken: 'dnbms_guessed-guessed-guessed-guessed' })).status,
    ).toBe(403);
  });

  it('setup links: bound to the user, single use, expiring, never self-issued', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const own = await admin.post('/api/users/usr_admin/mfa-setup-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_admin', 'usr_admin', 'mfa_setup'),
    });
    expect(own.status).toBe(403);
    expect(own.body.error.message).not.toMatch(/identity check/i); // another admin must vouch
    const pw = await admin.post('/api/users/usr_admin/password-reset-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_admin', 'usr_admin', 'password_reset'),
    });
    expect(pw.status).toBe(403);
    expect(pw.body.error.message).toBe('Change your own password under Security.');
    // Dave (made password-only for this test) cannot use Bob's link.
    await h.db.query(`UPDATE users SET mfa_enrolled = false, mfa_secret_enc = NULL WHERE id = 'usr_dave'`);
    const dave = new Client(h.app);
    await dave.login('dave');
    const bobLink = (
      await admin.post(`/api/users/${BOB}/mfa-setup-link`, {
        identityCheckId: await verifiedCheck(h.db, BOB, 'usr_admin', 'mfa_setup'),
      })
    ).body.setupUrl as string;
    expect(bobLink).toMatch(/\/portal\/security#mfa-setup=dnbms_/);
    expect((await dave.post('/api/auth/mfa/enroll', { setupToken: tokenOf(bobLink) })).status).toBe(403);
    // Expired links don't work.
    const daveLink = (
      await admin.post('/api/users/usr_dave/mfa-setup-link', {
        identityCheckId: await verifiedCheck(h.db, 'usr_dave', 'usr_admin', 'mfa_setup'),
      })
    ).body.setupUrl as string;
    await h.db.query(`UPDATE users SET mfa_setup_expires_at = now() - interval '1 minute' WHERE id = 'usr_dave'`);
    expect((await dave.post('/api/auth/mfa/enroll', { setupToken: tokenOf(daveLink) })).status).toBe(403);
    // Bob's link works once: a second session presenting it is refused.
    const b1 = new Client(h.app);
    await b1.login('bob');
    expect((await b1.post('/api/auth/mfa/enroll', { setupToken: tokenOf(bobLink) })).status).toBe(200);
    const b2 = new Client(h.app);
    await b2.login('bob');
    expect((await b2.post('/api/auth/mfa/enroll', { setupToken: tokenOf(bobLink) })).status).toBe(403);
    await h.db.query(`UPDATE users SET mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL WHERE id = $1`, [
      BOB,
    ]);
    // An account without a DNB password may use one, too: for its first passkey (review21-accounts.test.ts).
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_dave'`);
    expect(
      (
        await admin.post('/api/users/usr_dave/mfa-setup-link', {
          identityCheckId: await verifiedCheck(h.db, 'usr_dave', 'usr_admin', 'mfa_setup'),
        })
      ).status,
    ).toBe(200);
    await h.db.query(
      `UPDATE users SET password_hash = (SELECT password_hash FROM users WHERE id = 'usr_carol') WHERE id = 'usr_dave'`,
    );
  });

  it('the session created by accepting an invitation may enroll for 30 minutes, then no longer', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const inv = await admin.post('/api/users/invite', { email: 'newhire@demo.dnb.local', displayName: 'New Hire' });
    expect(inv.status, JSON.stringify(inv.body)).toBe(201);
    const nh = new Client(h.app);
    await nh.get('/api/auth/session');
    const acc = await nh.post('/api/auth/accept-invite', {
      token: inviteToken(inv.body.inviteUrl),
      password: 'a-long-Passphrase-2026!',
    });
    expect(acc.status, JSON.stringify(acc.body)).toBe(200);
    expect((await nh.get('/api/auth/mfa/status')).body.needsSetupLink).toBe(false);
    const s = (await nh.post('/api/auth/mfa/enroll')).body.secret as string;
    expect(s).toMatch(/^[A-Z2-7]{32}$/);
    // Later sign-ins with the password alone get no such window.
    await h.db.query(
      `UPDATE user_sessions SET mfa_setup_until = now() - interval '1 second', expires_at = expires_at WHERE user_id = (SELECT id FROM users WHERE email = 'newhire@demo.dnb.local')`,
    );
    await settle();
    expect((await nh.post('/api/auth/mfa/enroll')).status).toBe(403);
  });
});

describe('self-service authenticator app', () => {
  let bob: Client;
  let secret = '';
  let enrolledAt = 0;

  it('with a setup link, a password account starts setup; the pending secret is encrypted at rest', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const link = (
      await admin.post(`/api/users/${BOB}/mfa-setup-link`, {
        identityCheckId: await verifiedCheck(h.db, BOB, 'usr_admin', 'mfa_setup'),
      })
    ).body.setupUrl as string;
    bob = new Client(h.app);
    await bob.login('bob');
    const r = await bob.post('/api/auth/mfa/enroll', { setupToken: tokenOf(link) });
    expect(r.status).toBe(200);
    secret = r.body.secret;
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(r.body.otpauthUri).toMatch(/^otpauth:\/\/totp\/.+\?secret=[A-Z2-7]+&issuer=/);
    const row = await h.db.one<{
      mfa_pending_secret_enc: string;
      mfa_secret_enc: string | null;
      mfa_enrolled: boolean;
    }>(`SELECT mfa_pending_secret_enc, mfa_secret_enc, mfa_enrolled FROM users WHERE id = $1`, [BOB]);
    expect(row!.mfa_pending_secret_enc).toMatch(/^v1\./);
    expect(row!.mfa_pending_secret_enc).not.toContain(secret);
    expect(row!.mfa_enrolled).toBe(false); // nothing changes until the code is proven
  });

  it('a wrong code is refused; five wrong codes discard the setup', async () => {
    expect((await bob.post('/api/auth/mfa/enroll/verify', { code: '000000' })).status).toBe(400);
    for (let i = 0; i < 4; i++) await bob.post('/api/auth/mfa/enroll/verify', { code: '000000' });
    const r = await bob.post('/api/auth/mfa/enroll/verify', { code: totp(secret) });
    expect(r.status).toBe(400);
    expect(r.body.error.message).toMatch(/start the authenticator setup again/i);
  });

  it('an expired setup cannot be completed', async () => {
    const s = (await bob.post('/api/auth/mfa/enroll')).body.secret;
    await h.db.query(`UPDATE users SET mfa_pending_expires_at = now() - interval '1 minute' WHERE id = $1`, [BOB]);
    expect((await bob.post('/api/auth/mfa/enroll/verify', { code: totp(s) })).status).toBe(400);
  });

  it('confirming enables MFA, signs out other sessions, and does NOT upgrade the current session', async () => {
    const other = new Client(h.app);
    await other.login('bob');
    secret = (await bob.post('/api/auth/mfa/enroll')).body.secret;
    enrolledAt = Date.now();
    const r = await bob.post('/api/auth/mfa/enroll/verify', { code: totp(secret, enrolledAt) });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body.otherSessionsSignedOut).toBeGreaterThanOrEqual(1);
    await settle();
    expect((await other.get('/api/portal/me')).status).toBe(401);
    expect((await bob.get('/api/auth/mfa/status')).body.enrolled).toBe(true);
    expect((await bob.get('/api/auth/session')).body.user.authStrength).toBe('password');
    const ev = await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'user.mfa_enrolled' AND target_id = $1`, [
      BOB,
    ]);
    expect(ev).toBeTruthy();
  });

  it('the next sign-in requires the code from the app; the enrollment code cannot be replayed', async () => {
    const c2 = new Client(h.app);
    await c2.login('bob', { mfa: false });
    expect((await c2.get('/api/portal/me')).status).toBe(401); // MFA pending: nothing else works
    expect((await c2.post('/api/auth/mfa', { code: totp(secret, enrolledAt) })).status).not.toBe(200); // the enrollment code → replay
    await h.db.query(`UPDATE users SET mfa_last_step = mfa_last_step - 2 WHERE id = $1`, [BOB]); // move on in time
    const m = await c2.post('/api/auth/mfa', { code: totp(secret) });
    expect(m.status, JSON.stringify(m.body)).toBe(200);
    expect((await c2.get('/api/auth/session')).body.user.authStrength).toBe('mfa');
    bob = c2;
  });

  it('replacing or removing needs a recent MFA sign-in', async () => {
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours', expires_at = expires_at WHERE user_id = $1 AND revoked_at IS NULL`,
      [BOB],
    );
    await settle();
    expect((await bob.post('/api/auth/mfa/enroll')).body.error?.code).toBe('REAUTH_REQUIRED');
    const del = await bob.del('/api/auth/mfa');
    expect(del.body.error?.code, JSON.stringify([del.status, del.body])).toBe('REAUTH_REQUIRED');
    const fresh = new Client(h.app);
    await fresh.login('bob');
    expect((await fresh.del('/api/auth/mfa')).status).toBe(200);
    expect((await fresh.get('/api/auth/mfa/status')).body.enrolled).toBe(false);
  });

  it('SSO-only accounts are refused (their IdP enforces MFA)', async () => {
    const erin = new Client(h.app);
    await erin.login('erin');
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_erin'`);
    try {
      expect((await erin.get('/api/auth/mfa/status')).body.available).toBe(false);
      expect((await erin.post('/api/auth/mfa/enroll')).status).toBe(409);
    } finally {
      await h.db.query(
        `UPDATE users SET password_hash = (SELECT password_hash FROM users WHERE id = 'usr_dave') WHERE id = 'usr_erin'`,
      );
    }
  });
});

describe('admin reset (lost phone)', () => {
  it('needs users:write, signs the user out everywhere, and the next sign-in has no MFA step', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const bob = new Client(h.app);
    await bob.login('bob');
    expect((await bob.post('/api/users/usr_alice/reset-mfa')).status).toBe(403);
    const admin = new Client(h.app);
    await admin.login('admin');
    const r = await admin.post('/api/users/usr_alice/reset-mfa', {
      identityCheckId: await verifiedCheck(h.db, 'usr_alice', 'usr_admin', 'mfa_reset'),
    });
    expect(r.status).toBe(200);
    expect(r.body.sessionsRevoked).toBeGreaterThanOrEqual(1);
    expect(r.body.setupUrl).toMatch(/#mfa-setup=dnbms_/); // re-enrollment needs IT's link, not just the password
    await settle();
    expect((await alice.get('/api/portal/me')).status).toBe(401);
    const again = new Client(h.app);
    expect((await again.login('alice', { mfa: false })).mfaRequired).toBe(false);
    expect((await again.get('/api/portal/me')).status).toBe(200);
    expect((await again.get('/api/auth/mfa/status')).body).toMatchObject({ enrolled: false, needsSetupLink: true });
    expect((await again.post('/api/auth/mfa/enroll', { setupToken: tokenOf(r.body.setupUrl) })).status).toBe(200);
    // Never on yourself, even with a confirmed check in hand: the refusal must be the rule, not a missing check.
    const own = await admin.post('/api/users/usr_admin/reset-mfa', {
      identityCheckId: await verifiedCheck(h.db, 'usr_admin', 'usr_admin', 'mfa_reset'),
    });
    expect(own.status).toBe(403);
    expect(own.body.error.message).toMatch(/another administrator/i);
  });

  it('a security admin cannot reset a super admin', async () => {
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) SELECT tenant_id, id, 'security_admin' FROM users WHERE id = 'usr_carol' ON CONFLICT DO NOTHING`,
    );
    const carol = new Client(h.app);
    await carol.login('carol');
    // With a confirmed identity check, so that only the rule about super admins can refuse it.
    const r = await carol.post('/api/users/usr_admin/reset-mfa', {
      identityCheckId: await verifiedCheck(h.db, 'usr_admin', 'usr_carol', 'mfa_reset'),
    });
    expect(r.status).toBe(403);
    expect(r.body.error.message).toMatch(/super admin/i);
    expect(await h.db.one(`SELECT mfa_enrolled FROM users WHERE id = 'usr_admin'`)).toEqual({ mfa_enrolled: true });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
  });
});
