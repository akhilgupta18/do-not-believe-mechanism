/**
 * Roadmap item 5: helpdesk identity checks before a reset, the cooling-off period after one, self-service
 * recovery of a lost authenticator app or passkey, and "my laptop was stolen".
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Client, createHarness, verifiedCheck, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { alertSweep } from '../../apps/api/src/services/alerts.ts';
import { DEMO_DOMAIN, DEMO_PASSWORD } from '../../apps/api/src/db/seed.ts';

let h: Harness;
let admin: Client;
let dave: Client;
const smtp = new FakeSmtp();
const codeIn = (to: string) => {
  const m = [...smtp.mails].reverse().find((x) => x.to.includes(to));
  return m?.subject.match(/(\d{6})/)?.[1];
};
const reason = (r: { body: any }) => r.body?.error?.details?.reason;
const ALICE = `alice@${DEMO_DOMAIN}`;
const BOB = `bob@${DEMO_DOMAIN}`;

beforeAll(async () => {
  await smtp.start();
  h = await createHarness({ smtpAllowedHosts: [`localhost:${smtp.port}`] });
  // Frank is outside the demo domain, so he has no demo mailbox: codes reach him only by email (real behaviour).
  await h.db
    .query(`INSERT INTO users (id, tenant_id, email, display_name, status, kind, password_hash, mfa_enrolled, mfa_secret_enc)
                    SELECT 'usr_frank', tenant_id, 'frank@corp.test', 'Frank Real', 'active', 'person', password_hash, true, mfa_secret_enc FROM users WHERE id = 'usr_alice'`);
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, 'usr_frank', 'user', 'test' FROM users WHERE id = 'usr_alice'`,
  );
  admin = new Client(h.app);
  await admin.login('admin');
  // Dave is a second administrator for the four-eyes checks.
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, id, 'security_admin', 'test' FROM users WHERE id = 'usr_dave'`,
  );
  dave = new Client(h.app);
  await dave.login('dave');
});
afterAll(async () => {
  await h?.close();
  await smtp.stop();
});
beforeEach(() => {
  smtp.mails = [];
});

const mail = (on: boolean) =>
  on
    ? admin.put('/api/settings/email', {
        host: 'localhost',
        port: smtp.port,
        security: 'none',
        fromAddress: 'it@corp.test',
        fromName: 'Corp IT',
      })
    : admin.del('/api/settings/email');
/** Back to a clean state for a person: no waiting period, no open checks, an authenticator app enrolled. */
const fresh = async (userId: string) => {
  await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = $1`, [userId]);
  await h.db.query(
    `UPDATE identity_checks SET status = 'cancelled' WHERE user_id = $1 AND status IN ('pending', 'verified')`,
    [userId],
  );
};
const start = (who: Client, userId: string, body: object) => who.post(`/api/users/${userId}/identity-checks`, body);

describe('helpdesk resets need a verified identity check', () => {
  it('without one (or with one that is not valid for this reset) nothing is reset', async () => {
    await fresh('usr_alice');
    const none = await admin.post('/api/users/usr_alice/reset-mfa');
    expect(none.status).toBe(403);
    expect(reason(none)).toBe('IDENTITY_CHECK_REQUIRED');
    expect((await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: 'idc_made_up' })).status).toBe(403);
    // Pending (not verified), the wrong purpose, someone else's, expired, used: all refused.
    const alice = new Client(h.app);
    await alice.login('alice');
    const pending = (await start(admin, 'usr_alice', { purpose: 'mfa_reset', method: 'device' })).body.id;
    expect(reason(await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: pending }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    );
    const setup = (
      await start(dave, 'usr_alice', {
        purpose: 'mfa_setup',
        method: 'second_admin',
        justification: 'Saw her badge at the desk today',
      })
    ).body.id;
    expect((await admin.post(`/api/identity-checks/${setup}/approve`)).status).toBe(200);
    expect(reason(await dave.post('/api/users/usr_alice/reset-mfa', { identityCheckId: setup }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    ); // wrong purpose
    expect(reason(await admin.post('/api/users/usr_alice/mfa-setup-link', { identityCheckId: setup }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    ); // started by Dave, not admin
    await h.db.query(`UPDATE identity_checks SET expires_at = now() - interval '1 second' WHERE id = $1`, [setup]);
    expect(reason(await dave.post('/api/users/usr_alice/mfa-setup-link', { identityCheckId: setup }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    ); // expired
    // A check that is valid in every way, but for another person: useless for Alice, and still usable for Bob.
    for (const [purpose, url] of [
      ['mfa_reset', 'reset-mfa'],
      ['mfa_setup', 'mfa-setup-link'],
    ] as const) {
      const bobs = (
        await start(admin, 'usr_bob', { purpose, method: 'second_admin', justification: 'ID card checked in person' })
      ).body.id;
      expect((await dave.post(`/api/identity-checks/${bobs}/approve`)).status).toBe(200);
      const r = await admin.post(`/api/users/usr_alice/${url}`, { identityCheckId: bobs });
      expect(r.status).toBe(403);
      expect(reason(r)).toBe('IDENTITY_CHECK_REQUIRED');
      expect(
        (await h.db.one<{ status: string }>(`SELECT status FROM identity_checks WHERE id = $1`, [bobs]))!.status,
      ).toBe('verified');
    }
    await fresh('usr_bob');
    expect(
      (await h.db.one<{ mfa_enrolled: boolean }>(`SELECT mfa_enrolled FROM users WHERE id = 'usr_alice'`))!
        .mfa_enrolled,
    ).toBe(true);
  });

  it('lists which checks are possible: approval needs an MFA sign-in, the code needs a mail server', async () => {
    await fresh('usr_erin');
    await mail(false);
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_erin'`);
    let m = (await admin.get('/api/users/usr_erin/identity-check-methods')).body;
    expect(m.device.available).toBe(false);
    expect(m.second_admin.available).toBe(true);
    expect((await start(admin, 'usr_erin', { purpose: 'mfa_reset', method: 'device' })).status).toBe(409);
    // Without a mail server, a code can't reach a real address (demo users have the demo mailbox instead).
    expect((await admin.get('/api/users/usr_frank/identity-check-methods')).body.email.available).toBe(false);
    expect((await start(admin, 'usr_frank', { purpose: 'mfa_reset', method: 'email' })).status).toBe(409);
    const erin = new Client(h.app);
    await erin.login('erin');
    await mail(true);
    m = (await admin.get('/api/users/usr_erin/identity-check-methods')).body;
    expect(m.device.available).toBe(true);
    expect(m.email.available).toBe(true);
    // A password-only sign-in doesn't count as still holding a factor.
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'password' WHERE user_id = 'usr_erin'`);
    expect((await admin.get('/api/users/usr_erin/identity-check-methods')).body.device.available).toBe(false);
    expect(erin).toBeTruthy();
  });

  it('device: the person approves in the portal from an MFA sign-in; then the reset works once, signs them out, starts the waiting period and emails them', async () => {
    await fresh('usr_alice');
    await mail(true);
    const alice = new Client(h.app);
    await alice.login('alice');
    const c = await start(admin, 'usr_alice', { purpose: 'mfa_reset', method: 'device' });
    expect(c.status, JSON.stringify(c.body)).toBe(201);
    expect(c.body).toMatchObject({
      method: 'device',
      status: 'pending',
      requestedBy: { id: 'usr_admin', name: 'Ada Admin' },
    });
    // Alice sees the request; a password-only sign-in may see it but not decide.
    const mine = (await alice.get('/api/portal/identity-checks')).body.items;
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ id: c.body.id, canDecide: true, selfService: false });
    const weak = new Client(h.app);
    await weak.login('alice');
    await h.db.query(
      `UPDATE user_sessions SET auth_strength = 'password' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_alice' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1)`,
    );
    expect((await weak.get('/api/portal/identity-checks')).body.items[0].canDecide).toBe(false);
    const r0 = await weak.post(`/api/portal/identity-checks/${c.body.id}/decision`, { approve: true });
    expect(r0.status).toBe(403);
    expect(reason(r0)).toBe('MFA_SESSION_REQUIRED');
    // Another person can't decide it.
    const carol = new Client(h.app);
    await carol.login('carol');
    expect((await carol.post(`/api/portal/identity-checks/${c.body.id}/decision`, { approve: true })).status).toBe(409);
    expect((await alice.post(`/api/portal/identity-checks/${c.body.id}/decision`, { approve: true })).status).toBe(200);
    expect((await admin.get(`/api/identity-checks/${c.body.id}`)).body).toMatchObject({
      status: 'verified',
      decidedBy: { id: 'usr_alice' },
    });
    const r = await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: c.body.id });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body.sessionsRevoked).toBeGreaterThan(0);
    expect(new Date(r.body.recoveryUntil).getTime()).toBeGreaterThan(Date.now() + 23 * 3_600_000);
    expect((await alice.get('/api/portal/me')).status).toBe(401);
    // A second reset is refused: first by the waiting period, and the check itself is spent too.
    expect(reason(await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: c.body.id }))).toBe(
      'RECOVERY_COOLOFF',
    );
    const until = (await h.db.one<{ u: Date }>(`SELECT recovery_until AS u FROM users WHERE id = 'usr_alice'`))!.u;
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_alice'`);
    expect(reason(await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: c.body.id }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    );
    await h.db.query(`UPDATE users SET recovery_until = $1 WHERE id = 'usr_alice'`, [until]);
    const ev = await h.db.one<{ details: any }>(
      `SELECT details FROM audit_events WHERE action = 'user.mfa_reset' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.details.identityCheck).toEqual({ id: c.body.id, method: 'device' });
    const notice = smtp.mails.find((m) => m.to.includes(ALICE) && m.subject.includes('sign-in was reset'));
    expect(notice?.text).toMatch(/reset[\s\S]*by admin@/);
    expect(notice?.text).toMatch(/high or critical stay closed/);
  });

  it('during the waiting period high and critical apps stay closed (low and medium open), no new reset starts, and only another admin ends it early', async () => {
    // Alice was reset in the test above. She signs in again with a fresh authenticator app.
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_carol') WHERE id = 'usr_alice'`,
    );
    const alice = new Client(h.app);
    await alice.login('alice');
    expect((await alice.get('/api/portal/me')).body.recoveryUntil).toBeTruthy();
    const apps = Object.fromEntries((await alice.get('/api/portal/apps')).body.items.map((a: any) => [a.id, a]));
    expect(apps.app_gitlab.decision.code).toBe('RECENT_RECOVERY'); // high
    expect(apps.app_gitlab.status).toBe('denied');
    expect(apps.app_grafana.decision.code).not.toBe('RECENT_RECOVERY'); // medium
    const again = await start(admin, 'usr_alice', {
      purpose: 'mfa_reset',
      method: 'second_admin',
      justification: 'Called again from a new number',
    });
    expect(again.status).toBe(409);
    expect(reason(again)).toBe('RECOVERY_COOLOFF');
    expect((await alice.post('/api/users/usr_alice/end-recovery')).status).toBe(403);
    expect((await admin.post('/api/users/usr_alice/end-recovery')).status).toBe(200);
    expect(
      await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'user.recovery_ended' AND target_id = 'usr_alice'`),
    ).toBeTruthy();
    const after = Object.fromEntries((await alice.get('/api/portal/apps')).body.items.map((a: any) => [a.id, a]));
    expect(after.app_gitlab.decision.code).not.toBe('RECENT_RECOVERY');
    expect((await admin.post('/api/users/usr_alice/end-recovery')).status).toBe(409);
  });

  it('device: refusing it blocks the reset, flags the account and alerts the security team', async () => {
    await fresh('usr_carol');
    const carol = new Client(h.app);
    await carol.login('carol');
    const c = (await start(admin, 'usr_carol', { purpose: 'mfa_reset', method: 'device' })).body;
    expect((await carol.post(`/api/portal/identity-checks/${c.id}/decision`, { approve: false })).status).toBe(200);
    expect((await admin.get(`/api/identity-checks/${c.id}`)).body.status).toBe('denied');
    expect(reason(await admin.post('/api/users/usr_carol/reset-mfa', { identityCheckId: c.id }))).toBe(
      'IDENTITY_CHECK_REQUIRED',
    );
    expect(
      await h.db.one(`SELECT 1 FROM risk_signals WHERE user_id = 'usr_carol' AND kind = 'identity_check_refused'`),
    ).toBeTruthy();
    // The alert goes out (category "recovery", on by default).
    await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
    smtp.mails = [];
    await alertSweep(h.app.deps);
    expect(smtp.mails.map((m) => m.subject + m.text).join(' | ')).toMatch(/reset was refused/);
  });

  it('email: the code goes to the person; only the admin who started it can enter it; five wrong codes end it', async () => {
    await fresh('usr_erin');
    await mail(true);
    const c = (await start(admin, 'usr_erin', { purpose: 'mfa_reset', method: 'email' })).body;
    const code = codeIn(`erin@${DEMO_DOMAIN}`)!;
    expect(code).toMatch(/^\d{6}$/);
    expect(smtp.mails.at(-1)!.text).toContain('Read it out to the help desk only if YOU called them');
    expect((await dave.post(`/api/identity-checks/${c.id}/code`, { code })).status).toBe(403);
    const wrong = code === '000000' ? '111111' : '000000';
    expect((await admin.post(`/api/identity-checks/${c.id}/code`, { code: wrong })).status).toBe(400);
    expect((await admin.post(`/api/identity-checks/${c.id}/code`, { code: ` ${code} ` })).body.status).toBe('verified');
    expect((await admin.post('/api/users/usr_erin/reset-mfa', { identityCheckId: c.id })).status).toBe(200);
    // Guessing: five wrong codes and the check is over, even the right code no longer works.
    await fresh('usr_erin');
    const g = (await start(admin, 'usr_erin', { purpose: 'mfa_setup', method: 'email' })).body;
    const right = codeIn(`erin@${DEMO_DOMAIN}`)!;
    const bad = right === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) await admin.post(`/api/identity-checks/${g.id}/code`, { code: bad });
    expect((await admin.post(`/api/identity-checks/${g.id}/code`, { code: right })).status).toBe(409);
    expect((await admin.get(`/api/identity-checks/${g.id}`)).body.status).toBe('expired');
  });

  it('second administrator: needs a written reason; never the one who started it or the person themself', async () => {
    await fresh('usr_bob');
    expect((await start(admin, 'usr_bob', { purpose: 'mfa_setup', method: 'second_admin' })).status).toBe(400);
    const c = (
      await start(admin, 'usr_bob', {
        purpose: 'mfa_setup',
        method: 'second_admin',
        justification: 'New joiner, ID checked in person by me',
      })
    ).body;
    expect((await admin.get('/api/identity-checks')).body.items.find((x: any) => x.id === c.id)).toMatchObject({
      canApprove: false,
      userEmail: BOB,
    });
    expect((await dave.get('/api/identity-checks')).body.items.find((x: any) => x.id === c.id)).toMatchObject({
      canApprove: true,
      justification: 'New joiner, ID checked in person by me',
    });
    expect((await admin.post(`/api/identity-checks/${c.id}/approve`)).status).toBe(403);
    expect((await dave.post(`/api/identity-checks/${c.id}/approve`)).status).toBe(200);
    expect((await dave.post(`/api/identity-checks/${c.id}/approve`)).status).toBe(409);
    const link = await admin.post('/api/users/usr_bob/mfa-setup-link', { identityCheckId: c.id });
    expect(link.status, JSON.stringify(link.body)).toBe(200);
    expect(link.body.setupUrl).toMatch(/mfa-setup=dnbms_/);
    // A check about yourself can't be approved by you.
    await fresh('usr_dave');
    const self = (
      await start(admin, 'usr_dave', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'Dave lost his phone at the airport',
      })
    ).body;
    expect((await dave.post(`/api/identity-checks/${self.id}/approve`)).status).toBe(403);
    expect((await admin.post(`/api/identity-checks/${self.id}/cancel`)).body.status).toBe('cancelled');
  });

  it('no one starts a check for themself, and the waiting period can be turned off', async () => {
    expect(
      (
        await start(admin, 'usr_admin', {
          purpose: 'mfa_reset',
          method: 'second_admin',
          justification: 'I lost my own phone, honestly',
        })
      ).status,
    ).toBe(403);
    expect((await admin.patch('/api/settings', { recoveryCooloffHours: 0 })).status).toBe(200);
    await fresh('usr_erin');
    const c = (
      await start(admin, 'usr_erin', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'Video call with ID on camera',
      })
    ).body;
    await dave.post(`/api/identity-checks/${c.id}/approve`);
    expect(
      (await admin.post('/api/users/usr_erin/reset-mfa', { identityCheckId: c.id })).body.recoveryUntil,
    ).toBeNull();
    expect((await admin.patch('/api/settings', { recoveryCooloffHours: 24 })).status).toBe(200);
    expect((await admin.patch('/api/settings', { recoveryCooloffHours: 1000 })).status).toBe(400);
  });
});

describe('self-service recovery (lost authenticator app or passkey)', () => {
  /** Password right, stuck at the authenticator step. */
  const halfSignedIn = async (user: string) => {
    const c = new Client(h.app);
    const r = await c.post('/api/auth/login', { email: `${user}@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    expect(r.body.mfaRequired, JSON.stringify(r.body)).toBe(true);
    return c;
  };
  const enrolled = (id: string) =>
    h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin'), recovery_until = NULL WHERE id = $1`,
      [id],
    );

  it('password + emailed code (no other sign-in): clears the lost factors, signs out everywhere, waiting period, and this browser may set up a new app', async () => {
    await mail(true);
    await enrolled('usr_erin');
    await fresh('usr_erin');
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_erin'`);
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, name) SELECT 'wac_lost', tenant_id, id, 'cred-lost', 'AA', 0, 'Lost key' FROM users WHERE id = 'usr_erin'`,
    );
    const c = await halfSignedIn('erin');
    expect((await c.post('/api/auth/recovery/complete')).status).toBe(409); // nothing started
    const s = await c.post('/api/auth/recovery/start');
    expect(s.status, JSON.stringify(s.body)).toBe(201);
    expect(s.body).toMatchObject({ active: true, emailOk: false, needsDevice: false, ready: false });
    const code = codeIn(`erin@${DEMO_DOMAIN}`)!;
    expect((await c.post('/api/auth/recovery/code', { code: code === '000000' ? '111111' : '000000' })).status).toBe(
      400,
    );
    expect((await c.post('/api/auth/recovery/code', { code })).body).toMatchObject({ emailOk: true, ready: true });
    const done = await c.post('/api/auth/recovery/complete');
    expect(done.status, JSON.stringify(done.body)).toBe(200);
    expect(done.body.next).toBe('/portal/security');
    const u = await h.db.one<{ mfa_enrolled: boolean; recovery_until: Date | null; passkeys: number }>(
      `SELECT mfa_enrolled, recovery_until, (SELECT count(*)::int FROM webauthn_credentials WHERE user_id = 'usr_erin') AS passkeys FROM users WHERE id = 'usr_erin'`,
    );
    expect(u).toMatchObject({ mfa_enrolled: false, passkeys: 0 });
    expect(u!.recovery_until).toBeTruthy();
    // The new sign-in is password-strength and may enroll a first authenticator app without a setup link.
    expect((await c.get('/api/portal/me')).body.user.authStrength).toBe('password');
    expect((await c.post('/api/auth/mfa/enroll')).status).toBe(200);
    expect(
      await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'user.recovered' AND target_id = 'usr_erin'`),
    ).toBeTruthy();
    expect(
      smtp.mails.some((m) => m.to.includes(`erin@${DEMO_DOMAIN}`) && m.subject.includes('sign-in was reset')),
    ).toBe(true);
    // Recovering again during the waiting period is refused.
    await enrolled('usr_erin');
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_erin'`);
    const again = await halfSignedIn('erin');
    expect(reason(await again.post('/api/auth/recovery/start'))).toBe('RECOVERY_COOLOFF');
  });

  it('when the person is still signed in with MFA somewhere, that browser must approve; refusing it ends the attempt', async () => {
    await mail(true);
    await enrolled('usr_alice');
    await fresh('usr_alice');
    const laptop = new Client(h.app);
    await laptop.login('alice');
    const c = await halfSignedIn('alice');
    expect((await c.post('/api/auth/recovery/start')).body).toMatchObject({ needsDevice: true });
    await c.post('/api/auth/recovery/code', { code: codeIn(`alice@${DEMO_DOMAIN}`)! });
    const notReady = await c.post('/api/auth/recovery/complete');
    expect(notReady.status).toBe(409);
    expect(reason(notReady)).toBe('RECOVERY_NOT_READY');
    const ask = (await laptop.get('/api/portal/identity-checks')).body.items;
    expect(ask).toHaveLength(1);
    expect(ask[0].selfService).toBe(true);
    // The recovering browser itself doesn't see (or approve) its own request: only a browser that already had MFA can.
    expect((await c.get('/api/portal/identity-checks')).body?.items ?? []).toHaveLength(0);
    const self = await c.post(`/api/portal/identity-checks/${ask[0].id}/decision`, { approve: true });
    expect([401, 403, 404]).toContain(self.status);
    expect((await c.post('/api/auth/recovery/complete')).status).toBe(409); // still not approved
    expect((await laptop.post(`/api/portal/identity-checks/${ask[0].id}/decision`, { approve: true })).status).toBe(
      200,
    );
    expect((await c.post('/api/auth/recovery/complete')).status).toBe(200);
    // Refusal: an attacker with the password is stopped and the account flagged.
    await enrolled('usr_alice');
    await fresh('usr_alice');
    const owner = new Client(h.app);
    await owner.login('alice');
    const attacker = await halfSignedIn('alice');
    await attacker.post('/api/auth/recovery/start');
    await attacker.post('/api/auth/recovery/code', { code: codeIn(`alice@${DEMO_DOMAIN}`)! });
    const req = (await owner.get('/api/portal/identity-checks')).body.items[0];
    expect((await owner.post(`/api/portal/identity-checks/${req.id}/decision`, { approve: false })).status).toBe(200);
    expect([401, 409]).toContain((await attacker.post('/api/auth/recovery/complete')).status);
    expect(
      (await h.db.one<{ mfa_enrolled: boolean }>(`SELECT mfa_enrolled FROM users WHERE id = 'usr_alice'`))!
        .mfa_enrolled,
    ).toBe(true);
    expect(
      await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'identity_check.denied' AND target_id = 'usr_alice'`),
    ).toBeTruthy();
  });

  it('refused: when signed in with MFA, without factors, without a mail server', async () => {
    await mail(true);
    await enrolled('usr_alice');
    await fresh('usr_alice');
    const strong = new Client(h.app);
    await strong.login('alice');
    expect((await strong.post('/api/auth/recovery/start')).status).toBe(409);
    expect([401, 403]).toContain((await new Client(h.app).post('/api/auth/recovery/start')).status);
    await h.db.query(`UPDATE users SET mfa_enrolled = false, mfa_secret_enc = NULL WHERE id = 'usr_bob'`);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_bob'`);
    const bob = new Client(h.app);
    await bob.login('bob', { mfa: false });
    expect((await bob.post('/api/auth/recovery/start')).body.error.message).toMatch(/no authenticator app or passkey/);
    await mail(false);
    const c = new Client(h.app);
    expect(
      (await c.post('/api/auth/login', { email: 'frank@corp.test', password: DEMO_PASSWORD, organization: 'demo' }))
        .body.mfaRequired,
    ).toBe(true);
    expect(reason(await c.post('/api/auth/recovery/start'))).toBe('NO_MAIL');
    await mail(true);
  });
});

describe('a lost or stolen device', () => {
  it('the owner reports it: it can never be used again, its sessions end, the owner is signed out elsewhere but not here', async () => {
    await fresh('usr_alice');
    await enrolledAlice();
    const here = new Client(h.app);
    await here.login('alice');
    const elsewhere = new Client(h.app);
    await elsewhere.login('alice');
    await h.db
      .query(`INSERT INTO access_sessions (id, tenant_id, user_id, application_id, device_id, outcome, expires_at)
                      SELECT 'acs_lost1', tenant_id, 'usr_alice', 'app_wiki', 'dev_alice_mbp', 'ALLOW', now() + interval '1 hour' FROM users WHERE id = 'usr_alice'`);
    // Someone else can't report Alice's device.
    const bob = new Client(h.app);
    await bob.login('bob');
    expect((await bob.post('/api/portal/devices/dev_alice_mbp/report-lost')).status).toBe(404);
    const r = await here.post('/api/portal/devices/dev_alice_mbp/report-lost');
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body.accessSessionsEnded).toBe(1);
    expect(r.body.signInsEnded).toBeGreaterThan(0);
    expect((await here.get('/api/portal/me')).status).toBe(200);
    expect((await elsewhere.get('/api/portal/me')).status).toBe(401);
    const d = await h.db.one<{
      lost_at: Date | null;
      token_hash: string | null;
      cert_fingerprint: string | null;
      posture_status: string;
      failed_checks: string[];
    }>(
      `SELECT lost_at, token_hash, cert_fingerprint, posture_status, failed_checks FROM devices WHERE id = 'dev_alice_mbp'`,
    );
    expect(d!.lost_at).toBeTruthy();
    expect(d!.token_hash).toBeNull();
    expect(d!.cert_fingerprint).toBeNull();
    expect(d!.posture_status).toBe('blocked');
    expect(d!.failed_checks).toEqual(['lost']);
    expect(
      (await here.get('/api/portal/devices')).body.items.find((x: any) => x.id === 'dev_alice_mbp').lost_at,
    ).toBeTruthy();
    expect((await here.post('/api/portal/devices/dev_alice_mbp/report-lost')).status).toBe(404); // once
    await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
    smtp.mails = [];
    await alertSweep(h.app.deps);
    expect(smtp.mails.map((m) => m.subject + m.text).join(' | ')).toMatch(/reported lost or stolen/);
  });

  it('a password reset by the help desk alerts the administrators, like an authenticator reset', async () => {
    await fresh('usr_erin');
    await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
    await alertSweep(h.app.deps);
    smtp.mails = [];
    const before = await h.db.one<{ password_hash: string }>(`SELECT password_hash FROM users WHERE id = 'usr_erin'`);
    const r = await admin.post('/api/users/usr_erin/password-reset-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_erin', 'usr_admin', 'password_reset'),
    });
    expect(r.status, r.text).toBe(200);
    await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
    await alertSweep(h.app.deps);
    const sent = smtp.mails.map((m) => m.subject + m.text).join(' | ');
    expect(sent).toMatch(/Password reset by the help desk/);
    expect(sent).not.toContain(new URL(r.body.resetUrl).hash.slice(1));
    await h.db.query(`UPDATE users SET password_hash = $1 WHERE id = 'usr_erin'`, [before!.password_hash]); // the link ended the old password
  });

  it('an admin can report any device; removing a device ends its access sessions too', async () => {
    const dev = 'dev_carol_mbp';
    const r = await admin.post(`/api/devices/${dev}/report-lost`);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(await h.db.one(`SELECT 1 FROM devices WHERE id = $1 AND lost_at IS NOT NULL`, [dev])).toBeTruthy();
    expect(
      await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'device.reported_lost' AND device_id = $1`, [dev]),
    ).toBeTruthy();
    expect((await dave.post('/api/devices/dev_alice_mbp/report-lost')).status).toBe(404); // already lost
    const bob = new Client(h.app);
    await bob.login('bob');
    const reg = await bob.post('/api/portal/devices', {
      name: 'Bob temp',
      osType: 'macos',
      osVersion: '26.1',
      diskEncrypted: true,
      edrRunning: true,
      managed: false,
    });
    expect(reg.status).toBe(201);
    await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, device_id, outcome, expires_at)
                      SELECT 'acs_rm1', tenant_id, 'usr_bob', 'app_wiki', $1, 'ALLOW', now() + interval '1 hour' FROM users WHERE id = 'usr_bob'`,
      [reg.body.id],
    );
    expect((await bob.del(`/api/portal/devices/${reg.body.id}`)).status).toBe(200);
    const open = await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM access_sessions WHERE device_id = $1 AND terminated_at IS NULL`,
      [reg.body.id],
    );
    expect(open!.n).toBe(0);
  });
});

async function enrolledAlice() {
  await h.db.query(
    `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = COALESCE(mfa_secret_enc, (SELECT mfa_secret_enc FROM users WHERE id = 'usr_carol')) WHERE id = 'usr_alice'`,
  );
}

describe('review fixes', () => {
  const halfSignedIn = async (user: string) => {
    const c = new Client(h.app);
    const r = await c.post('/api/auth/login', { email: `${user}@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    expect(r.body.mfaRequired).toBe(true);
    return c;
  };

  it('administrators cannot recover by themselves: their password and mailbox must not open the console', async () => {
    await mail(true);
    await fresh('usr_dave');
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin') WHERE id = 'usr_dave'`,
    );
    const c = await halfSignedIn('dave');
    const r = await c.post('/api/auth/recovery/start');
    expect(r.status).toBe(409);
    expect(reason(r)).toBe('ADMIN_RECOVERY_BY_HELPDESK');
    expect(smtp.mails).toHaveLength(0);
  });

  it('starting recovery gives the half-finished sign-in as long as the check (not 10 minutes)', async () => {
    await mail(true);
    await fresh('usr_erin');
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin') WHERE id = 'usr_erin'`,
    );
    const c = await halfSignedIn('erin');
    expect((await c.post('/api/auth/recovery/start')).status).toBe(201);
    const s = await h.db.one<{ left: number }>(
      `SELECT extract(epoch FROM expires_at - now())::int AS left FROM user_sessions WHERE user_id = 'usr_erin' AND state = 'mfa_pending' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
    );
    expect(s!.left).toBeGreaterThan(14 * 60);
  });

  it('guesses sent in parallel still get only five tries at the code', async () => {
    await mail(true);
    await fresh('usr_erin');
    const g = (await start(admin, 'usr_erin', { purpose: 'mfa_setup', method: 'email' })).body;
    const right = codeIn(`erin@${DEMO_DOMAIN}`)!;
    const bad = right === '000000' ? '111111' : '000000';
    await Promise.all(Array.from({ length: 12 }, () => admin.post(`/api/identity-checks/${g.id}/code`, { code: bad })));
    const row = await h.db.one<{ code_attempts: number; status: string }>(
      `SELECT code_attempts, status FROM identity_checks WHERE id = $1`,
      [g.id],
    );
    expect(row!.code_attempts).toBeLessThanOrEqual(5);
    expect(row!.status).toBe('expired');
    expect((await admin.post(`/api/identity-checks/${g.id}/code`, { code: right })).status).toBe(409);
  });

  it('during the waiting period a setup link can still be issued (not a reset), but no new reset', async () => {
    await fresh('usr_bob');
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_bob'`);
    expect(
      reason(
        await start(admin, 'usr_bob', {
          purpose: 'mfa_reset',
          method: 'second_admin',
          justification: 'Lost phone again, ID checked',
        }),
      ),
    ).toBe('RECOVERY_COOLOFF');
    const c = await start(admin, 'usr_bob', {
      purpose: 'mfa_setup',
      method: 'second_admin',
      justification: 'His setup link expired, ID checked',
    });
    expect(c.status).toBe(201);
    // The admin can find it again after closing the dialog (and continue once confirmed).
    expect((await admin.get('/api/identity-checks?userId=usr_bob')).body.items.map((x: any) => x.id)).toContain(
      c.body.id,
    );
    expect((await dave.get('/api/identity-checks?userId=usr_bob')).body.items).toEqual([]);
    await dave.post(`/api/identity-checks/${c.body.id}/approve`);
    expect((await admin.get('/api/identity-checks?userId=usr_bob')).body.items[0]).toMatchObject({
      id: c.body.id,
      status: 'verified',
    });
    expect((await admin.post('/api/users/usr_bob/mfa-setup-link', { identityCheckId: c.body.id })).status).toBe(200);
    expect(
      (await h.db.one<{ until: Date | null }>(`SELECT recovery_until AS until FROM users WHERE id = 'usr_bob'`))!.until,
    ).toBeTruthy(); // not shortened
  });

  it('report lost: a security admin cannot do it to a super admin; an admin reporting their own device stays signed in', async () => {
    expect((await dave.post('/api/devices/dev_admin_mbp/report-lost')).status).toBe(403);
    const own = await admin.post('/api/devices/dev_admin_mbp/report-lost');
    expect(own.status, JSON.stringify(own.body)).toBe(200);
    expect((await admin.get('/api/auth/session')).body.user?.id).toBe('usr_admin');
  });

  it('a lost device stays blocked: no demo re-binding, no claim, and access decisions see it as blocked', async () => {
    // dev_alice_mbp was reported lost above.
    const alice = new Client(h.app);
    await enrolledAlice();
    await alice.login('alice');
    expect((await alice.post('/api/portal/devices/dev_alice_mbp/use-demo')).status).toBe(404);
    const { buildAccessContext, loadUserFacts } = await import('../../apps/api/src/services/context.ts');
    const tenantId = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_alice'`))!
      .tenant_id;
    const device = await h.db.one<any>(`SELECT * FROM devices WHERE id = 'dev_alice_mbp'`);
    // Pretend its last facts were perfect: still blocked.
    const app = await h.db.one<any>(`SELECT * FROM applications WHERE id = 'app_wiki'`);
    const { ctx } = await buildAccessContext(h.db, {
      tenantId,
      user: (await loadUserFacts(h.db, tenantId, 'usr_alice'))!,
      app,
      device: { ...device, posture_status: 'healthy', failed_checks: [] },
      authStrength: 'mfa',
      sessionStartedAt: new Date().toISOString(),
      ip: '127.0.0.1',
    });
    expect(ctx.device).toMatchObject({ posture: 'blocked', failedChecks: ['lost'] });
  });
});

describe('demo mode: a demo mailbox instead of a mail server', () => {
  it('codes for demo users can be fetched (no mail server needed) for both the help-desk check and self-service recovery', async () => {
    const d = await createHarness();
    try {
      expect(await d.db.one(`SELECT 1 FROM email_settings`)).toBeFalsy();
      const ada = new Client(d.app);
      await ada.login('admin');
      const m = (await ada.get('/api/users/usr_erin/identity-check-methods')).body;
      expect(m.email).toMatchObject({ available: true });
      expect(m.email.note).toMatch(/Fetch demo code/);
      expect((await new Client(d.app).get('/api/dev/identity-code?email=carol@demo.dnb.local')).status).toBe(404); // nothing yet
      const c = (await ada.post('/api/users/usr_erin/identity-checks', { purpose: 'mfa_reset', method: 'email' })).body;
      const code = (await new Client(d.app).get('/api/dev/identity-code?email=erin@demo.dnb.local')).body.code;
      expect(code).toMatch(/^\d{6}$/);
      expect((await ada.post(`/api/identity-checks/${c.id}/code`, { code })).body.status).toBe('verified');
      // Self-service recovery works in the demo too.
      const alice = new Client(d.app);
      expect(
        (await alice.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).body
          .mfaRequired,
      ).toBe(true);
      expect((await alice.post('/api/auth/recovery/start')).status).toBe(201);
      const rc = (await new Client(d.app).get('/api/dev/identity-code?email=alice@demo.dnb.local')).body.code;
      expect((await alice.post('/api/auth/recovery/code', { code: rc })).body.emailOk).toBe(true);
      // Only seeded demo addresses have a mailbox.
      expect((await new Client(d.app).get('/api/dev/identity-code?email=someone@corp.test')).status).toBe(404);
    } finally {
      await d.close();
    }
  });

  it('outside demo mode the helper does not exist', async () => {
    const real = await createHarness({ demoMode: false });
    try {
      expect((await new Client(real.app).get('/api/dev/identity-code?email=erin@demo.dnb.local')).status).toBe(404);
    } finally {
      await real.close();
    }
  });
});

describe('third review fixes', () => {
  it('reporting a device lost needs an MFA or passkey sign-in when the person has one; without any factor a password is enough', async () => {
    await fresh('usr_carol');
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = COALESCE(mfa_secret_enc, (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin')) WHERE id = 'usr_erin'`,
    );
    const weak = new Client(h.app);
    await weak.login('erin');
    await h.db.query(
      `UPDATE user_sessions SET auth_strength = 'password' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_erin' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1)`,
    );
    const r = await weak.post('/api/portal/devices/dev_erin_pc/report-lost');
    expect(r.status).toBe(403);
    expect(reason(r)).toBe('MFA_SESSION_REQUIRED');
    // Bob has no authenticator app or passkey (see above): his password sign-in may report his laptop.
    const bob = new Client(h.app);
    await bob.login('bob', { mfa: false });
    await h.db.query(
      `INSERT INTO sign_in_browsers (token_hash, user_id, tenant_id, expires_at) SELECT 'known-laptop', id, tenant_id, now() + interval '1 day' FROM users WHERE id = 'usr_bob'`,
    );
    expect((await bob.post('/api/portal/devices/dev_bob_win/report-lost')).status).toBe(200);
    // Its browsers are strangers again.
    expect(await h.db.one(`SELECT 1 FROM sign_in_browsers WHERE user_id = 'usr_bob'`)).toBeFalsy();
    // And the record stays: the owner can't remove a lost device.
    expect((await bob.del('/api/portal/devices/dev_bob_win')).status).toBe(409);
  });

  it('the waiting period is checked again when the reset happens, and a recovery ends open help-desk checks', async () => {
    await fresh('usr_erin');
    const c = (
      await start(admin, 'usr_erin', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'Called from the office, ID checked',
      })
    ).body;
    await dave.post(`/api/identity-checks/${c.id}/approve`);
    // Meanwhile a reset happened (e.g. a self-service recovery): the confirmed check can't be used now.
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_erin'`);
    const r = await admin.post('/api/users/usr_erin/reset-mfa', { identityCheckId: c.id });
    expect(r.status).toBe(409);
    expect(reason(r)).toBe('RECOVERY_COOLOFF');
    expect((await admin.get(`/api/identity-checks/${c.id}`)).body.status).toBe('verified'); // not used up
  });

  it('a recovery refused at the last step (waiting period) does not use up its check', async () => {
    await mail(true);
    await fresh('usr_alice');
    await enrolledAlice();
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_alice'`); // no other sign-in to approve from
    const c = new Client(h.app);
    expect((await c.post('/api/auth/login', { email: ALICE, password: DEMO_PASSWORD })).body.mfaRequired).toBe(true);
    await c.post('/api/auth/recovery/start');
    await c.post('/api/auth/recovery/code', { code: codeIn(ALICE)! });
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_alice'`);
    expect(reason(await c.post('/api/auth/recovery/complete'))).toBe('RECOVERY_COOLOFF');
    expect(
      (await h.db.one<{ status: string }>(
        `SELECT status FROM identity_checks WHERE user_id = 'usr_alice' AND purpose = 'self_recovery' ORDER BY created_at DESC LIMIT 1`,
      ))!.status,
    ).toBe('pending');
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_alice'`);
    // Finishing it cancels a help-desk reset check that was still open.
    const open = (
      await start(admin, 'usr_alice', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'She called about her phone too',
      })
    ).body;
    expect((await c.post('/api/auth/recovery/complete')).status).toBe(200);
    expect((await admin.get(`/api/identity-checks/${open.id}`)).body.status).toBe('cancelled');
  });
});
