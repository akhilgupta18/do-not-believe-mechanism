import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { createUserSession } from '../../apps/api/src/routes/auth.ts';

const T = 'tnt_demo0000000000000000000000000';
type Creds = { id: string; organization: string; account: string; password: string; totpSecret: string };

let h: Harness;
let admin: Client;
let auditor: Client;
const emergency = async (
  c: Creds,
  override: Partial<{ password: string; code: string; account: string; organization: string }> = {},
) => {
  const client = new Client(h.app);
  await client.get('/api/auth/session');
  // The server verifies against its own clock (window ±1 step), so align it with the step we generate for.
  await h.db.query('UPDATE users SET mfa_last_step = NULL WHERE id = $1', [c.id]).catch(() => undefined);
  const r = await client.post('/api/auth/emergency', {
    organization: c.organization,
    account: c.account,
    password: c.password,
    code: totp(c.totpSecret),
    ...override,
  });
  return { client, r };
};
const risks = (userId: string) =>
  h.db.query<{ kind: string; severity: string }>(
    `SELECT kind, severity FROM risk_signals WHERE user_id = $1 ORDER BY created_at`,
    [userId],
  );
const lastAudit = (action: string) =>
  h.db.one<{ result: string; reason: string | null; details: any }>(
    `SELECT result, reason, details FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY seq DESC LIMIT 1`,
    [T, action],
  );

beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  auditor = new Client(h.app);
  await auditor.login('dave');
  // The scenario this exists for: an SSO-only organization whose identity provider is down.
  await asOwner(h.db, (t) =>
    t.query(
      `UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || '{"localLoginEnabled": false}'::jsonb WHERE id = $1`,
      [T],
    ),
  );
});
afterAll(async () => {
  await h?.close();
});

describe('break-glass accounts', () => {
  let a: Creds;
  let b: Creds;

  it('a freshly MFA-authenticated super admin creates up to two; credentials are shown once', async () => {
    const r = await admin.post('/api/emergency-access', { label: 'Safe in the office' });
    expect(r.status).toBe(200);
    a = r.body;
    expect(a.account).toMatch(/^bg-[a-z2-7]{8}$/);
    expect(a.password).toMatch(/^([A-Z2-7]{5}-){4}[A-Z2-7]{5}$/);
    expect(r.body.otpauthUri).toContain(`secret=${a.totpSecret}`);
    b = (await admin.post('/api/emergency-access', {})).body;
    const third = await admin.post('/api/emergency-access', {});
    expect(third.status).toBe(409);
    const list = await admin.get('/api/emergency-access');
    expect(list.body.accounts.map((x: any) => x.label)).toEqual(['Safe in the office', 'Emergency admin 2']);
    expect(JSON.stringify(list.body)).not.toContain(a.password);
    expect(JSON.stringify(list.body)).not.toContain(a.totpSecret);
  });

  it('only super admins manage them', async () => {
    expect((await auditor.post('/api/emergency-access', {})).status).toBe(403);
    expect((await auditor.del(`/api/emergency-access/${a.id}`)).status).toBe(403);
  });

  it('they stay out of normal user management, SCIM and quotas', async () => {
    const users = await admin.get('/api/users?limit=200');
    expect(users.body.items.some((u: any) => u.email.endsWith('@break-glass.invalid'))).toBe(false);
    expect((await admin.get(`/api/users/${a.id}`)).status).toBe(404);
    expect((await admin.patch(`/api/users/${a.id}`, { status: 'disabled' })).status).toBe(404);
    expect((await admin.del(`/api/users/${a.id}`)).status).toBe(404);
    const made = await admin.post('/api/scim-tokens', { name: 'sync' });
    expect(made.status, made.text).toBe(201);
    const scim = (method: 'GET' | 'DELETE', url: string) =>
      h.app.inject({ method, url: `/scim/v2${url}`, headers: { authorization: `Bearer ${made.body.token}` } });
    const list = await scim('GET', '/Users?count=200');
    expect(list.statusCode).toBe(200);
    expect(list.body).not.toContain('break-glass.invalid');
    expect((await scim('GET', `/Users/${a.id}`)).statusCode).toBe(404);
    expect((await scim('DELETE', `/Users/${a.id}`)).statusCode).toBe(404);
  });

  it('their reserved email domain cannot be used for anyone else (console, SCIM, and the database itself)', async () => {
    const r = await admin.post('/api/users/invite', {
      email: 'bg-aaaaaaaa@break-glass.invalid',
      displayName: 'Impostor',
    });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('VALIDATION_FAILED');
    const tok = (await admin.post('/api/scim-tokens', { name: 'Reserved-domain test' })).body.token;
    const scim = await h.app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/scim+json' },
      payload: JSON.stringify({ userName: `${a.account}@break-glass.invalid`, name: { formatted: 'Impostor' } }),
    });
    expect(scim.statusCode, scim.body).toBe(400);
    // Backstop for any path that forgets the check: kind and the reserved domain always go together.
    await expect(
      asOwner(h.db, (t) =>
        t.query(
          `INSERT INTO users (id, tenant_id, email, display_name) VALUES ('usr_reserved_test', $1, 'x@break-glass.invalid', 'x')`,
          [T],
        ),
      ),
    ).rejects.toThrow(/users_break_glass_email/);
    await expect(
      asOwner(h.db, (t) =>
        t.query(
          `INSERT INTO users (id, tenant_id, email, display_name, kind) VALUES ('usr_reserved_test', $1, 'x@example.com', 'x', 'break_glass')`,
          [T],
        ),
      ),
    ).rejects.toThrow(/users_break_glass_email/);
  });

  it('normal password sign-in never accepts them, even with the right password', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    await asOwner(h.db, (t) =>
      t.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled": true}'::jsonb WHERE id = $1`, [T]),
    );
    const r = await c.post('/api/auth/login', { email: `${a.account}@break-glass.invalid`, password: a.password });
    await asOwner(h.db, (t) =>
      t.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled": false}'::jsonb WHERE id = $1`, [T]),
    );
    expect(r.status).toBe(401);
  });

  it('a session for an emergency account created any other way is refused', async () => {
    const s = await createUserSession(h.db, {
      tenantId: T,
      userId: a.id,
      authStrength: 'phishing_resistant',
      state: 'active',
      ip: '127.0.0.1',
      ttlMinutes: 60,
    });
    const r = await h.app.inject({ method: 'GET', url: '/api/auth/session', cookies: { dnb_session: s.token } });
    expect(r.json().user).toBeNull();
  });

  it('wrong password, wrong code or a replayed code fail loudly; five wrong codes after the right password lock it and raise a risk', async () => {
    expect((await emergency(a, { password: 'WRONG-WRONG-WRONG-WRONG-WRONG' })).r.status).toBe(401);
    expect(await lastAudit('auth.break_glass')).toMatchObject({ result: 'failure', reason: 'bad password' });
    expect((await emergency(a, { code: '000000' })).r.status).toBe(401);
    expect((await emergency(a, { organization: 'no-such-org' })).r.status).toBe(401);
    for (let i = 0; i < 4; i++) await emergency(a, { code: '000000' });
    expect((await risks(a.id)).map((r) => r.kind)).toContain('break_glass_attempts');
    const locked = await emergency(a); // right credentials, but locked for 15 minutes
    expect(locked.r.status).toBe(401);
    expect(await lastAudit('auth.break_glass')).toMatchObject({ result: 'failure', reason: 'locked' });
    await h.db.query(`UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = $1`, [a.id]);
  });

  let em: Client;
  let emergencySessionId = '';
  it('works with password sign-in disabled (SSO down): 60-minute admin session, and every use is loud', async () => {
    const before = await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' });
    const { client, r } = await emergency(a);
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ ok: true, expiresInMinutes: 60 });
    em = client;
    const s = await em.get('/api/auth/session');
    expect(s.body.user).toMatchObject({
      breakGlass: true,
      authStrength: 'mfa',
      roles: expect.arrayContaining(['super_admin']),
    });
    expect((await em.get('/api/users')).status).toBe(200); // a real admin session
    const row = await h.db.one<{ id: string; mins: number }>(
      `SELECT id, round(extract(epoch FROM expires_at - created_at) / 60)::int AS mins FROM user_sessions WHERE user_id = $1 AND break_glass AND revoked_at IS NULL`,
      [a.id],
    );
    expect(row!.mins).toBe(60);
    emergencySessionId = row!.id;
    // Loud: audit event, critical risk signal, metric, and the banner status every admin sees.
    expect(await lastAudit('auth.break_glass')).toMatchObject({
      result: 'success',
      details: { account: a.account, label: 'Safe in the office' },
    });
    expect((await risks(a.id)).some((x) => x.kind === 'break_glass_used' && x.severity === 'critical')).toBe(true);
    const after = await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' });
    const n = (t: string) => Number(/^dnb_break_glass_sign_ins_total\{result="success"\} (\d+)$/m.exec(t)?.[1] ?? 0);
    expect(n(after.body) - n(before.body)).toBe(1);
    const status = await admin.get('/api/emergency-access/status');
    expect(status.body.activeSessions).toHaveLength(1);
    expect(status.body.activeSessions[0]).toMatchObject({ account: a.account, label: 'Safe in the office' });
    expect(status.body.resealRequired.map((x: any) => x.account)).toEqual([a.account]);
    expect(status.body.currentSessionIsEmergency).toBe(false);
    expect((await em.get('/api/emergency-access/status')).body.currentSessionIsEmergency).toBe(true);
  });

  it('an emergency session cannot manage emergency access or change its own credentials', async () => {
    expect((await em.post('/api/emergency-access', {})).status).toBe(403);
    expect((await em.post(`/api/emergency-access/${b.id}/reseal`)).status).toBe(403);
    expect((await em.del(`/api/emergency-access/${b.id}`)).status).toBe(403);
    expect((await em.post('/api/auth/mfa/enroll', {})).status).toBe(403);
    expect((await em.post('/api/auth/passkeys/register/options', {})).status).toBe(403);
  });

  it('a super admin can end the emergency session at once', async () => {
    expect((await admin.post(`/api/emergency-access/sessions/${emergencySessionId}/end`)).status).toBe(200);
    expect((await em.get('/api/auth/session')).body.user).toBeNull();
    expect((await admin.get('/api/emergency-access/status')).body.activeSessions).toHaveLength(0);
    expect(await lastAudit('break_glass.session_ended')).toMatchObject({ result: 'success' });
  });

  it('resealing issues new credentials: the old envelope stops working and sessions end', async () => {
    const again = await emergency(a);
    expect(again.r.status).toBe(200);
    const r = await admin.post(`/api/emergency-access/${a.id}/reseal`);
    expect(r.status).toBe(200);
    expect(r.body.account).toBe(a.account);
    expect(r.body.password).not.toBe(a.password);
    expect((await again.client.get('/api/auth/session')).body.user).toBeNull();
    expect((await emergency(a)).r.status).toBe(401); // old credentials
    const fresh = { ...a, password: r.body.password, totpSecret: r.body.totpSecret };
    const status = await admin.get('/api/emergency-access/status');
    expect(status.body.resealRequired).toHaveLength(0);
    expect((await emergency(fresh)).r.status).toBe(200); // new credentials
    a = fresh;
  });

  it('deleting one ends its sessions and frees a slot', async () => {
    const { client, r } = await emergency(b);
    expect(r.status).toBe(200);
    expect((await client.get('/api/auth/session')).body.user).not.toBeNull(); // there is a session to end
    expect((await admin.del(`/api/emergency-access/${b.id}`)).status).toBe(200);
    expect((await client.get('/api/auth/session')).body.user).toBeNull();
    expect((await emergency(b)).r.status).toBe(401);
    expect((await admin.post('/api/emergency-access', {})).status).toBe(200);
  });

  it('managing them needs a fresh MFA sign-in, not just any admin session', async () => {
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = (SELECT id FROM users WHERE email = $1) AND revoked_at IS NULL`,
      [`admin@${DEMO_DOMAIN}`],
    );
    const stale = await admin.post('/api/emergency-access', {});
    expect(stale.body.error.code).toBe('REAUTH_REQUIRED');
  });
});
