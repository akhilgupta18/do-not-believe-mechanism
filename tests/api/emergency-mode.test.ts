import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { emergencyModeSweep } from '../../apps/api/src/services/jobs.ts';

const T = 'tnt_demo0000000000000000000000000';
const APP = 'app_gitlab'; // Engineering: MFA + healthy, managed device (seed policy pol_eng_code)

let h: Harness;
let connector: FakeConnector;
let admin: Client;
const lastAudit = (action: string) =>
  h.db.one<{ result: string; reason: string | null; details: any; actor_label: string }>(
    `SELECT result, reason, details, actor_label FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY seq DESC LIMIT 1`,
    [T, action],
  );
const alice = async (withDevice = true) => {
  const c = new Client(h.app);
  await c.login('alice');
  if (withDevice) await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};
const access = (c: Client, app = APP) => c.post(`/api/portal/apps/${app}/access`);
const metric = async (name: string) =>
  (await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' })).body
    .split('\n')
    .filter((l: string) => l.startsWith(name));

beforeAll(async () => {
  h = await createHarness();
  connector = new FakeConnector(h.app);
  await connector.register(h.enrollmentToken);
  await connector.heartbeat();
  connector.start();
  admin = new Client(h.app);
  await admin.login('admin');
  // The outage: the EDR agent's status can't be trusted, so Alice's laptop fails posture.
  await asOwner(h.db, (t) => t.query(`UPDATE devices SET edr_running = false WHERE id = 'dev_alice_mbp'`));
});
afterAll(async () => {
  connector?.stop();
  await h?.close();
});

describe('per-app emergency mode', () => {
  it('only eligible apps can be put in emergency mode; super admins choose them ahead of time', async () => {
    expect(
      (await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, posture unknown' })).status,
    ).toBe(409);
    const auditor = new Client(h.app);
    await auditor.login('dave');
    expect((await auditor.put(`/api/apps/${APP}/emergency/eligible`, { eligible: true })).status).toBe(403);
    const r = await admin.put(`/api/apps/${APP}/emergency/eligible`, { eligible: true });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ eligible: true, active: false, until: null });
    expect(await lastAudit('app.emergency_eligibility_changed')).toMatchObject({
      result: 'success',
      details: { eligible: true },
    });
    expect((await auditor.get(`/api/apps/${APP}/emergency`)).body).toMatchObject({ eligible: true, active: false });
  });

  it('turning it on needs a reason, a bounded duration, the right role and a fresh MFA sign-in', async () => {
    expect((await admin.post(`/api/apps/${APP}/emergency`, { reason: 'down' })).status).toBe(400);
    expect((await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage', minutes: 600 })).status).toBe(
      400,
    );
    const owner = new Client(h.app);
    await owner.login('carol');
    expect(
      (await owner.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, posture unknown' })).status,
    ).toBe(403);
    const stale = new Client(h.app);
    await stale.login('admin');
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin' AND id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    const r = await stale.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, posture unknown' });
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('REAUTH_REQUIRED');
  });

  it('relaxes device checks to a registered device while on, and says so', async () => {
    const c = await alice();
    const denied = await access(c);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe('DEVICE_POSTURE_FAILED');

    const on = await admin.post(`/api/apps/${APP}/emergency`, {
      reason: 'EDR vendor outage, posture unknown',
      minutes: 60,
    });
    expect(on.status).toBe(200);
    expect(on.body).toMatchObject({ eligible: true, active: true, reason: 'EDR vendor outage, posture unknown' });
    const mins = (new Date(on.body.until).getTime() - Date.now()) / 60_000;
    expect(mins).toBeGreaterThan(58);
    expect(mins).toBeLessThanOrEqual(60);
    expect(await lastAudit('app.emergency_mode_started')).toMatchObject({
      result: 'success',
      reason: 'EDR vendor outage, posture unknown',
      details: { minutes: 60, breakGlassSession: false },
    });

    const ok = await access(c);
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
    expect(await lastAudit('access.allowed')).toMatchObject({ details: { emergency: 'relaxed_device' } });
    expect((await metric('dnb_emergency_access_total{via="relaxed_device"}'))[0]).toMatch(/ 1$/);
    expect(await metric('dnb_emergency_mode_apps')).toContain('dnb_emergency_mode_apps 1');

    // Still a device registered with us, and still everything else: no device, no access.
    expect((await access(await alice(false))).body.error.details.code).toBe('DEVICE_NOT_REGISTERED');
    // Other apps are untouched.
    expect((await access(c, 'app_grafana')).body.error.code).toBe('DEVICE_POSTURE_FAILED');

    const status = await admin.get('/api/emergency-access/status');
    expect(status.body.emergencyApps).toEqual([
      expect.objectContaining({ id: APP, name: 'GitLab', startedBy: expect.stringContaining('admin@') }),
    ]);
  });

  it('turning it on again extends it, and the change is audited as such', async () => {
    const r = await admin.post(`/api/apps/${APP}/emergency`, { reason: 'Still waiting on the EDR vendor' });
    expect(r.status).toBe(200);
    expect((new Date(r.body.until).getTime() - Date.now()) / 60_000).toBeGreaterThan(235);
    expect(await lastAudit('app.emergency_mode_extended')).toMatchObject({
      reason: 'Still waiting on the EDR vendor',
      details: { minutes: 240 },
    });
  });

  it('ends by itself at its end time, even before the sweep tidies up', async () => {
    await asOwner(h.db, (t) =>
      t.query(`UPDATE applications SET emergency_until = now() - interval '1 second' WHERE id = $1`, [APP]),
    );
    expect((await access(await alice())).body.error.code).toBe('DEVICE_POSTURE_FAILED');
    expect((await admin.get('/api/emergency-access/status')).body.emergencyApps).toEqual([]);
    expect(await emergencyModeSweep(h.app.deps)).toBe(1);
    expect(await emergencyModeSweep(h.app.deps)).toBe(0);
    expect(await lastAudit('app.emergency_mode_expired')).toMatchObject({
      result: 'info',
      actor_label: 'emergency-mode',
      details: { startedBy: expect.stringContaining('admin@') },
    });
    expect(await h.db.one(`SELECT emergency_until, emergency_reason FROM applications WHERE id = $1`, [APP])).toEqual({
      emergency_until: null,
      emergency_reason: null,
    });
    expect(await metric('dnb_emergency_mode_apps')).toContain('dnb_emergency_mode_apps 0');
  });

  it('turning it on after it lapsed (before the sweep) records the expiry exactly once', async () => {
    const count = async () =>
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = $1 AND action = 'app.emergency_mode_expired'`,
        [T],
      ))!.n;
    await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, lapsed test', minutes: 30 });
    await asOwner(h.db, (t) =>
      t.query(`UPDATE applications SET emergency_until = now() - interval '1 second' WHERE id = $1`, [APP]),
    );
    const before = await count();
    const r = await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, again', minutes: 30 });
    expect(r.body.active).toBe(true);
    expect(await count()).toBe(before + 1);
    expect(await lastAudit('app.emergency_mode_started')).toMatchObject({ reason: 'EDR vendor outage, again' });
    expect(await emergencyModeSweep(h.app.deps)).toBe(0);
    expect(await count()).toBe(before + 1);
    await admin.del(`/api/apps/${APP}/emergency`);
    // Ending it when nothing is on is a no-op, not a second "ended" event.
    const ended = await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = $1 AND action = 'app.emergency_mode_ended'`,
      [T],
    );
    expect((await admin.del(`/api/apps/${APP}/emergency`)).body).toMatchObject({ active: false });
    expect(
      await h.db.one(
        `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = $1 AND action = 'app.emergency_mode_ended'`,
        [T],
      ),
    ).toEqual(ended);
  });

  it('can be ended early, and removing eligibility ends it too', async () => {
    await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, round two', minutes: 30 });
    const off = await admin.del(`/api/apps/${APP}/emergency`);
    expect(off.status).toBe(200);
    expect(off.body).toMatchObject({ active: false });
    expect(await lastAudit('app.emergency_mode_ended')).toMatchObject({ result: 'success' });
    await admin.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage, round three', minutes: 30 });
    const r = await admin.put(`/api/apps/${APP}/emergency/eligible`, { eligible: false });
    expect(r.body).toMatchObject({ eligible: false, active: false });
    expect(await lastAudit('app.emergency_eligibility_changed')).toMatchObject({
      details: { eligible: false, endedActiveMode: true },
    });
    expect((await access(await alice())).body.error.code).toBe('DEVICE_POSTURE_FAILED');
  });

  it('the database refuses emergency mode for ineligible apps or beyond four hours', async () => {
    await expect(
      asOwner(h.db, (t) =>
        t.query(
          `UPDATE applications SET emergency_until = now() + interval '1 hour', emergency_started_at = now() WHERE id = 'app_wiki'`,
        ),
      ),
    ).rejects.toThrow(/applications_emergency_eligible/);
    await expect(
      asOwner(h.db, (t) =>
        t.query(
          `UPDATE applications SET emergency_eligible = true, emergency_until = now() + interval '5 hours', emergency_started_at = now() WHERE id = 'app_wiki'`,
        ),
      ),
    ).rejects.toThrow(/applications_emergency_window/);
  });
});

describe('break-glass sessions and emergency mode', () => {
  let bg: Client;

  beforeAll(async () => {
    await admin.put(`/api/apps/${APP}/emergency/eligible`, { eligible: true });
    const c = (await admin.post('/api/emergency-access', { label: 'Office safe' })).body;
    bg = new Client(h.app);
    await bg.get('/api/auth/session');
    const r = await bg.post('/api/auth/emergency', {
      organization: c.organization,
      account: c.account,
      password: c.password,
      code: totp(c.totpSecret),
    });
    expect(r.status).toBe(200);
  });

  it('can open only apps in emergency mode', async () => {
    const r = await access(bg);
    expect(r.status).toBe(403);
    expect(r.body.error).toMatchObject({ code: 'ACCESS_DENIED', details: { code: 'EMERGENCY_ONLY' } });
  });

  it('can turn emergency mode on (its sign-in is the fresh MFA), but cannot choose eligible apps', async () => {
    expect((await bg.put(`/api/apps/${APP}/emergency/eligible`, { eligible: true })).status).toBe(403);
    expect((await bg.post('/api/apps/app_grafana/emergency', { reason: 'Identity provider is down' })).status).toBe(
      409,
    );
    const on = await bg.post(`/api/apps/${APP}/emergency`, { reason: 'Identity provider is down', minutes: 60 });
    expect(on.status).toBe(200);
    expect(await lastAudit('app.emergency_mode_started')).toMatchObject({ details: { breakGlassSession: true } });
  });

  it('then reaches that app, loudly, and still nothing else', async () => {
    const ok = await access(bg);
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
    expect(await lastAudit('access.allowed')).toMatchObject({
      details: { emergency: 'break_glass', breakGlass: true },
    });
    expect((await metric('dnb_emergency_access_total{via="break_glass"}'))[0]).toMatch(/ 1$/);
    expect((await access(bg, 'app_wiki')).body.error.details.code).toBe('EMERGENCY_ONLY');
  });

  it('works through the app gateway, which re-checks every request, and stops when emergency mode ends', async () => {
    const { page } = await bg.openApp(APP, '/');
    expect(page!.status).toBe(200);
    expect(page!.text).toContain('hello from upstream');
    await admin.del(`/api/apps/${APP}/emergency`);
    const after = await bg.appReq('gitlab', 'GET', '/');
    expect(after.status).toBe(403);
    expect(after.text).toMatch(/emergency mode/);
  });
});
