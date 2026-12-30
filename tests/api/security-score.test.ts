/**
 * Security baseline and score (roadmap item 8): packs applied in one click that only ever make settings stricter,
 * a score from real data with next steps, and the weekly report (scheduled in UTC, built once per period).
 */
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { applyPack, SECURITY_PACKS, DEFAULT_GUARDRAILS, DEFAULT_DEEPER } from '@dnb/policy';
import { lastSlot, securityReportSweep } from '../../apps/api/src/services/securityReport.ts';
import { housekeeping } from '../../apps/api/src/services/jobs.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
const smtp = new FakeSmtp();
const tenant = 'tnt_demo0000000000000000000000000';
beforeAll(async () => {
  await smtp.start();
  h = await createHarness({ smtpAllowedHosts: [`localhost:${smtp.port}`], backupMaxAgeHours: 26 });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
  await smtp.stop();
});
beforeEach(() => {
  smtp.mails = [];
});
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
type Check = { key: string; status: string; detail: string; nextStep?: string; credit: number; weight: number };

describe('the security score', () => {
  it('counts what is really there and says what to do next, most to gain first', async () => {
    const s = (await admin.get('/api/security/score')).body as { score: number; grade: string; checks: Check[] };
    expect(s.score).toBeGreaterThanOrEqual(0);
    expect(s.score).toBeLessThanOrEqual(100);
    expect(s.grade).toMatch(/^[A-F]$/);
    const by = Object.fromEntries(s.checks.map((c) => [c.key, c]));
    const people = (await h.db.one<{ n: number; none: number }>(
      `SELECT count(*)::int AS n, count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id))::int AS none
      FROM users u WHERE tenant_id = $1 AND kind = 'person' AND status = 'active' AND deleted_at IS NULL`,
      [tenant],
    ))!;
    expect(by.passkeys!.detail).toContain(`of ${people.n} have no passkey`);
    expect(by.passkeys!.detail).toMatch(new RegExp(`^${people.none} `));
    expect(by.mfa!.detail).toMatch(/^1 person signs in with a password alone/); // Bob: one person, and the verb agrees                                             // Bob has no second factor
    expect(by.alerts).toMatchObject({ status: 'fail' });
    expect(by.alerts!.nextStep).toContain('Settings → Alerts');
    expect(by.backups).toMatchObject({ status: 'fail' }); // no backup ran: super admins see it
    const gain = s.checks.map((c) => c.weight * (1 - c.credit));
    expect([...gain].sort((a, b) => b - a)).toEqual(gain);
    // The auditor sees the organization's checks, not the installation's.
    const dave = (await (await as('dave')).get('/api/security/score')).body as { checks: Check[] };
    expect(dave.checks.map((c) => c.key)).not.toContain('backups');
    expect((await (await as('alice')).get('/api/security/score')).status).toBe(403);
  });

  it('fixing something raises the score', async () => {
    const first = (await admin.get('/api/security/score')).body;
    await h.db.query(
      `INSERT INTO audit_sinks (id, tenant_id, name, url, format, enabled, signing_secret_enc) VALUES ('snk_score', $1, 'SIEM', 'https://siem.example.com/in', 'json', true, 'x')`,
      [tenant],
    );
    const after = (await admin.get('/api/security/score')).body;
    expect(after.checks.find((c: Check) => c.key === 'audit_stream').status).toBe('pass');
    const credit = (s: { checks: Check[] }) =>
      s.checks.find((c: Check) => c.key === 'audit_stream')! as Check & { credit: number };
    expect(credit(after).credit).toBeGreaterThan(credit(first).credit);
    expect(after.score).toBeGreaterThanOrEqual(first.score);
    // Nothing arrives there: no longer "streamed as it happens".
    await h.db.query(`UPDATE audit_sinks SET failures = 3 WHERE id = 'snk_score'`);
    const failing = credit((await admin.get('/api/security/score')).body);
    expect(failing.status).toBe('warn');
    expect((failing as unknown as { detail: string }).detail).toMatch(/nothing arrives/);
    await h.db.query(`DELETE FROM audit_sinks WHERE id = 'snk_score'`);
  });
});

describe('security packs', () => {
  const current = () => ({
    enforceGuardrails: true,
    guardrails: structuredClone(DEFAULT_GUARDRAILS),
    recoveryCooloffHours: 24,
    deeper: structuredClone(DEFAULT_DEEPER),
  });
  it('only ever make settings stricter, and a second time changes nothing', () => {
    const base = SECURITY_PACKS.find((p) => p.id === 'small-company-baseline')!;
    const c = current();
    c.guardrails.medium = { ...c.guardrails.medium, maxRiskScore: 50, requireManagedDevice: true };
    const { next, changes } = applyPack(c, base);
    expect(next.guardrails.medium).toMatchObject({
      minAuthStrength: 'mfa',
      device: 'registered',
      maxRiskScore: 50,
      requireManagedDevice: true,
    }); // kept what was stricter
    expect(next.guardrails.low!.minAuthStrength).toBe('mfa');
    expect(next.deeper.securityUpdates.level).toBe('warn');
    expect(changes.map((x) => x.setting)).toContain('Low apps: sign-in');
    expect(applyPack(next, base).changes).toEqual([]);
    const strict = applyPack(
      next,
      SECURITY_PACKS.find((p) => p.id === 'strict-finance')!,
    ).next;
    expect(strict.guardrails.high).toMatchObject({
      minAuthStrength: 'phishing_resistant',
      device: 'healthy',
      requireManagedDevice: true,
      maxRiskScore: 40,
    });
    expect(strict.deeper.screenLock.level).toBe('block');
    expect(applyPack(strict, base).changes).toEqual([]); // the baseline never loosens strict
    const off = current();
    off.enforceGuardrails = false;
    expect(applyPack(off, base).changes.map((x) => x.setting)).toContain('Sensitivity guardrails');
  });

  it('preview with warnings, apply in one click (security admins), audited', async () => {
    const list = (await admin.get('/api/security/packs')).body.items as {
      id: string;
      changes: { setting: string }[];
      warnings: string[];
      applied: boolean;
    }[];
    const strict = list.find((p) => p.id === 'strict-finance')!;
    expect(strict.changes.length).toBeGreaterThan(0);
    expect(strict.warnings.join(' ')).toMatch(/passkey or security key, and \d+ people have none/);
    expect((await (await as('carol')).post('/api/security/packs/strict-finance/apply')).status).toBe(403);
    const r = await admin.post('/api/security/packs/small-company-baseline/apply');
    expect(r.status).toBe(200);
    expect(r.body.changes.length).toBeGreaterThan(0);
    const s = (await admin.get('/api/settings')).body.settings;
    expect(s.guardrails.low.minAuthStrength).toBe('mfa');
    expect(s.posture.deeper.securityUpdates.level).toBe('warn');
    expect(s.posture.deeper.since).toBeTruthy();
    expect(
      ((await admin.get('/api/security/packs')).body.items as { id: string; applied: boolean }[]).find(
        (p) => p.id === 'small-company-baseline',
      )!.applied,
    ).toBe(true);
    expect((await admin.post('/api/security/packs/small-company-baseline/apply')).body.changes).toEqual([]);
    const ev = await h.db.one<{ target_label: string }>(
      `SELECT target_label FROM audit_events WHERE action = 'security.pack_applied' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.target_label).toBe('Small company baseline');
    expect((await admin.post('/api/security/packs/nope/apply')).status).toBe(404);
  });
});

describe('the weekly report', () => {
  it('is kept for 3 years, then deleted; the list comes in pages', async () => {
    const add = (id: string, age: string) =>
      h.db.query(
        `INSERT INTO security_reports (id, tenant_id, period_start, period_end, report) VALUES ($1, $2, now() - $3::interval - interval '7 days', now() - $3::interval, '{"score":{"score":50}}')`,
        [id, tenant, age],
      );
    await add('srep_old', '3 years 1 day');
    await add('srep_kept', '2 years 364 days');
    for (let i = 1; i <= 13; i++) await add(`srep_w${i}`, `${i * 7} days`);
    await housekeeping(h.app.deps);
    const ids = (await admin.get('/api/security/reports')).body.items.map((r: { id: string }) => r.id);
    expect(ids).not.toContain('srep_old');
    expect(ids).toHaveLength(14);
    expect(ids.at(-1)).toBe('srep_kept');
    const page = async (q: string) => {
      const b = (await admin.get(`/api/security/reports?${q}`)).body;
      return [b.total, b.items.map((r: { id: string }) => r.id)];
    };
    expect(await page('limit=5')).toEqual([14, ['srep_w1', 'srep_w2', 'srep_w3', 'srep_w4', 'srep_w5']]);
    expect(await page('limit=5&offset=10')).toEqual([14, ['srep_w11', 'srep_w12', 'srep_w13', 'srep_kept']]);
    expect(await page('offset=50')).toEqual([14, []]);
    for (const bad of ['limit=0', 'limit=101', 'offset=-1'])
      expect((await admin.get(`/api/security/reports?${bad}`)).status).toBe(400);
    await h.db.query(`DELETE FROM security_reports`);
  });

  it('is scheduled in UTC', () => {
    const monday7 = { weekday: 1, hourUtc: 7 };
    expect(lastSlot(monday7, new Date('2026-12-21T07:00:00Z')).toISOString()).toBe('2026-12-21T07:00:00.000Z'); // a Monday, on the hour
    expect(lastSlot(monday7, new Date('2026-12-21T06:59:59Z')).toISOString()).toBe('2026-12-14T07:00:00.000Z');
    expect(lastSlot(monday7, new Date('2026-12-17T12:00:00Z')).toISOString()).toBe('2026-12-14T07:00:00.000Z'); // Thursday
    expect(lastSlot({ weekday: 0, hourUtc: 23 }, new Date('2026-12-20T23:30:00Z')).toISOString()).toBe(
      '2026-12-20T23:00:00.000Z',
    );
  });

  it('goes out once per week to the administrators, and the console keeps it', async () => {
    const now = new Date();
    const slot = lastSlot({ weekday: now.getUTCDay(), hourUtc: now.getUTCHours() }, now);
    expect(
      (
        await admin.req('PUT', '/api/security/reports/schedule', {
          enabled: true,
          weekday: now.getUTCDay(),
          hourUtc: now.getUTCHours(),
        })
      ).status,
    ).toBe(200);
    expect(
      (await admin.req('PUT', '/api/security/reports/schedule', { enabled: true, weekday: 7, hourUtc: 1 })).status,
    ).toBe(400);
    // Chosen a moment ago for a time that has passed: the first one comes next week, not at once.
    expect(await securityReportSweep(h.app.deps, now)).toBe(0);
    await h.db.query(
      `UPDATE tenants SET settings = jsonb_set(settings, '{securityReport,changedAt}', '"2026-01-01T00:00:00Z"')`,
    );
    authCache(h.db).clear();
    // Without a mail server the report is still kept, with the reason it wasn't sent.
    expect(await securityReportSweep(h.app.deps, now)).toBe(1);
    expect(await securityReportSweep(h.app.deps, now)).toBe(0);
    let list = (await admin.get('/api/security/reports')).body;
    expect(list.items[0]).toMatchObject({
      periodEnd: slot.toISOString(),
      recipients: 0,
      error: expect.stringContaining('Email is not set up'),
    });
    const rep = (await admin.get(`/api/security/reports/${list.items[0].id}`)).body;
    expect(rep).toMatchObject({
      periodEnd: slot.toISOString(),
      devices: { total: expect.any(Number) },
      temporaryAccess: { pending: expect.any(Number) },
    });
    expect(Array.isArray(rep.agents)).toBe(true);
    expect(rep.sections.map((s: { title: string }) => s.title)).toEqual(
      expect.arrayContaining([expect.stringMatching(/^Security score: \d+ of 100/), 'Devices', 'Temporary access']),
    );
    expect(rep.score).not.toHaveProperty('installation');
    expect((await admin.get('/api/security/reports/srep_none')).status).toBe(404);
    expect((await (await as('carol')).get(`/api/security/reports/${list.items[0].id}`)).status).toBe(403);
    // With a mail server: "send now" reaches the administrators.
    expect(
      (
        await admin.put('/api/settings/email', {
          host: 'localhost',
          port: smtp.port,
          security: 'none',
          fromAddress: 'it@corp.test',
          fromName: 'Corp IT',
        })
      ).status,
    ).toBe(200);
    smtp.mails = [];
    const sent = await admin.post('/api/security/reports/send-now');
    expect(sent.status).toBe(200);
    expect(sent.body).toMatchObject({ ok: true, recipients: 1, error: null });
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.mails[0]!.to).toEqual(['admin@demo.dnb.local']);
    expect(smtp.mails[0]!.subject).toMatch(/Weekly security report: \d+\/100/);
    expect(smtp.mails[0]!.text).toMatch(/Database backups/); // super admins get the installation checks
    expect(smtp.mails[0]!.text).toContain('Apps nobody opened in 30 days');
    list = (await admin.get('/api/security/reports')).body;
    expect(list.emailConfigured).toBe(true);
    expect(list.items[0].recipients).toBe(1);
    // Switched off: nothing more goes out.
    await admin.req('PUT', '/api/security/reports/schedule', { enabled: false, weekday: 1, hourUtc: 7 });
    await h.db.query(`DELETE FROM security_reports`);
    expect(await securityReportSweep(h.app.deps, now)).toBe(0);
    expect((await (await as('carol')).post('/api/security/reports/send-now')).status).toBe(403);
    expect((await admin.get('/api/security/reports/preview')).body.score.score).toEqual(expect.any(Number));
  });
});
