/**
 * A lease says which copy of DNB does a job, but a copy that lost it may still finish what it is at (Cluster.whileLeased). So each of these
 * jobs is done here by two copies at the same moment: everything has to happen once, and be logged once.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { asSystem } from '../../apps/api/src/db/scope.ts';
import { domainRecheckSweep, txtLookup } from '../../apps/api/src/routes/domains.ts';
import { accessReviewSweep } from '../../apps/api/src/services/accessReviews.ts';
import { guestSweep } from '../../apps/api/src/services/guests.ts';
import { retiredKeySweep } from '../../apps/api/src/services/jobs.ts';
import { silentDeviceSweep } from '../../apps/api/src/services/posture.ts';
import { securityReportSweep } from '../../apps/api/src/services/securityReport.ts';
import { massDownloadSweep } from '../../apps/api/src/services/unusual.ts';
import { createHarness, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
const q = <R = Record<string, any>>(sql: string, p: unknown[] = []) =>
  asSystem(() => h.db.query<R & object>(sql, p as never));
const twice = (job: () => Promise<unknown>) => asSystem(() => Promise.all([job(), job()]));
const logged = async (action: string) =>
  (await q(`SELECT count(*)::int AS n FROM audit_events WHERE action = $1`, [action]))[0]!.n as number;
/** What the job adds to the log. */
const adds = async (action: string, job: () => Promise<unknown>) => {
  const before = await logged(action);
  await job();
  return (await logged(action)) - before;
};
beforeAll(async () => {
  h = await createHarness();
});
afterAll(() => h.close());

describe('two copies of DNB do the same job at the same moment', () => {
  it('computers that stopped reporting', async () => {
    await q(
      `UPDATE devices SET last_checkin_at = now() - interval '90 days', posture_status = 'healthy', lost_at = NULL WHERE id = 'dev_alice_mbp'`,
    );
    expect(await adds('device.posture_changed', () => twice(() => silentDeviceSweep(h.app.deps)))).toBe(1);
  });

  it('a guest whose time is over, and one who has to be told about', async () => {
    await q(
      `INSERT INTO users (id, tenant_id, email, display_name, status, guest, guest_sponsor_id, guest_expires_at, created_at) VALUES
        ('usr_g1', $1, 'g1@out.test', 'G1', 'active', true, 'usr_alice', now() - interval '1 hour', now() - interval '9 days'),
        ('usr_g2', $1, 'g2@out.test', 'G2', 'active', true, 'usr_alice', now() + interval '1 day', now() - interval '9 days')`,
      [T],
    );
    const run = vi.fn(() => guestSweep(h.app.deps));
    const ended = (await twice(run)) as number[];
    expect(ended.sort()).toEqual([0, 1]);
    expect((await q(`SELECT status FROM users WHERE id = 'usr_g1'`))[0]!.status).toBe('disabled');
    expect((await q(`SELECT guest_reminded_at IS NOT NULL AS told FROM users WHERE id = 'usr_g2'`))[0]!.told).toBe(
      true,
    );
  });

  it('a review whose deadline has passed', async () => {
    await q(
      `INSERT INTO access_reviews (id, tenant_id, name, unanswered, due_at, created_at) VALUES ('rev_twice', $1, 'Twice', 'keep', now() - interval '1 hour', now() - interval '9 days')`,
      [T],
    );
    const before = (await q(`SELECT count(*)::int AS n FROM audit_events`))[0]!.n;
    await twice(() => accessReviewSweep(h.app.deps));
    expect((await q(`SELECT status FROM access_reviews WHERE id = 'rev_twice'`))[0]!.status).toBe('closed');
    const about = await q(
      `SELECT action FROM audit_events WHERE target_id = 'rev_twice' OR details::text LIKE '%rev_twice%'`,
    );
    expect(about.length, JSON.stringify(about)).toBeLessThanOrEqual(1);
    expect((await q(`SELECT count(*)::int AS n FROM audit_events`))[0]!.n - before).toBeLessThanOrEqual(1);
  });

  it('a domain whose record is gone: missing is said once, and so is that it no longer counts', async () => {
    const dns = vi.spyOn(txtLookup, 'resolve').mockResolvedValue([]);
    try {
      await q(
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at) VALUES ($1, 'twice.test', 'x', now())`,
        [T],
      );
      const due = () => q(`UPDATE tenant_domains SET last_checked_at = now() - interval '3 days'`);
      const sweep = () => twice(() => domainRecheckSweep(h.app.deps));
      expect(await adds('tenant.domain_record_missing', sweep)).toBe(1);
      // Both copies in the very same moment: for them the clock stands still.
      await q(
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at) SELECT $1, 'twice-' || i || '.test', 'x', now() FROM generate_series(1, 5) i`,
        [T],
      );
      const { db } = h.app.deps;
      const at = `'${new Date().toISOString()}'::timestamptz`;
      const still = {
        query: (sql: string, p: never) => db.query(sql.replaceAll('now()', at), p),
        one: (sql: string, p: never) => db.one(sql.replaceAll('now()', at), p),
      };
      const deps = { ...h.app.deps, db: still as never };
      expect(await adds('tenant.domain_record_missing', () => twice(() => domainRecheckSweep(deps)))).toBe(5);
      await q(`DELETE FROM tenant_domains WHERE domain LIKE 'twice-%'`);
      await due();
      expect(await adds('tenant.domain_record_missing', sweep), 'known already').toBe(0);
      await due();
      await q(`UPDATE tenant_domains SET missing_since = now() - interval '90 days'`);
      expect(await adds('tenant.domain_unverified', sweep)).toBe(1);
      expect(
        (await q(`SELECT verified_at FROM tenant_domains WHERE domain = 'twice.test'`))[0]!.verified_at,
      ).toBeNull();
    } finally {
      dns.mockRestore();
    }
  });

  it('old keys that nothing needs any more', async () => {
    await asSystem(() => h.app.deps.keys.rotateTenant(T));
    await q(`UPDATE data_keys SET retired_at = now() - interval '1 day' WHERE status = 'retired'`);
    const retired = (
      await q(`SELECT count(*)::int AS n FROM data_keys WHERE status = 'retired' AND scope = $1`, [T])
    )[0]!.n;
    expect(retired).toBeGreaterThan(0);
    await twice(() => retiredKeySweep(h.app.deps, 0));
    const said = await q(
      `SELECT details FROM audit_events WHERE action = 'tenant.old_keys_destroyed' AND tenant_id = $1`,
      [T],
    );
    expect(said.reduce((n, x) => n + Number(x.details.dataKeysDestroyed), 0)).toBe(retired);
  });

  it('somebody who takes out far more than usual', async () => {
    await q(
      `INSERT INTO app_usage (tenant_id, user_id, application_id, hour, bytes, requests) VALUES ($1, 'usr_alice', 'app_wiki', date_trunc('hour', now()), 900000000000, 10)`,
      [T],
    );
    expect(await adds('access.mass_download', () => twice(() => massDownloadSweep(h.app.deps)))).toBe(1);
    expect((await q(`SELECT 1 FROM risk_signals WHERE kind = 'mass_download'`)).length).toBe(1);
  });

  it('the weekly report: made once, and tried again once', async () => {
    const now = new Date();
    await q(
      `UPDATE tenants SET settings = settings || jsonb_build_object('securityReport', jsonb_build_object('enabled', true, 'weekday', $2::int, 'hour', $3::int)) WHERE id = $1`,
      [T, now.getUTCDay(), now.getUTCHours()],
    );
    const sweep = () => twice(() => securityReportSweep(h.app.deps, new Date(now.getTime() + 60_000)));
    const first = await adds('security.report_sent', sweep);
    const made = await q(`SELECT id FROM security_reports WHERE tenant_id = $1`, [T]);
    expect([first, made.length]).toEqual([1, 1]);
    // The mail server was down: an hour later it is tried again, by one of them.
    await q(`UPDATE security_reports SET error = 'connection refused', created_at = now() - interval '2 hours'`);
    expect(await adds('security.report_sent', sweep)).toBe(1);
  });
});
