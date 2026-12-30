import { ALWAYS, type Held } from './cluster.ts';
import { every as repeat } from '../lib/every.ts';
import { requestLogSweep } from './requestLog.ts';
import { forgetHabits } from './agentHabits.ts';
import { edrSweep } from './edr.ts';
import type { AppDeps } from '../app.ts';
import { appHealthSweep } from './appHealth.ts';
import { silentDeviceSweep } from './posture.ts';
import { anchorChains, auditStreamSweep } from './auditStream.ts';
import { agentApprovalSweep } from './agentApprovals.ts';
import { guestSweep } from './guests.ts';
import { accessReviewSweep } from './accessReviews.ts';
import { endOldSignals, HISTORY_DAYS, massDownloadSweep, USAGE_DAYS } from './unusual.ts';
import { approvalSweep } from './secondAdmin.ts';
import { markInterrupted, sweepRecordings } from './signIn/recorder.ts';
import { ensureAuditPartitions } from '../db/auditRetention.ts';
import { alertSweep, backupStateSweep } from './alerts.ts';
import { updateSweep } from './updates.ts';
import { accessRequestSweep } from '../routes/accessRequests.ts';
import { securityReportSweep, sweepReports } from './securityReport.ts';
import { endLapsedEmergency, refreshEmergencyGauge } from './emergencyMode.ts';
import { domainRecheckSweep } from '../routes/domains.ts';

/**
 * The sweep for silent connectors, with patience: while this API or the database was away no heartbeat could be saved, so they get
 * time to send one first. Otherwise every restart would report all of them as offline.
 */
export function connectorWatch(d: AppDeps, now: () => number = Date.now): () => Promise<number> {
  const grace = d.config.connectorOfflineSeconds * 1000;
  let judgeFrom = now() + grace;
  return async () => {
    try {
      await d.db.ping();
    } catch (e) {
      judgeFrom = now() + grace;
      throw e;
    }
    if (now() < judgeFrom) return 0;
    try {
      return await connectorHealthSweep(d);
    } catch (e) {
      judgeFrom = now() + grace;
      throw e;
    }
  };
}

const watched =
  (d: AppDeps) =>
  (ms: number, job: () => Promise<unknown>, failed: string): NodeJS.Timeout =>
    repeat(ms, job, failed, { stuck: (_job, stuck) => d.metrics.jobsStuck.inc(stuck ? 1 : 0) });

/**
 * Background worker loop (single-process). In a multi-replica deployment, run exactly one
 * worker via leader election or a dedicated `worker` deployment (see docs/architecture.md).
 */
export function startJobs(d: AppDeps): () => void {
  const every = watched(d);
  const countries = () => d.countries.sweep(d);
  void countries();
  // What this copy itself has open or in its memory, whatever its job is (services/parts.ts).
  const own = [
    every(10_000, () => kickRevokedStreams(d), 'stream revalidation failed'),
    every(
      60_000,
      async () => {
        await d.usage.flush(d.db);
        await d.cluster.whileLeased('mass-downloads', 50, (held) => massDownloadSweep(d, held));
      },
      'usage check failed',
    ),
    every(1000, () => d.requests.flush(), 'request log not written, trying again'),
    every(60_000, () => d.agentHabits.flush(), 'agent habits not compared'),
    every(60_000, () => d.installation.flush(), 'installation log failed'),
    every(10 * 60_000, countries, 'country file not read'),
  ];
  const shared = d.config.part === 'traffic' ? [] : sharedJobs(d);
  return () => [...own, ...shared].forEach(clearInterval);
}

/** For the whole installation: on any copy that isn't busy with traffic, most of them on one at a time. */
function sharedJobs(d: AppDeps): NodeJS.Timeout[] {
  const every = watched(d);
  const health = appHealthSweep(d);
  const healthSeconds = d.config.appHealthSeconds;
  // Audit partitions: at startup too (pods that restart more often than every 6 h must still create
  // upcoming months), then every 6 hours. Leased so only one replica does it.
  const partitions = () =>
    d.cluster
      .whileLeased('audit-partitions', 3000, () => ensureAuditPartitions(d.db))
      .catch((e) => console.error('audit partition maintenance failed', e));
  void partitions();
  const updates = () => updateSweep(d).catch((e) => console.error('update check failed', e));
  void updates();
  const connectors = connectorWatch(d);
  const timers = [
    every(10_000, () => connectors(), 'connector sweep failed'),
    every(30_000, () => sessionSweep(d), 'session sweep failed'),
    every(15_000, () => accessRequestSweep(d), 'access request sweep failed'),
    every(30_000, () => emergencyModeSweep(d), 'emergency mode sweep failed'),
    every(5_000, () => auditStreamSweep(d), 'audit stream failed'),
    every(10_000, () => alertSweep(d), 'alert sweep failed'),
    every(60_000, () => backupStateSweep(d), 'backup state sweep failed'),
    every(10 * 60_000, updates, 'update check failed'),
    every(6 * 3600_000, partitions, 'audit partition maintenance failed'),
    // Weekly security reports: checked every 5 minutes, leased so one replica builds them (each period is claimed once anyway).
    every(
      5 * 60_000,
      () => d.cluster.whileLeased('security-report', 240, (held) => securityReportSweep(d, undefined, held)),
      'security report failed',
    ),
    every(
      5 * 60_000,
      () => d.cluster.whileLeased('silent-devices', 240, (held) => silentDeviceSweep(d, held)),
      'device sweep failed',
    ),
    every(
      5 * 60_000,
      () => d.cluster.whileLeased('key-sweep', 240, (held) => retiredKeySweep(d, undefined, held)),
      'key sweep failed',
    ),
    every(
      Math.min(2 ** 31 - 1, Math.max(1, d.config.anchorMinutes) * 60_000),
      () => anchorChains(d),
      'audit anchor failed',
    ), // longer overflows to "every 1 ms"
    ...(healthSeconds > 0
      ? [
          every(
            healthSeconds * 1000,
            () => d.cluster.whileLeased('app-health', Math.max(1, healthSeconds - 5), (held) => health(held)),
            'app health check failed',
          ),
        ]
      : []),
    every(20_000, () => edrSweep(d), 'endpoint protection not read'),
    every(
      60_000,
      () => d.cluster.whileLeased('access-reviews', 50, (held) => accessReviewSweep(d, undefined, held)),
      'access review sweep failed',
    ),
    every(30_000, () => d.cluster.whileLeased('guests', 25, (held) => guestSweep(d, held)), 'guest sweep failed'),
    every(60_000, () => agentApprovalSweep(d.db), 'agent approval sweep failed'),
    every(60_000, () => endOldSignals(d.db), 'risk signal sweep failed'),
    every(60_000, () => markInterrupted(d.db), 'recording sweep failed'),
    every(60_000, () => approvalSweep(d.db), 'approval sweep failed'),
    every(3600_000, () => housekeeping(d), 'housekeeping failed'),
    every(
      3600_000,
      () => d.cluster.whileLeased('domain-recheck', 3000, (held) => domainRecheckSweep(d, undefined, held)),
      'domain re-check failed',
    ),
  ];
  void emergencyModeSweep(d).catch(() => undefined);
  return timers;
}

const OFFLINE_AT_ONCE = 50;
/** Mark connectors offline when heartbeats stop; audit each transition; refresh gauges. */
export async function connectorHealthSweep(d: AppDeps): Promise<number> {
  const silent = `deleted_at IS NULL AND status IN ('healthy', 'degraded') AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - make_interval(secs => $1))`;
  /** Each with its log entry, or none of them. Those that another copy of DNB is marking right now are left to it. */
  const markOffline = (ids: string[]) =>
    d.db.tx(async (t) => {
      const gone = await t.query<{ id: string; tenant_id: string; name: string }>(
        `UPDATE connectors SET status = 'offline', updated_at = now()
          WHERE id IN (SELECT id FROM connectors WHERE id = ANY($2::text[]) AND ${silent} ORDER BY id FOR UPDATE SKIP LOCKED) RETURNING id, tenant_id, name`,
        [d.config.connectorOfflineSeconds, ids],
      );
      for (const c of gone)
        await d.audit.record(
          {
            tenantId: c.tenant_id,
            actor: { type: 'system', label: 'health-monitor' },
            action: 'connector.heartbeat_failed',
            target: { type: 'connector', id: c.id, label: c.name },
            result: 'failure',
            reason: `No heartbeat for more than ${d.config.connectorOfflineSeconds}s; connector marked offline.`,
          },
          t,
        );
      return gone.length;
    });
  const found = await d.db.query<{ id: string; tenant_id: string }>(
    `SELECT id, tenant_id FROM connectors WHERE ${silent} ORDER BY tenant_id, id`,
    [d.config.connectorOfflineSeconds],
  );
  let n = 0;
  let failed: unknown;
  // One organization at a time: its log is written in order, and must not be held up by another one's.
  for (let i = 0; i < found.length;) {
    const part = found.slice(i, i + OFFLINE_AT_ONCE).filter((c) => c.tenant_id === found[i]!.tenant_id);
    i += part.length;
    const done = (ids: string[]) => ids.forEach((id) => d.hub.detach(id));
    const ids = part.map((c) => c.id);
    try {
      n += await markOffline(ids);
      done(ids);
    } catch {
      // One that fails is found again next time, and doesn't cost the others their alert.
      for (const id of ids)
        try {
          n += await markOffline([id]);
          done([id]);
        } catch (e) {
          failed ??= e;
        }
    }
  }
  const counts = await d.db.query<{ status: string; n: number }>(
    `SELECT status, count(*)::int AS n FROM connectors WHERE deleted_at IS NULL GROUP BY status`,
  );
  for (const s of ['pending', 'healthy', 'degraded', 'offline'])
    d.metrics.connectors.set({ status: s }, counts.find((c) => c.status === s)?.n ?? 0);
  const down = await d.db.one<{
    n: number;
  }>(`SELECT count(*)::int AS n FROM connector_groups g WHERE g.deleted_at IS NULL
    AND EXISTS (SELECT 1 FROM applications a WHERE a.connector_group_id = g.id AND a.status = 'published' AND a.deleted_at IS NULL)
    AND NOT EXISTS (SELECT 1 FROM connectors c WHERE c.connector_group_id = g.id AND c.status IN ('healthy', 'degraded') AND c.deleted_at IS NULL)`);
  d.metrics.connectorGroupsDown.set(down?.n ?? 0);
  if (failed) throw failed;
  return n;
}

/**
 * Emergency mode stops counting at its end time on its own (access decisions compare the time); this clears
 * the expired rows and audits the end, exactly once even with several replicas (UPDATE ... RETURNING).
 */
export async function emergencyModeSweep(d: AppDeps): Promise<number> {
  const over = await d.db.query<{ id: string; tenant_id: string }>(
    `SELECT id, tenant_id FROM applications WHERE emergency_until IS NOT NULL AND emergency_until <= now()`,
  );
  let failed: unknown;
  // Each with its log entry in one transaction: one that fails is found again next time, and doesn't cost the others theirs.
  for (const a of over)
    await endLapsedEmergency(d, a.tenant_id, a.id).catch((e: unknown) => {
      failed ??= e;
    });
  await refreshEmergencyGauge(d);
  if (failed) throw failed;
  return over.length;
}

/** Old data keys nothing needs any more are destroyed: each organization's log says so. */
export async function retiredKeySweep(
  d: Pick<AppDeps, 'keys' | 'audit'>,
  graceMinutes?: number,
  held: Held = ALWAYS,
): Promise<void> {
  const r = await d.keys.sweepRetired(graceMinutes, held);
  for (const [tenantId, n] of Object.entries(r.by))
    await d.audit.record({
      tenantId,
      actor: { type: 'system', label: 'key-sweep' },
      action: 'tenant.old_keys_destroyed',
      result: 'success',
      target: { type: 'tenant', id: tenantId },
      details: { dataKeysDestroyed: n },
    });
}

export async function sessionSweep(d: AppDeps): Promise<void> {
  await d.db
    .query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'system', termination_reason = 'expired'
                     WHERE terminated_at IS NULL AND expires_at < now()`);
  const r = await d.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM access_sessions WHERE terminated_at IS NULL`);
  d.metrics.activeSessions.set(r?.n ?? 0);
}

/**
 * Rows nothing reads any more, which would otherwise grow forever: detailed posture results (status changes stay
 * in the audit log), expired agent tokens and enrollment codes nobody used. (A used enrollment stays with its device: `dnb-agent claim`
 * needs it.) Sessions are kept: the console lists them.
 */
export const POSTURE_HISTORY_DAYS = 90;
export async function housekeeping(d: AppDeps): Promise<void> {
  if (!(await d.cluster.lease('housekeeping', 3000))) return;
  await d.db.query(`DELETE FROM device_posture_checks WHERE created_at < now() - make_interval(days => $1)`, [
    POSTURE_HISTORY_DAYS,
  ]);
  await d.db.query(`DELETE FROM agent_tokens WHERE expires_at < now() - interval '7 days'`);
  await d.db.query(`DELETE FROM agent_refusals WHERE at < now() - interval '1 hour'`);
  await d.db.query(`DELETE FROM dpop_proofs WHERE expires_at < now()`);
  await d.db.query(`DELETE FROM sign_in_browsers WHERE expires_at < now()`);
  await d.db.query(
    `DELETE FROM device_enrollments WHERE device_id IS NULL AND expires_at < now() - interval '30 days'`,
  );
  await d.db.query(`DELETE FROM sign_in_history WHERE at < now() - make_interval(days => $1)`, [HISTORY_DAYS]);
  await d.db.query(`DELETE FROM app_usage WHERE hour < now() - make_interval(days => $1)`, [USAGE_DAYS]);
  await sweepRecordings(d.db, d.config.recordingDays);
  await requestLogSweep(d.db);
  await sweepReports(d.db);
  await forgetHabits(d.db);
}

/**
 * Revocation may happen on another replica: drop local stream channels of revoked connectors. And a channel ends with the secret
 * it was opened with: a copy of the connector's file must not keep one after the real connector has a new secret.
 */
export async function kickRevokedStreams(d: AppDeps): Promise<number> {
  const local = d.streams.local();
  // Also connectors that only wait here for work (long polling): a revoked one must not be handed the next request.
  const polling = d.hub.waitingConnectors();
  if (polling.length) {
    const alive = new Set(
      (
        await d.db.query<{ id: string }>(
          `SELECT id FROM connectors WHERE id = ANY($1) AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
          [polling],
        )
      ).map((x) => x.id),
    );
    for (const id of polling) if (!alive.has(id)) d.hub.detach(id);
  }
  if (!local.length) return 0;
  const live = new Map(
    (
      await d.db.query<{ id: string; now: string; before: string | null }>(
        `SELECT id, secret_hash AS now, CASE WHEN prev_valid_until > now() THEN prev_secret_hash END AS before FROM connectors WHERE id = ANY($1::text[]) AND deleted_at IS NULL AND secret_hash IS NOT NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
        [local.map((c) => c.connectorId)],
      )
    ).map((r) => [r.id, r]),
  );
  let n = 0;
  for (const c of local) {
    const k = live.get(c.connectorId);
    if (!k) {
      if (d.streams.kick(c.connectorId)) n++;
    } else if (
      c.secretHash &&
      c.secretHash !== k.now &&
      c.secretHash !== k.before &&
      d.streams.kick(c.connectorId, 'credential replaced', 4000)
    )
      n++;
  }
  return n;
}
