import type { AppDeps } from '../app.ts';
import { anchorChains, auditStreamSweep } from './auditStream.ts';
import { ensureAuditPartitions } from '../db/auditRetention.ts';
import { alertSweep, backupStateSweep } from './alerts.ts';
import { updateSweep } from './updates.ts';
import { recordEmergencyExpired, refreshEmergencyGauge } from './emergencyMode.ts';

/**
 * Background worker loop (single-process). In a multi-replica deployment, run exactly one
 * worker via leader election or a dedicated `worker` deployment (see docs/architecture.md).
 */
export function startJobs(d: AppDeps): () => void {
  // Audit partitions: at startup too (pods that restart more often than every 6 h must still create
  // upcoming months), then every 6 hours. Leased so only one replica does it.
  const partitions = () => d.cluster.lease('audit-partitions', 3000).then((mine) => (mine ? ensureAuditPartitions(d.db) : undefined)).catch((e) => console.error('audit partition maintenance failed', e));
  void partitions();
  const updates = () => updateSweep(d).catch((e) => console.error('update check failed', e));
  void updates();
  // While this API was down connectors could not send heartbeats: give them time to, or every restart would
  // report all of them as offline.
  const judgeFrom = Date.now() + d.config.connectorOfflineSeconds * 1000;
  const timers = [
    setInterval(() => void (Date.now() < judgeFrom ? Promise.resolve(0) : connectorHealthSweep(d)).catch((e) => console.error('connector sweep failed', e)), 10_000),
    setInterval(() => void kickRevokedStreams(d).catch((e) => console.error('stream revalidation failed', e)), 10_000),
    setInterval(() => void sessionSweep(d).catch((e) => console.error('session sweep failed', e)), 30_000),
    setInterval(() => void emergencyModeSweep(d).catch((e) => console.error('emergency mode sweep failed', e)), 30_000),
    setInterval(() => void auditStreamSweep(d).catch((e) => console.error('audit stream failed', e)), 5_000),
    setInterval(() => void alertSweep(d).catch((e) => console.error('alert sweep failed', e)), 10_000),
    setInterval(() => void backupStateSweep(d).catch((e) => console.error('backup state sweep failed', e)), 60_000),
    setInterval(() => void updates(), 10 * 60_000),
    setInterval(() => void partitions(), 6 * 3600_000),
    setInterval(() => void d.cluster.lease('key-sweep', 240).then((mine) => (mine ? d.keys.sweepRetired() : undefined)).catch((e) => console.error('key sweep failed', e)), 5 * 60_000),
    setInterval(() => void anchorChains(d).catch((e) => console.error('audit anchor failed', e)), Math.min(2 ** 31 - 1, Math.max(1, d.config.anchorMinutes) * 60_000)), // longer overflows to "every 1 ms"
    setInterval(() => void housekeeping(d).catch((e) => console.error('housekeeping failed', e)), 3600_000),
  ];
  void emergencyModeSweep(d).catch(() => undefined);
  return () => timers.forEach(clearInterval);
}

/** Mark connectors offline when heartbeats stop; audit each transition; refresh gauges. */
export async function connectorHealthSweep(d: AppDeps): Promise<number> {
  const stale = await d.db.query<{ id: string; tenant_id: string; name: string; status: string; connector_group_id: string }>(
    `UPDATE connectors SET status = 'offline', updated_at = now()
      WHERE deleted_at IS NULL AND status IN ('healthy', 'degraded')
        AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - make_interval(secs => $1))
      RETURNING id, tenant_id, name, status, connector_group_id`, [d.config.connectorOfflineSeconds]);
  for (const c of stale) {
    d.hub.detach(c.id);
    await d.audit.record({
      tenantId: c.tenant_id, actor: { type: 'system', label: 'health-monitor' }, action: 'connector.heartbeat_failed',
      target: { type: 'connector', id: c.id, label: c.name }, result: 'failure',
      reason: `No heartbeat for more than ${d.config.connectorOfflineSeconds}s; connector marked offline.`,
    });
  }
  const counts = await d.db.query<{ status: string; n: number }>(`SELECT status, count(*)::int AS n FROM connectors WHERE deleted_at IS NULL GROUP BY status`);
  for (const s of ['pending', 'healthy', 'degraded', 'offline']) d.metrics.connectors.set({ status: s }, counts.find((c) => c.status === s)?.n ?? 0);
  return stale.length;
}

/**
 * Emergency mode stops counting at its end time on its own (access decisions compare the time); this clears
 * the expired rows and audits the end, exactly once even with several replicas (UPDATE ... RETURNING).
 */
export async function emergencyModeSweep(d: AppDeps): Promise<number> {
  const ended = await d.db.query<{ id: string; tenant_id: string; name: string; started_by: string | null; started_at: Date | null }>(
    `UPDATE applications a SET emergency_until = NULL, emergency_reason = NULL, emergency_started_at = NULL, emergency_started_by = NULL, updated_at = now()
       FROM (SELECT id, emergency_started_by, emergency_started_at FROM applications WHERE emergency_until IS NOT NULL AND emergency_until <= now() FOR UPDATE) old
      WHERE a.id = old.id
      RETURNING a.id, a.tenant_id, a.name, old.emergency_started_by AS started_by, old.emergency_started_at AS started_at`);
  for (const a of ended) await recordEmergencyExpired(d, a.tenant_id, a, { by: a.started_by, at: a.started_at });
  await refreshEmergencyGauge(d);
  return ended.length;
}

export async function sessionSweep(d: AppDeps): Promise<void> {
  await d.db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'system', termination_reason = 'expired'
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
  if (!await d.cluster.lease('housekeeping', 3000)) return;
  await d.db.query(`DELETE FROM device_posture_checks WHERE created_at < now() - make_interval(days => $1)`, [POSTURE_HISTORY_DAYS]);
  await d.db.query(`DELETE FROM agent_tokens WHERE expires_at < now() - interval '7 days'`);
  await d.db.query(`DELETE FROM sign_in_browsers WHERE expires_at < now()`);
  await d.db.query(`DELETE FROM device_enrollments WHERE device_id IS NULL AND expires_at < now() - interval '30 days'`);
}

/** Revocation may happen on another replica: drop local stream channels of revoked connectors. */
export async function kickRevokedStreams(d: AppDeps): Promise<number> {
  const local = d.streams.local();
  if (!local.length) return 0;
  const live = new Set((await d.db.query<{ id: string }>(`SELECT id FROM connectors WHERE id = ANY($1::text[]) AND deleted_at IS NULL AND secret_hash IS NOT NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [local.map((c) => c.connectorId)])).map((r) => r.id));
  let n = 0;
  for (const c of local) if (!live.has(c.connectorId) && d.streams.kick(c.connectorId)) n++;
  return n;
}
