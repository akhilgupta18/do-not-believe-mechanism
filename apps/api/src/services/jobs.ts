import type { AppDeps } from '../app.ts';
import { silentDeviceSweep } from './posture.ts';
import { anchorChains, auditStreamSweep } from './auditStream.ts';
import { ensureAuditPartitions } from '../db/auditRetention.ts';
import { alertSweep, backupStateSweep } from './alerts.ts';
import { updateSweep } from './updates.ts';
import { accessRequestSweep } from '../routes/accessRequests.ts';
import { securityReportSweep } from './securityReport.ts';
import { recordEmergencyExpired, refreshEmergencyGauge } from './emergencyMode.ts';
import { domainRecheckSweep } from '../routes/domains.ts';

/**
 * The sweep for silent connectors, with patience: while this API or the database was away no heartbeat could be saved, so they get
 * time to send one first. Otherwise every restart would report all of them as offline.
 */
export function connectorWatch(d: AppDeps, now: () => number = Date.now): () => Promise<number> {
  const grace = d.config.connectorOfflineSeconds * 1000; let judgeFrom = now() + grace;
  return async () => {
    try { await d.db.ping(); } catch (e) { judgeFrom = now() + grace; throw e; }
    if (now() < judgeFrom) return 0;
    try { return await connectorHealthSweep(d); } catch (e) { judgeFrom = now() + grace; throw e; }
  };
}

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
  const connectors = connectorWatch(d);
  const timers = [
    setInterval(() => void connectors().catch((e) => console.error('connector sweep failed', e)), 10_000),
    setInterval(() => void kickRevokedStreams(d).catch((e) => console.error('stream revalidation failed', e)), 10_000),
    setInterval(() => void sessionSweep(d).catch((e) => console.error('session sweep failed', e)), 30_000),
    setInterval(() => void accessRequestSweep(d).catch((e) => console.error('access request sweep failed', e)), 15_000),
    setInterval(() => void emergencyModeSweep(d).catch((e) => console.error('emergency mode sweep failed', e)), 30_000),
    setInterval(() => void auditStreamSweep(d).catch((e) => console.error('audit stream failed', e)), 5_000),
    setInterval(() => void alertSweep(d).catch((e) => console.error('alert sweep failed', e)), 10_000),
    setInterval(() => void backupStateSweep(d).catch((e) => console.error('backup state sweep failed', e)), 60_000),
    setInterval(() => void updates(), 10 * 60_000),
    setInterval(() => void partitions(), 6 * 3600_000),
    // Weekly security reports: checked every 5 minutes, leased so one replica builds them (each period is claimed once anyway).
    setInterval(() => void d.cluster.lease('security-report', 240).then((mine) => (mine ? securityReportSweep(d) : 0)).catch((e) => console.error('security report failed', e)), 5 * 60_000),
    setInterval(() => void d.cluster.lease('silent-devices', 240).then((mine) => (mine ? silentDeviceSweep(d) : 0)).catch((e) => console.error('device sweep failed', e)), 5 * 60_000),
    setInterval(() => void d.cluster.lease('key-sweep', 240).then((mine) => (mine ? d.keys.sweepRetired() : undefined)).catch((e) => console.error('key sweep failed', e)), 5 * 60_000),
    setInterval(() => void anchorChains(d).catch((e) => console.error('audit anchor failed', e)), Math.min(2 ** 31 - 1, Math.max(1, d.config.anchorMinutes) * 60_000)), // longer overflows to "every 1 ms"
    setInterval(() => void housekeeping(d).catch((e) => console.error('housekeeping failed', e)), 3600_000),
    setInterval(() => void d.cluster.lease('domain-recheck', 3000).then((mine) => (mine ? domainRecheckSweep(d) : 0)).catch((e) => console.error('domain re-check failed', e)), 3600_000),
  ];
  void emergencyModeSweep(d).catch(() => undefined);
  return () => timers.forEach(clearInterval);
}

/** Mark connectors offline when heartbeats stop; audit each transition; refresh gauges. */
export async function connectorHealthSweep(d: AppDeps): Promise<number> {
  const silent = `deleted_at IS NULL AND status IN ('healthy', 'degraded') AND (last_heartbeat_at IS NULL OR last_heartbeat_at < now() - make_interval(secs => $1))`;
  const found = await d.db.query<{ id: string }>(`SELECT id FROM connectors WHERE ${silent}`, [d.config.connectorOfflineSeconds]);
  let n = 0; let failed: unknown;
  // Each with its log entry in one transaction: one that fails is found again next time, and doesn't cost the others their alert.
  for (const { id } of found) {
    await d.db.tx(async (t) => {
      const c = await t.one<{ id: string; tenant_id: string; name: string }>(`UPDATE connectors SET status = 'offline', updated_at = now() WHERE id = $2 AND ${silent} RETURNING id, tenant_id, name`, [d.config.connectorOfflineSeconds, id]);
      if (!c) return;
      await d.audit.record({
        tenantId: c.tenant_id, actor: { type: 'system', label: 'health-monitor' }, action: 'connector.heartbeat_failed',
        target: { type: 'connector', id: c.id, label: c.name }, result: 'failure',
        reason: `No heartbeat for more than ${d.config.connectorOfflineSeconds}s; connector marked offline.`,
      }, t);
      n++;
    }).then(() => d.hub.detach(id), (e: unknown) => { failed ??= e; });
  }
  const counts = await d.db.query<{ status: string; n: number }>(`SELECT status, count(*)::int AS n FROM connectors WHERE deleted_at IS NULL GROUP BY status`);
  for (const s of ['pending', 'healthy', 'degraded', 'offline']) d.metrics.connectors.set({ status: s }, counts.find((c) => c.status === s)?.n ?? 0);
  const down = await d.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM connector_groups g WHERE g.deleted_at IS NULL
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
  await d.db.query(`DELETE FROM dpop_proofs WHERE expires_at < now()`);
  await d.db.query(`DELETE FROM sign_in_browsers WHERE expires_at < now()`);
  await d.db.query(`DELETE FROM device_enrollments WHERE device_id IS NULL AND expires_at < now() - interval '30 days'`);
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
    const alive = new Set((await d.db.query<{ id: string }>(`SELECT id FROM connectors WHERE id = ANY($1) AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [polling])).map((x) => x.id));
    for (const id of polling) if (!alive.has(id)) d.hub.detach(id);
  }
  if (!local.length) return 0;
  const live = new Map((await d.db.query<{ id: string; now: string; before: string | null }>(`SELECT id, secret_hash AS now, CASE WHEN prev_valid_until > now() THEN prev_secret_hash END AS before FROM connectors WHERE id = ANY($1::text[]) AND deleted_at IS NULL AND secret_hash IS NOT NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [local.map((c) => c.connectorId)])).map((r) => [r.id, r]));
  let n = 0;
  for (const c of local) {
    const k = live.get(c.connectorId);
    if (!k) { if (d.streams.kick(c.connectorId)) n++; }
    else if (c.secretHash && c.secretHash !== k.now && c.secretHash !== k.before && d.streams.kick(c.connectorId, 'credential replaced', 4000)) n++;
  }
  return n;
}
