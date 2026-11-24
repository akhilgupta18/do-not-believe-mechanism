import type { AppDeps } from '../app.ts';

/**
 * Background worker loop (single-process). In a multi-replica deployment, run exactly one
 * worker via leader election or a dedicated `worker` deployment (see docs/deployment.md).
 */
export function startJobs(d: AppDeps): () => void {
  const timers = [
    setInterval(() => void connectorHealthSweep(d).catch((e) => console.error('connector sweep failed', e)), 10_000),
    setInterval(() => void sessionSweep(d).catch((e) => console.error('session sweep failed', e)), 30_000),
  ];
  void connectorHealthSweep(d).catch(() => undefined);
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

export async function sessionSweep(d: AppDeps): Promise<void> {
  await d.db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'system', termination_reason = 'expired'
                     WHERE terminated_at IS NULL AND expires_at < now()`);
  const r = await d.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM access_sessions WHERE terminated_at IS NULL`);
  d.metrics.activeSessions.set(r?.n ?? 0);
}
