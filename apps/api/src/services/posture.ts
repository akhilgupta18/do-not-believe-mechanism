import { evaluatePosture, type DeviceFacts } from '@dnb/policy';
import type { Db } from '../db/index.ts';
import type { AuditLog } from '../lib/audit.ts';
import { newId } from '../lib/crypto.ts';
import type { Metrics } from '../lib/metrics.ts';
import type { DeviceRow } from './context.ts';
import { getSettings } from './tenant.ts';

/** Set at startup from config.clientCertHeader (kept module-level so pure helpers can read it). */
export const mtlsFlag = { value: false };

export function rowToFacts(d: DeviceRow, opts: { mtlsEnforced?: boolean; maxCheckinAgeMinutes?: number } = {}): DeviceFacts {
  const certCurrent = !!d.cert_fingerprint && !!d.cert_not_after && new Date(d.cert_not_after) > new Date();
  // With mTLS at the ingress, the certificate must also have been *presented* recently, not just issued.
  const presented = !opts.mtlsEnforced || (!!d.cert_proved_at && Date.now() - new Date(d.cert_proved_at).getTime() <= (opts.maxCheckinAgeMinutes ?? 1440) * 60_000);
  return {
    certificateValid: certCurrent && presented,
    mdmCompliant: d.mdm_compliant ?? null,
    health: d.health ?? null,
    id: d.id, managed: d.managed, osType: d.os_type as DeviceFacts['osType'], osVersion: d.os_version, diskEncrypted: d.disk_encrypted,
    edrRunning: d.edr_running, firewallEnabled: d.firewall_enabled, lastCheckinAt: d.last_checkin_at ? new Date(d.last_checkin_at).toISOString() : null,
  };
}

/** Re-evaluate a device's posture, persist the result + history, and audit status changes. */
export async function recomputePosture(db: Db, audit: AuditLog, metrics: Metrics, tenantId: string, deviceId: string, requestId?: string) {
  const d = await db.one<DeviceRow>('SELECT * FROM devices WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL', [tenantId, deviceId]);
  if (!d) return undefined;
  const settings = await getSettings(db, tenantId);
  // Reported lost or stolen: blocked whatever it reports (it can't report any more anyway).
  const res = d.lost_at ? { status: 'blocked' as const, checks: [], failed: ['lost'] }
    : evaluatePosture(rowToFacts(d, { mtlsEnforced: mtlsFlag.value, maxCheckinAgeMinutes: settings.posture.maxCheckinAgeMinutes }), settings.posture);
  for (const f of res.failed) metrics.postureFailures.inc({ check: f });
  await db.query('UPDATE devices SET posture_status = $1, failed_checks = $2, updated_at = now() WHERE id = $3', [res.status, JSON.stringify(res.failed), d.id]);
  await db.query('INSERT INTO device_posture_checks (id, tenant_id, device_id, status, checks) VALUES ($1,$2,$3,$4,$5)', [newId('pchk'), tenantId, d.id, res.status, JSON.stringify(res.checks)]);
  if (d.posture_status !== res.status) {
    await audit.record({
      tenantId, actor: { type: 'device', id: d.id, label: d.name }, action: 'device.posture_changed',
      target: { type: 'device', id: d.id, label: d.name }, result: res.status === 'healthy' ? 'success' : res.status === 'blocked' ? 'failure' : 'info',
      deviceId: d.id, requestId, reason: `Posture ${d.posture_status} → ${res.status}${res.failed.length ? ` (failed: ${res.failed.join(', ')})` : ''}`,
      details: { from: d.posture_status, to: res.status, failed: res.failed },
    });
  }
  return res;
}

/** Re-evaluate every device in a tenant (after a posture profile change). */
export async function recomputeAllPostures(db: Db, audit: AuditLog, metrics: Metrics, tenantId: string, requestId?: string): Promise<number> {
  const ids = await db.query<{ id: string }>(`SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL`, [tenantId]);
  for (const { id } of ids) await recomputePosture(db, audit, metrics, tenantId, id, requestId);
  return ids.length;
}

/** Computers that stopped reporting: decisions refuse them at once, and the lists, the score and the counts must say so, too. */
export async function silentDeviceSweep(d: { db: Db; audit: AuditLog; metrics: Metrics }): Promise<number> {
  let n = 0;
  for (const t of await d.db.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active'`)) {
    const { posture } = await getSettings(d.db, t.id);
    for (const { id } of await d.db.query<{ id: string }>(`SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND lost_at IS NULL AND posture_status IN ('healthy', 'warning')
        AND last_checkin_at < now() - make_interval(mins => $2) LIMIT 500`, [t.id, posture.maxCheckinAgeMinutes])) { await recomputePosture(d.db, d.audit, d.metrics, t.id, id); n++; }
  }
  return n;
}
