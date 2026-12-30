import { ALWAYS, type Held } from './cluster.ts';
import { evaluatePosture, type DeviceFacts, type PostureProfile } from '@dnb/policy';
import type { Db } from '../db/index.ts';
import type { AuditLog } from '../lib/audit.ts';
import { newId } from '../lib/crypto.ts';
import type { Metrics } from '../lib/metrics.ts';
import type { DeviceRow } from './context.ts';
import { getSettings, getSettingsFresh } from './tenant.ts';

export function rowToFacts(d: DeviceRow, opts: { maxCheckinAgeMinutes?: number } = {}): DeviceFacts {
  const certCurrent = !!d.cert_fingerprint && !!d.cert_not_after && new Date(d.cert_not_after) > new Date();
  // Its key must also have been *proved* recently, not just issued.
  const presented =
    !!d.cert_proved_at &&
    Date.now() - new Date(d.cert_proved_at).getTime() <= (opts.maxCheckinAgeMinutes ?? 1440) * 60_000;
  return {
    certificateValid: certCurrent && presented,
    mdmCompliant: d.mdm_compliant ?? null,
    health: d.health ?? null,
    id: d.id,
    managed: d.managed,
    osType: d.os_type as DeviceFacts['osType'],
    osVersion: d.os_version,
    diskEncrypted: d.disk_encrypted,
    edrRunning: d.edr_running,
    firewallEnabled: d.firewall_enabled,
    lastCheckinAt: d.last_checkin_at ? new Date(d.last_checkin_at).toISOString() : null,
  };
}

type Judged = Omit<ReturnType<typeof evaluatePosture>, 'failed'> & { failed: string[] };
const judge = (d: DeviceRow, profile: PostureProfile): Judged =>
  // Reported lost or stolen: blocked whatever it reports (it can't report any more anyway).
  d.lost_at
    ? { status: 'blocked' as const, checks: [], failed: ['lost'] }
    : evaluatePosture(rowToFacts(d, { maxCheckinAgeMinutes: profile.maxCheckinAgeMinutes }), profile);

const AT_ONCE = 200;
/**
 * Re-evaluates devices, keeps the results and their history, and audits changes of status: many in a few statements, and all of it or
 * nothing. The devices are locked while they are judged, so a result always comes from what they said last: a check-in at the same moment
 * waits, and has them judged again afterwards.
 */
export async function recomputePostures(
  db: Db,
  audit: AuditLog,
  metrics: Metrics,
  tenantId: string,
  ids: Iterable<string>,
  requestId?: string,
): Promise<Map<string, Judged>> {
  const done = new Map<string, Judged>();
  const all = [...new Set(ids)];
  for (let i = 0; i < all.length; i += AT_ONCE) {
    const judged = await db.tx(async (t) => {
      const devices = await t.query<DeviceRow>(
        // In order, so that two of these never wait for each other.
        `SELECT * FROM devices WHERE tenant_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL ORDER BY id FOR UPDATE`,
        [tenantId, all.slice(i, i + AT_ONCE)],
      );
      if (!devices.length) return [];
      // Read now, not before (and not from a cache): whoever changes the profile has all devices judged afterwards, and that waits for these
      // locks. So the last result always comes from the newest profile.
      const { posture } = await getSettingsFresh(t, tenantId);
      const now = devices.map((d) => ({ d, res: judge(d, posture) }));
      const column = (f: (x: (typeof now)[number]) => string) => now.map(f);
      await t.query(
        `UPDATE devices SET posture_status = x.status, failed_checks = x.failed::jsonb, updated_at = now()
           FROM unnest($1::text[], $2::text[], $3::text[]) AS x(id, status, failed) WHERE devices.id = x.id`,
        [column((x) => x.d.id), column((x) => x.res.status), column((x) => JSON.stringify(x.res.failed))],
      );
      await t.query(
        `INSERT INTO device_posture_checks (id, tenant_id, device_id, status, checks)
         SELECT x.id, $1, x.device, x.status, x.checks::jsonb FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) AS x(id, device, status, checks)`,
        [
          tenantId,
          column(() => newId('pchk')),
          column((x) => x.d.id),
          column((x) => x.res.status),
          column((x) => JSON.stringify(x.res.checks)),
        ],
      );
      // Last: from here on nobody else can write to this organization's log until the transaction ends.
      await audit.recordMany(
        now
          .filter(({ d, res }) => d.posture_status !== res.status)
          .map(({ d, res }) => ({
            tenantId,
            actor: { type: 'device', id: d.id, label: d.name },
            action: 'device.posture_changed',
            target: { type: 'device', id: d.id, label: d.name },
            result: res.status === 'healthy' ? 'success' : res.status === 'blocked' ? 'failure' : 'info',
            deviceId: d.id,
            requestId,
            reason: `Posture ${d.posture_status} → ${res.status}${res.failed.length ? ` (failed: ${res.failed.join(', ')})` : ''}`,
            details: { from: d.posture_status, to: res.status, failed: res.failed },
          })),
        t,
      );
      return now;
    });
    for (const { d, res } of judged) {
      done.set(d.id, res);
      for (const f of res.failed) metrics.postureFailures.inc({ check: f });
    }
  }
  return done;
}

/** One device (see recomputePostures). undefined: there is no such device. */
export const recomputePosture = async (
  db: Db,
  audit: AuditLog,
  metrics: Metrics,
  tenantId: string,
  deviceId: string,
  requestId?: string,
): Promise<Judged | undefined> =>
  (await recomputePostures(db, audit, metrics, tenantId, [deviceId], requestId)).get(deviceId);

/** Re-evaluate every device in a tenant (after a posture profile change). */
export async function recomputeAllPostures(
  db: Db,
  audit: AuditLog,
  metrics: Metrics,
  tenantId: string,
  requestId?: string,
): Promise<number> {
  const ids = await db.query<{ id: string }>(
    `SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY id`,
    [tenantId],
  );
  await recomputePostures(
    db,
    audit,
    metrics,
    tenantId,
    ids.map((x) => x.id),
    requestId,
  );
  return ids.length;
}

/** Computers that stopped reporting: decisions refuse them at once, and the lists, the score and the counts must say so, too. */
export async function silentDeviceSweep(
  d: { db: Db; audit: AuditLog; metrics: Metrics },
  held: Held = ALWAYS,
): Promise<number> {
  let n = 0;
  for (const t of await d.db.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active'`)) {
    if (!held()) break;
    const { posture } = await getSettings(d.db, t.id);
    const silent = await d.db.query<{ id: string }>(
      `SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND lost_at IS NULL AND posture_status IN ('healthy', 'warning')
        AND last_checkin_at < now() - make_interval(mins => $2) LIMIT 500`,
      [t.id, posture.maxCheckinAgeMinutes],
    );
    const ids = silent.map((x) => x.id);
    n += (await recomputePostures(d.db, d.audit, d.metrics, t.id, ids)).size;
  }
  return n;
}
