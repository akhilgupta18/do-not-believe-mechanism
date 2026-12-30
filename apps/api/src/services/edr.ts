import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { newId } from '../lib/crypto.ts';
import { edrClient, EdrError, type EdrAlert, type EdrClient, type EdrHost } from './edrClients.ts';
import { isMdm, MDM_NAMES, type MdmProvider } from './mdmClients.ts';
import { recomputePosture } from './posture.ts';

/**
 * Endpoint protection that DNB asks itself: alerts every minute, the list of computers every ten.
 *
 *  - What it says only ever takes access away: an alert is a risk signal, a computer without working protection fails that check
 *    (whatever its agent says), an isolated one is a critical signal. "All is well" never outvotes the device agent.
 *  - It counts for devices that an administrator linked to a computer of the vendor (devices.edr_host_id). Names and serial
 *    numbers a computer reports about itself lead to suggestions only.
 *  - An alert that is closed there ends here. One that an administrator resolved here stays so, unless it is opened again there.
 *  - Device management (Intune, Jamf) goes the same way, without alerts. It can also give something: "managed". That is why linking a
 *    computer there takes a fresh sign-in, as marking one by hand does.
 *  - The service can't be reached: what it said last stays, and the administrators hear of it after a quarter of an hour.
 */
export interface Connection {
  id: string;
  tenant_id: string;
  name: string;
  provider: 'crowdstrike' | 'defender' | MdmProvider;
  region: string;
  client_id: string;
  secret_enc: string;
  alerts_until: Date | null;
  hosts_at: Date | null;
  failures: number;
}
export const HOSTS_EVERY_MS = 10 * 60_000;
const FIRST_LOOK_MS = 7 * 86_400_000;
const OVERLAP_MS = 5 * 60_000;
/** A working sensor reports far more often than this; a computer that is used, but not seen there for so long, has none. */
const SILENT_MS = 48 * 3_600_000;
const NAMES = { crowdstrike: 'CrowdStrike', defender: 'Microsoft Defender', ...MDM_NAMES } as const;

export const clientOf = async (d: Pick<AppDeps, 'keys' | 'config'>, c: Connection): Promise<EdrClient> =>
  edrClient(
    c.provider,
    {
      region: c.region,
      clientId: c.client_id,
      secret: await d.keys.decrypt(c.tenant_id, 'integration.secret', c.secret_enc),
    },
    d.config.allowPrivateIdpUrls,
  );

interface Linked {
  id: string;
  user_id: string;
  name: string;
}
const linked = async (db: Pick<Db, 'query'>, c: Connection) =>
  new Map(
    (
      await db.query<Linked & { host: string }>(
        `SELECT id, user_id, name, edr_host_id AS host FROM devices WHERE tenant_id = $1 AND edr_integration_id = $2 AND edr_host_id IS NOT NULL AND deleted_at IS NULL`,
        [c.tenant_id, c.id],
      )
    ).map((x) => [x.host, x]),
  );
const actorOf = (c: Connection) => ({ type: 'system' as const, id: c.id, label: `Integration: ${c.name}` });

/** One signal for each of the vendor's alerts. Returns how many changed something. */
async function takeAlerts(d: Pick<AppDeps, 'db' | 'audit'>, c: Connection, alerts: EdrAlert[]): Promise<number> {
  const devices = await linked(d.db, c);
  let n = 0;
  for (const a of alerts) {
    const dev = a.hostId ? devices.get(a.hostId) : undefined;
    const was = await d.db.one<{
      id: string;
      status: string;
      severity: string;
      resolved_at: Date | null;
      resolved_by: string | null;
    }>(
      `SELECT id, status, severity, resolved_at, resolved_by FROM risk_signals WHERE integration_id = $1 AND external_id = $2`,
      [c.id, a.id],
    );
    const closed = `closed in ${NAMES[c.provider]}`;
    if (!a.open) {
      // Also over an administrator's own "resolved": from now on, open there again means opened again. The time is theirs, to compare with.
      if (was && was.resolved_by !== closed) {
        await d.db.query(
          `UPDATE risk_signals SET status = 'resolved', resolved_at = $3, resolved_by = $2 WHERE id = $1`,
          [was.id, closed, a.updatedAt.toISOString()],
        );
        if (was.status === 'open') n++;
      }
      continue;
    }
    if (!a.severity) continue; // only for information
    if (was) {
      // Opened again there after it was closed there, or after an administrator resolved it here. The same news read twice is none.
      if (
        was.status !== 'open' &&
        !((a.reopened || was.resolved_by === closed) && was.resolved_at && a.updatedAt > new Date(was.resolved_at))
      )
        continue;
      if (was.status === 'open' && was.severity === a.severity) continue;
      // Whose computer it is may have changed while the alert was closed (linking moves open signals only).
      await d.db.query(
        `UPDATE risk_signals SET status = 'open', resolved_at = NULL, resolved_by = NULL, severity = $2,
          device_id = CASE WHEN status = 'open' THEN device_id ELSE $3 END, user_id = CASE WHEN status = 'open' THEN user_id ELSE $4 END WHERE id = $1`,
        [was.id, a.severity, dev?.id ?? null, dev?.user_id ?? null],
      );
    } else {
      // About a computer nobody linked: said in the log and alerted, but nobody's access depends on it.
      if (dev)
        await d.db.query(
          `INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source, integration_id, external_id, edr_host) VALUES ($1,$2,$3,$4,'edr_alert',$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
          [newId('risk'), c.tenant_id, dev.user_id, dev.id, a.severity, a.title, c.name, c.id, a.id, a.hostId],
        );
      else if (
        !(await d.db.one(
          `INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source, integration_id, external_id, edr_host) VALUES ($1,$2,'edr_alert',$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING id`,
          [
            newId('risk'),
            c.tenant_id,
            a.severity,
            `${a.title} (on ${a.hostname ?? 'an unknown computer'}, which was not linked to a device)`.slice(0, 500),
            c.name,
            c.id,
            a.id,
            a.hostId,
          ],
        ))
      )
        continue;
    }
    n++;
    await d.audit.record({
      tenantId: c.tenant_id,
      actor: actorOf(c),
      action: 'device.edr_alert',
      result: 'info',
      target: dev
        ? { type: 'device', id: dev.id, label: dev.name }
        : { type: 'edr_host', id: a.hostId ?? undefined, label: a.hostname ?? 'unknown computer' },
      deviceId: dev?.id,
      reason: a.title,
      details: { severity: a.severity, linked: !!dev, alertId: a.id },
    });
  }
  return n;
}

/** The vendor's view of each linked device. Written only where it changed. */
export async function applyHosts(d: Pick<AppDeps, 'db' | 'audit' | 'metrics'>, c: Connection): Promise<void> {
  const rows = await d.db.query<Linked & { state: string | null; running: boolean | null; signal: string | null }>(
    `SELECT v.id, v.user_id, v.name, v.vendor_edr_running AS running, r.id AS signal,
            CASE WHEN h.host_id IS NULL THEN 'off' WHEN h.state = 'running' AND h.last_seen_at < v.last_checkin_at - make_interval(secs => $3) THEN 'off' ELSE h.state END AS state
       FROM devices v LEFT JOIN edr_hosts h ON h.integration_id = $2 AND h.host_id = v.edr_host_id
       LEFT JOIN risk_signals r ON r.integration_id = $2 AND r.external_id = 'contained:' || v.id AND r.status = 'open'
      WHERE v.tenant_id = $1 AND v.edr_integration_id = $2 AND v.edr_host_id IS NOT NULL AND v.deleted_at IS NULL`,
    [c.tenant_id, c.id, SILENT_MS / 1000],
  );
  // Removed from DNB while it was cut off: that still counts for its owner (or removing the device would be a way out), until it is lifted there.
  await d.db.query(
    `UPDATE risk_signals r SET status = 'resolved', resolved_at = now(), resolved_by = $2 FROM devices v WHERE r.integration_id = $1 AND r.status = 'open' AND r.external_id = 'contained:' || v.id AND v.deleted_at IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM edr_hosts h WHERE h.integration_id = $1 AND h.host_id = v.edr_host_id AND h.state = 'contained')`,
    [c.id, `lifted in ${NAMES[c.provider]}`],
  );
  for (const v of rows) {
    const running = v.state !== 'off';
    const contained = v.state === 'contained';
    if (contained && !v.signal) {
      await d.db.query(
        `INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source, integration_id, external_id) VALUES ($1,$2,$3,$4,'edr_alert','critical',$5,$6,$7,$8)
        ON CONFLICT (integration_id, external_id) WHERE external_id IS NOT NULL DO UPDATE SET status = 'open', resolved_at = NULL, resolved_by = NULL`,
        [
          newId('risk'),
          c.tenant_id,
          v.user_id,
          v.id,
          `${NAMES[c.provider]} has cut this computer off from the network.`,
          c.name,
          c.id,
          `contained:${v.id}`,
        ],
      );
      await d.audit.record({
        tenantId: c.tenant_id,
        actor: actorOf(c),
        action: 'device.edr_alert',
        result: 'info',
        target: { type: 'device', id: v.id, label: v.name },
        deviceId: v.id,
        reason: `${NAMES[c.provider]} has cut this computer off from the network.`,
        details: { severity: 'critical', linked: true },
      });
    }
    if (!contained && v.signal)
      await d.db.query(
        `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $2 WHERE id = $1`,
        [v.signal, `lifted in ${NAMES[c.provider]}`],
      );
    if (v.running === running) continue;
    await d.db.query(
      `UPDATE devices SET vendor_edr_running = $2, edr_running = $2 AND COALESCE(agent_edr_running, true), updated_at = now() WHERE id = $1`,
      [v.id, running],
    );
    await d.audit.record({
      tenantId: c.tenant_id,
      actor: actorOf(c),
      action: 'device.edr_status',
      result: running ? 'info' : 'failure',
      target: { type: 'device', id: v.id, label: v.name },
      deviceId: v.id,
      details: { edrRunning: running },
    });
    await recomputePosture(d.db, d.audit, d.metrics, c.tenant_id, v.id);
  }
}

async function takeHosts(d: Pick<AppDeps, 'db' | 'audit' | 'metrics'>, c: Connection, hosts: EdrHost[]): Promise<void> {
  // An empty answer after a full one is a fault or a changed key far more often than a company without computers.
  if (!hosts.length && (await d.db.one(`SELECT 1 FROM edr_hosts WHERE integration_id = $1 LIMIT 1`, [c.id])))
    throw new EdrError('The service suddenly lists no computers at all. What it said before still counts.');
  await d.db.tx(async (t) => {
    const started = (await t.one<{ now: Date }>(`SELECT clock_timestamp() AS now`))!.now;
    for (let i = 0; i < hosts.length; i += 5000)
      await t.query(
        `INSERT INTO edr_hosts (integration_id, tenant_id, host_id, hostname, serial_number, platform, last_seen_at, state, seen_at, managed, compliant, encrypted, os_version)
      SELECT DISTINCT ON (x.id) $1, $2, x.id, x.hostname, x."serialNumber", x.platform, x."lastSeenAt", x.state, clock_timestamp(), x.managed, x.compliant, x.encrypted, x."osVersion" FROM jsonb_to_recordset($3::jsonb) AS x(id text, hostname text, "serialNumber" text, platform text, "lastSeenAt" timestamptz, state text, managed boolean, compliant boolean, encrypted boolean, "osVersion" text)
      ON CONFLICT (integration_id, host_id) DO UPDATE SET hostname = EXCLUDED.hostname, serial_number = EXCLUDED.serial_number, platform = EXCLUDED.platform, last_seen_at = EXCLUDED.last_seen_at, state = EXCLUDED.state, seen_at = EXCLUDED.seen_at,
        managed = EXCLUDED.managed, compliant = EXCLUDED.compliant, encrypted = EXCLUDED.encrypted, os_version = EXCLUDED.os_version`,
        [c.id, c.tenant_id, JSON.stringify(hosts.slice(i, i + 5000))],
      );
    await t.query(`DELETE FROM edr_hosts WHERE integration_id = $1 AND seen_at < $2`, [c.id, started]);
  });
  await (isMdm(c.provider) ? applyManaged(d, c) : applyHosts(d, c));
}

/**
 * Device management's view of each linked device, written only where it changed. Its word decides whether a computer is managed, and
 * a computer it no longer lists isn't: somebody took it out there. Encryption needs both, the agent and this, to say yes.
 */
export async function applyManaged(d: Pick<AppDeps, 'db' | 'audit' | 'metrics'>, c: Connection): Promise<void> {
  const rows = await d.db.query<{
    id: string;
    name: string;
    managed: boolean;
    mdm_compliant: boolean | null;
    vendor_disk_encrypted: boolean | null;
    listed: boolean;
    now_managed: boolean;
    now_compliant: boolean | null;
    now_encrypted: boolean | null;
    now_os: string | null;
  }>(
    `SELECT v.id, v.name, v.managed, v.mdm_compliant, v.vendor_disk_encrypted, h.host_id IS NOT NULL AS listed, COALESCE(h.managed, false) AS now_managed, h.compliant AS now_compliant, h.encrypted AS now_encrypted, h.os_version AS now_os
       FROM devices v LEFT JOIN edr_hosts h ON h.integration_id = $2 AND h.host_id = v.mdm_host_id
      WHERE v.tenant_id = $1 AND v.mdm_integration_id = $2 AND v.mdm_host_id IS NOT NULL AND v.deleted_at IS NULL`,
    [c.tenant_id, c.id],
  );
  for (const v of rows) {
    // The version is the agent's: device management hears of an update up to a day later, and would block a computer that was just repaired.
    if (
      v.managed === v.now_managed &&
      v.mdm_compliant === v.now_compliant &&
      v.vendor_disk_encrypted === v.now_encrypted
    )
      continue;
    await d.db.query(
      `UPDATE devices SET managed = $2, mdm_compliant = $3, vendor_disk_encrypted = $4, disk_encrypted = CASE WHEN $4::boolean IS NULL THEN COALESCE(agent_disk_encrypted, disk_encrypted) ELSE $4::boolean AND COALESCE(agent_disk_encrypted, true) END,
        os_version = COALESCE(os_version, $5), mdm_source = $6, mdm_updated_at = now(), updated_at = now() WHERE id = $1`,
      [v.id, v.now_managed, v.now_compliant, v.now_encrypted, v.now_os, c.name],
    );
    await d.audit.record({
      tenantId: c.tenant_id,
      actor: actorOf(c),
      action: 'device.mdm_attested',
      result: !v.now_managed || v.now_compliant === false ? 'failure' : 'info',
      target: { type: 'device', id: v.id, label: v.name },
      deviceId: v.id,
      ...(v.listed ? {} : { reason: `${NAMES[c.provider]} no longer lists this computer.` }),
      details: { managed: v.now_managed, compliant: v.now_compliant, diskEncrypted: v.now_encrypted },
    });
    await recomputePosture(d.db, d.audit, d.metrics, c.tenant_id, v.id);
  }
}

/** Ask one service now. Throws with a reason an administrator can act on. */
export async function syncConnection(
  d: Pick<AppDeps, 'db' | 'audit' | 'metrics' | 'keys' | 'config'>,
  c: Connection,
  now = Date.now(),
): Promise<{ alerts: number; hosts: number | null }> {
  const client = await clientOf(d, c);
  let hosts: number | null = null;
  let listFailed: unknown;
  // The computers first: an alert about a new one can then name it.
  if (!c.hosts_at || now - new Date(c.hosts_at).getTime() >= HOSTS_EVERY_MS) {
    // Without the list the alerts are still worth reading: they are about computers that are linked already.
    try {
      const all = await client.hosts();
      await takeHosts(d, c, all);
      hosts = all.length;
      await d.db.query(`UPDATE signal_integrations SET hosts_at = $2 WHERE id = $1`, [
        c.id,
        new Date(now).toISOString(),
      ]);
    } catch (e) {
      if (e instanceof EdrError && e.refused) throw e;
      listFailed = e;
    }
  }
  // Read again a little of what was read before: the vendor may write an alert late. The same alert twice changes nothing.
  const alerts = await client.alerts(
    new Date(c.alerts_until ? new Date(c.alerts_until).getTime() - OVERLAP_MS : now - FIRST_LOOK_MS),
  );
  const changed = await takeAlerts(d, c, alerts);
  const until = alerts.reduce(
    (m, a) => Math.max(m, a.updatedAt.getTime()),
    c.alerts_until ? new Date(c.alerts_until).getTime() : now - FIRST_LOOK_MS,
  );
  if (listFailed) {
    await d.db.query(
      `UPDATE signal_integrations SET alerts_until = $2, events_total = events_total + $3 WHERE id = $1`,
      [c.id, new Date(Math.min(until, now)).toISOString(), changed],
    );
    throw listFailed;
  }
  await d.db.query(
    `UPDATE signal_integrations SET alerts_until = $2, failures = 0, last_error = NULL, last_event_at = now(), events_total = events_total + $3, next_sync_at = now() + make_interval(mins => $4) WHERE id = $1`,
    [c.id, new Date(Math.min(until, now)).toISOString(), changed, isMdm(c.provider) ? HOSTS_EVERY_MS / 60_000 : 1],
  );
  if (c.failures >= TELL_AFTER)
    await d.audit.record({
      tenantId: c.tenant_id,
      actor: actorOf(c),
      action: 'integration.sync_recovered',
      result: 'success',
      target: { type: 'integration', id: c.id, label: c.name },
    });
  return { alerts: changed, hosts };
}
/** 1 + 2 + 4 + 8 minutes. */
const TELL_AFTER = 4;
const COLS = `id, tenant_id, name, provider, region, client_id, secret_enc, alerts_until, hosts_at, failures`;
export const loadConnection = (db: Pick<Db, 'one'>, tenantId: string, id: string) =>
  db.one<Connection>(
    `SELECT ${COLS} FROM signal_integrations WHERE tenant_id = $1 AND id = $2 AND provider <> 'webhook' AND deleted_at IS NULL`,
    [tenantId, id],
  );

/** Every connection that is due, on one replica at a time; one that fails is asked less often, and never holds up the others. */
export async function edrSweep(d: Pick<AppDeps, 'db' | 'audit' | 'metrics' | 'keys' | 'config'>): Promise<number> {
  return asSystem(async () => {
    // Taken by moving the next time: another replica then finds nothing due.
    const due = await d.db
      .query<Connection>(`UPDATE signal_integrations SET next_sync_at = now() + interval '5 minutes' WHERE id IN (SELECT i.id FROM signal_integrations i JOIN tenants t ON t.id = i.tenant_id
      WHERE i.provider <> 'webhook' AND i.enabled AND i.deleted_at IS NULL AND i.next_sync_at <= now() AND t.status = 'active' ORDER BY i.next_sync_at LIMIT 20 FOR UPDATE OF i SKIP LOCKED) RETURNING ${COLS}`);
    let ok = 0;
    await Promise.all(
      due.map(async (c) => {
        try {
          await syncConnection(d, c);
          ok++;
        } catch (e) {
          const why = (e as Error).message.slice(0, 300);
          const failures = c.failures + 1;
          await d.db
            .query(
              `UPDATE signal_integrations SET failures = $2, last_error = $3, next_sync_at = now() + make_interval(mins => $4) WHERE id = $1`,
              [c.id, failures, why, Math.min(15, 2 ** (failures - 1))],
            )
            .catch(() => undefined);
          if (failures === TELL_AFTER)
            await d.audit
              .record({
                tenantId: c.tenant_id,
                actor: actorOf(c),
                action: 'integration.sync_failing',
                result: 'failure',
                target: { type: 'integration', id: c.id, label: c.name },
                reason: why,
              })
              .catch(() => undefined);
        }
      }),
    );
    return ok;
  });
}

/** Values that many computers share: no two are the same because of them. */
const NO_SERIAL =
  /^(0*|none|n\/a|unknown|default string|to be filled by o\.?e\.?m\.?|system serial number|not specified)$/i;
export interface Suggestion {
  hostId: string;
  deviceId: string;
  by: 'serial number' | 'name';
}
/** Which computer is probably which device: the same serial number, or name, on exactly one of each side. For a person to confirm. */
export function suggest(
  hosts: { host_id: string; hostname: string | null; serial_number: string | null }[],
  devices: { id: string; hostname: string | null; serial_number: string | null; mdm_serial: string | null }[],
): Suggestion[] {
  const short = (n: string | null) => (n ?? '').toLowerCase().split('.')[0]!;
  const serial = (s: string | null) => (NO_SERIAL.test((s ?? '').trim()) ? '' : s!.trim().toLowerCase());
  const out: Suggestion[] = [];
  const usedH = new Set<string>();
  const usedD = new Set<string>();
  const pair = (
    by: Suggestion['by'],
    h: (x: (typeof hosts)[number]) => string,
    v: (x: (typeof devices)[number]) => string,
  ) => {
    const hs = Map.groupBy(
      hosts.filter((x) => h(x)),
      h,
    );
    const vs = Map.groupBy(
      devices.filter((x) => v(x)),
      v,
    );
    for (const [k, a] of hs) {
      const b = vs.get(k);
      if (a.length !== 1 || b?.length !== 1 || usedH.has(a[0]!.host_id) || usedD.has(b[0]!.id)) continue;
      usedH.add(a[0]!.host_id);
      usedD.add(b[0]!.id);
      out.push({ hostId: a[0]!.host_id, deviceId: b[0]!.id, by });
    }
  };
  pair(
    'serial number',
    (x) => serial(x.serial_number),
    (x) => serial(x.mdm_serial) || serial(x.serial_number),
  );
  pair(
    'name',
    (x) => short(x.hostname),
    (x) => short(x.hostname),
  );
  return out;
}
