import type { DeviceHealth, StartupEntry } from '@dnb/policy';
import type { Db } from '../db/index.ts';
import { canonical, type AuditLog } from '../lib/audit.ts';
import { newId, sha256 } from '../lib/crypto.ts';

/** Agents hold all of them. */
export const MAX_APPROVALS = 5000;
/** What a device's detections remember (devices.detection_memory). */
export interface DetectionMemory {
  alerted?: string[];
  baselineAt?: string;
  added?: StartupEntry[];
}

/** Of a whole list, made in the database. Not md5(): servers in FIPS mode refuse it. */
const FINGERPRINT = (sql: string) => `encode(sha256(convert_to(COALESCE(${sql}, ''), 'UTF8')), 'hex')`;

/** Changes whenever the list does: agents fetch the list only when theirs is another one. */
export async function badFilesVersion(db: Db, tenantId: string): Promise<string> {
  return (await db.one<{ v: string }>(
    `SELECT ${FINGERPRINT(`string_agg(sha256, ',' ORDER BY sha256)`)} AS v FROM bad_files WHERE tenant_id = $1`,
    [tenantId],
  ))!.v;
}
export const badFileHashes = async (db: Db, tenantId: string) =>
  (
    await db.query<{ sha256: string }>(`SELECT sha256 FROM bad_files WHERE tenant_id = $1 ORDER BY sha256`, [tenantId])
  ).map((r) => r.sha256);

/** Approved startup entries, as the agent compares them (apps/agent/src/detect.ts, approvalKey). */
export const approvalKeys = async (db: Db, tenantId: string) =>
  (
    await db.query<{ path: string; sha256: string }>(
      `SELECT path, sha256 FROM approved_startup_entries WHERE tenant_id = $1 ORDER BY approved_at DESC, id LIMIT ${MAX_APPROVALS}`,
      [tenantId],
    )
  ).map((e) => sha256(`${e.sha256} ${e.path}`).slice(0, 32));
export const approvalsVersion = async (db: Db, tenantId: string) =>
  (await db.one<{ v: string }>(
    `SELECT ${FINGERPRINT(`string_agg(id, ',' ORDER BY id)`)} AS v FROM approved_startup_entries WHERE tenant_id = $1`,
    [tenantId],
  ))!.v;

/**
 * What the agent says it found, checked against the organization's own list and approvals: an agent can't report a file
 * nobody listed, and approved entries are not kept.
 */
export async function onlyListed(db: Db, tenantId: string, h: DeviceHealth): Promise<DeviceHealth> {
  const out = { ...h };
  if (h.knownBadFiles?.found?.length) {
    const listed = new Map(
      (
        await db.query<{ sha256: string; label: string | null }>(
          `SELECT sha256, label FROM bad_files WHERE tenant_id = $1 AND sha256 = ANY($2::text[])`,
          [tenantId, h.knownBadFiles.found.map((f) => f.sha256)],
        )
      ).map((r) => [r.sha256, r.label]),
    );
    out.knownBadFiles = {
      ...h.knownBadFiles,
      found: h.knownBadFiles.found
        .filter((f) => listed.has(f.sha256))
        .map(({ sha256, path }) => ({ sha256, path, ...(listed.get(sha256) ? { label: listed.get(sha256)! } : {}) })),
    };
  }
  if (h.startupEntries?.added?.length) {
    const ok = new Set(
      (
        await db.query<{ path: string; sha256: string }>(
          `SELECT path, sha256 FROM approved_startup_entries WHERE tenant_id = $1 AND sha256 = ANY($2::text[])`,
          [tenantId, h.startupEntries.added.map((e) => e.sha256)],
        )
      ).map((r) => `${r.sha256} ${r.path}`),
    );
    out.startupEntries = {
      ...h.startupEntries,
      added: h.startupEntries.added.filter((e) => !ok.has(`${e.sha256} ${e.path}`)),
    };
  }
  return out;
}

/**
 * Record what is new; a known-bad file also raises the risk of the computer's owner. Compared with what the server
 * remembers, not just with the last answer: an answer in between can be empty or missing.
 */
export async function recordDetections(
  db: Db,
  audit: AuditLog,
  d: { tenantId: string; id: string; name: string; userId: string },
  next: DeviceHealth | null,
  prev: DeviceHealth | null | undefined,
  memory: DetectionMemory | null,
  requestId?: string,
): Promise<void> {
  const event = {
    tenantId: d.tenantId,
    actor: { type: 'device' as const, id: d.id, label: d.name },
    target: { type: 'device', id: d.id, label: d.name },
    deviceId: d.id,
    requestId,
  };
  const mem: DetectionMemory = { ...memory };
  const found = next?.knownBadFiles?.found ?? [];
  if (found.length || mem.alerted?.length) {
    const open = !!(await db.one(
      `SELECT 1 FROM risk_signals WHERE tenant_id = $1 AND device_id = $2 AND kind = 'known_bad_file' AND status = 'open'`,
      [d.tenantId, d.id],
    ));
    // While the signal is open, a file that comes and goes is no news. Once it was resolved, a file that went away and is back is.
    const there = prev?.knownBadFiles?.found;
    const alerted = new Set(
      open || !there ? mem.alerted : mem.alerted?.filter((x) => there.some((f) => f.sha256 === x)),
    );
    const bad = found.filter((f) => !alerted.has(f.sha256));
    if (bad.length) {
      const what =
        bad
          .slice(0, 5)
          .map((f) => (f.label ? `${f.label} (${f.path})` : f.path))
          .join(', ') + (bad.length > 5 ? ` and ${bad.length - 5} more` : '');
      // One open signal per computer: more files on it don't add up.
      if (!open)
        await db.query(
          `INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source) VALUES ($1,$2,$3,$4,'known_bad_file','high',$5,'device agent')`,
          [newId('risk'), d.tenantId, d.userId, d.id, `Known-bad file on ${d.name}: ${what}`.slice(0, 500)],
        );
      await audit.record({
        ...event,
        action: 'device.known_bad_file',
        result: 'failure',
        reason: `Found ${what}.`.slice(0, 500),
        riskContext: { severity: 'high', kind: 'known_bad_file' },
        details: { files: bad, signalOpen: open },
      });
    }
    mem.alerted = [...new Set([...alerted, ...found.map((f) => f.sha256)])].slice(-200);
  }
  const now = next?.startupEntries;
  if (now?.added) {
    const seen = new Set(mem.added?.map((e) => `${e.sha256} ${e.path}`));
    const added = now.added.filter((e) => !seen.has(`${e.sha256} ${e.path}`));
    if (added.length)
      await audit.record({
        ...event,
        action: 'device.startup_entry_added',
        result: 'info',
        reason: `New: ${added
          .slice(0, 5)
          .map((e) => `${e.path} (${e.kind})`)
          .join(', ')}${added.length > 5 ? ` and ${added.length - 5} more` : ''}`.slice(0, 500),
        details: { entries: added },
      });
  }
  if (now?.baselineAt) {
    // The agent's record began again (someone deleted it): whatever was new before now counts as known. That must not go unnoticed.
    if (mem.baselineAt && mem.baselineAt !== now.baselineAt)
      await audit.record({
        ...event,
        action: 'device.startup_record_renewed',
        result: 'info',
        reason:
          'The record of startup entries on this computer started over: entries added before that are no longer reported.',
        details: { from: mem.baselineAt, to: now.baselineAt, entriesBefore: mem.added ?? [] },
      });
    mem.baselineAt = now.baselineAt;
  }
  if (now?.added) mem.added = now.added;
  if (canonical(mem) !== canonical(memory ?? {}))
    await db.query(`UPDATE devices SET detection_memory = $2 WHERE id = $1`, [d.id, JSON.stringify(mem)]);
}

/**
 * A file was taken off the list. Signals that were only about files no longer listed are settled with it: an everyday file
 * listed by mistake would otherwise keep counting against everyone who has it.
 */
export async function settleSignals(db: Db, tenantId: string, removed: string, by: string): Promise<number> {
  const free = (await db.query<{ id: string }>(
    `UPDATE devices SET detection_memory = jsonb_set(detection_memory, '{alerted}', (detection_memory->'alerted') - $2::text)
      WHERE tenant_id = $1 AND detection_memory->'alerted' @> jsonb_build_array($2::text) RETURNING id, detection_memory->'alerted' AS rest`,
    [tenantId, removed],
  )) as { id: string; rest: string[] }[];
  const ids = free.filter((f) => !f.rest.length).map((f) => f.id);
  if (!ids.length) return 0;
  return (
    await db.query(
      `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $3 WHERE tenant_id = $1 AND device_id = ANY($2::text[]) AND kind = 'known_bad_file' AND source = 'device agent' AND status = 'open' RETURNING id`,
      [tenantId, ids, by],
    )
  ).length;
}
