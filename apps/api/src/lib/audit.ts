import type { Db } from '../db/index.ts';
import { newId, sha256 } from './crypto.ts';
import { asSystem } from '../db/scope.ts';

export type AuditResult = 'success' | 'failure' | 'denied' | 'info';

export interface AuditInput {
  tenantId: string;
  actor: { type: 'user' | 'connector' | 'system' | 'device' | 'agent'; id?: string | null; label?: string | null };
  action: string; // dotted verb: auth.login, access.denied, policy.updated, ...
  target?: { type: string; id?: string | null; label?: string | null };
  result: AuditResult;
  sourceIp?: string | null;
  deviceId?: string | null;
  requestId?: string | null;
  reason?: string | null;
  details?: Record<string, unknown>;
  riskContext?: Record<string, unknown>;
}

export interface AuditRow {
  seq: string | number;
  id: string;
  tenant_id: string;
  occurred_at: Date | string;
  actor_type: string;
  actor_id: string | null;
  actor_label: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  target_label: string | null;
  result: string;
  source_ip: string | null;
  device_id: string | null;
  request_id: string | null;
  reason: string | null;
  details: unknown;
  risk_context: unknown;
  prev_hash: string;
  hash: string;
}

const SENSITIVE =
  /(secret|password|passwd|token|api[-_]?key|authorization|cookie|private|credential|otp|code_verifier)/i;

/** Recursively mask values whose key looks sensitive. Applied to every audit payload and log line. Nothing is kept
 *  unchecked: deeper than the limit, the whole branch is left out rather than stored without masking. */
export const REDACT_MAX_DEPTH = 16;
/** Under a name like tokensRevoked or tokenId: a count, a yes or no, or an id of ours. None of them is the secret itself. */
const harmless = (v: unknown) =>
  v === null ||
  typeof v === 'number' ||
  typeof v === 'boolean' ||
  (typeof v === 'string' && /^[a-z]{2,6}_[0-9a-f]{32}$/.test(v));

export function redact<T>(v: T, depth = 0): T {
  if (v === null || typeof v !== 'object') return v;
  if (depth > REDACT_MAX_DEPTH) return '[TRUNCATED]' as T;
  if (v instanceof Date) return v; // it has no fields of its own: it would be stored as {}
  if (Array.isArray(v)) return v.map((x) => redact(x, depth + 1)) as T;
  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>))
    out[k] = SENSITIVE.test(k) && !harmless(val) ? '[REDACTED]' : redact(val, depth + 1);
  return out as T;
}

/** Deterministic JSON (sorted keys) so the hash is independent of JSONB key reordering. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object' || v instanceof Date) return JSON.stringify(v ?? null); // a date as it is stored: its ISO text
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v as object)
    // eslint-disable-next-line sonarjs/no-alphabetical-sort -- the audit hash chain needs a locale-independent order; localeCompare would vary by locale
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`)
    .join(',')}}`;
}

export function hashOf(prev: string, e: Omit<AuditRow, 'seq' | 'hash' | 'prev_hash'>): string {
  const iso = new Date(e.occurred_at).toISOString();
  return sha256(prev + canonical({ ...e, occurred_at: iso }));
}

/**
 * Text exactly as PostgreSQL will store it. NUL is refused by the database (the event would be lost), and a lone
 * surrogate is stored as U+FFFD, so hashing the original would make the chain look tampered with forever.
 */
const storable = (s: string) => s.toWellFormed().replaceAll('\u0000', '\ufffd');
/** Hash exactly what JSONB will store (drops undefined, normalises dates). */
const jsonRoundTrip = (v: unknown) =>
  JSON.parse(JSON.stringify(v ?? {}), (_k, x) => (typeof x === 'string' ? storable(x) : x));

/**
 * The most one event may hold. Whoever causes events chooses part of what is in them, and streams, exports and checks read
 * hundreds at a time. What is cut says so; the rest of the event (who, what, when, result) is always kept.
 */
export const MAX_DETAILS = 32 * 1024;
const MAX_TEXT = 2000;
const cutText = (s: string | null | undefined) =>
  s == null ? null : s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}…` : s;
function bounded(v: unknown): unknown {
  const size = JSON.stringify(v).length;
  if (size <= MAX_DETAILS) return v;
  const out: Record<string, unknown> = { truncated: true, originalSize: size };
  let left = MAX_DETAILS - 100;
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    // the small fields say what happened: they stay
    const n = JSON.stringify(x).length + k.length + 4;
    if (n > 4096 || n > left) continue;
    out[k] = x;
    left -= n;
  }
  return out;
}

/** The log of the installation itself, which belongs to no organization (services/installationLog.ts). */
export const INSTALLATION = '_installation';

export const GENESIS = '0'.repeat(64);

export type AuditListener = (e: AuditInput) => void;

/** Most events one group commit writes (one multi-row INSERT). */
export const AUDIT_BATCH_MAX = 200;

interface Queued {
  e: AuditInput;
  id: string;
  resolve: () => void;
  reject: (err: unknown) => void;
}

export class AuditLog {
  private listeners: AuditListener[] = [];
  private db: Db;
  private groupCommit: boolean;
  /** Per-tenant queues of events waiting for the next group commit (group-commit mode only). */
  private queues = new Map<string, Queued[]>();
  private flushing = new Set<string>();
  /** Transactions written (diagnostics, tests). */
  commits = 0;
  /**
   * `groupCommit` (the app's shared log): concurrent events of one tenant are written together in ONE
   * transaction under ONE per-tenant lock, instead of a transaction, a lock round trip and a head lookup
   * per event. The hash chain stays strictly linear (it is still one writer per tenant at a time).
   */
  constructor(db: Db, opts: { groupCommit?: boolean } = {}) {
    this.db = db;
    this.groupCommit = !!opts.groupCommit;
  }
  onEvent(l: AuditListener) {
    this.listeners.push(l);
  }

  /**
   * Append an event; resolves once it is durably written. Pass a transaction handle to make the audit
   * write atomic with the change (then it is written inside that transaction, never batched).
   */
  async record(e: AuditInput, db: Db = this.db): Promise<string> {
    const id = newId('evt');
    if (!this.groupCommit || db !== this.db) {
      await db.tx((t) => this.write(t, e.tenantId, [{ e, id }]));
      this.commits++;
    } else {
      await new Promise<void>((resolve, reject) => {
        const q = this.queues.get(e.tenantId) ?? [];
        q.push({ e, id, resolve, reject });
        this.queues.set(e.tenantId, q);
        if (!this.flushing.has(e.tenantId)) void this.flush(e.tenantId);
      });
    }
    for (const l of this.listeners) {
      try {
        l(e);
      } catch {
        /* listeners must not break auditing */
      }
    }
    return id;
  }

  /**
   * Many events of one organization inside a transaction, in batches. From the first one on nobody else can write to this
   * organization's log until the transaction ends: do everything else first.
   */
  async recordMany(events: AuditInput[], t: Db): Promise<void> {
    for (let i = 0; i < events.length; i += AUDIT_BATCH_MAX) {
      const batch = events.slice(i, i + AUDIT_BATCH_MAX);
      await this.write(
        t,
        batch[0]!.tenantId,
        batch.map((e) => ({ e, id: newId('evt') })),
      );
    }
    for (const e of events)
      for (const l of this.listeners) {
        try {
          l(e);
        } catch {
          /* listeners must not break auditing */
        }
      }
  }

  /** Drain one tenant's queue: everything queued so far goes into the next transaction. */
  private async flush(tenantId: string) {
    this.flushing.add(tenantId);
    try {
      for (;;) {
        await Promise.resolve(); // let events raised in the same tick join this batch
        const q = this.queues.get(tenantId) ?? [];
        if (!q.length) return;
        const batch = q.splice(0, AUDIT_BATCH_MAX);
        try {
          // Rows are server-built with their tenant; written in system scope so a batch never depends on
          // the row-level-security scope of whichever request happened to start the flush.
          await asSystem(() => this.db.tx((t) => this.write(t, tenantId, batch)));
          this.commits++;
          for (const b of batch) b.resolve();
        } catch (err) {
          // One bad event must not fail the others: retry them one by one (each in its own transaction).
          if (batch.length === 1) {
            batch[0]!.reject(err);
            continue;
          }
          for (const b of batch) {
            try {
              await asSystem(() => this.db.tx((t) => this.write(t, tenantId, [b])));
              this.commits++;
              b.resolve();
            } catch (e) {
              b.reject(e);
            }
          }
        }
      }
    } finally {
      this.flushing.delete(tenantId);
      if (this.queues.get(tenantId)?.length)
        void this.flush(tenantId); // raced in during the finally
      else this.queues.delete(tenantId);
    }
  }

  /** Write events of ONE tenant, in order, continuing that tenant's hash chain. */
  private async write(t: Db, tenantId: string, items: { e: AuditInput; id: string }[]) {
    // Serialise writers per tenant so the hash chain is linear.
    await t.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`audit:${tenantId}`]);
    // After retention archived older months, the chain continues from the checkpoint hash.
    const last =
      (await t.one<{ hash: string; at?: Date }>(
        'SELECT hash, occurred_at AS at FROM audit_events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1',
        [tenantId],
      )) ??
      (await t.one<{ hash: string; at?: Date }>(
        'SELECT hash FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1',
        [tenantId],
      ));
    let prev = last?.hash ?? GENESIS;
    // Never earlier than the event before it: replicas' clocks differ by milliseconds, and archiving a month cuts the chain by time.
    // More than a minute ahead is a clock that was wrong once; following it would falsify every time after it.
    const lastAt = last?.at ? new Date(last.at).getTime() : 0;
    const clock = Date.now();
    const at = new Date(lastAt > clock && lastAt - clock < 60_000 ? lastAt : clock).toISOString();
    // Sequence numbers allocated explicitly and assigned in chain order (verification walks by seq), so
    // the order never depends on how the database evaluates column defaults of a multi-row INSERT.
    const seqs = (
      await t.query<{ s: string }>(
        `SELECT nextval('audit_events_seq_seq')::text AS s FROM generate_series(1, $1::int)`,
        [items.length],
      )
    )
      .map((r) => BigInt(r.s))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const values: string[] = [];
    const params: unknown[] = [];
    for (const [k, { e, id }] of items.entries()) {
      const raw = {
        id,
        tenant_id: tenantId,
        occurred_at: at,
        actor_type: e.actor.type,
        actor_id: e.actor.id ?? null,
        actor_label: cutText(e.actor.label),
        action: e.action,
        target_type: e.target?.type ?? null,
        target_id: e.target?.id ?? null,
        target_label: cutText(e.target?.label),
        result: e.result,
        source_ip: e.sourceIp ?? null,
        device_id: e.deviceId ?? null,
        request_id: e.requestId ?? null,
        reason: cutText(e.reason),
        details: bounded(jsonRoundTrip(redact(e.details ?? {}))),
        risk_context: bounded(jsonRoundTrip(redact(e.riskContext ?? {}))),
      };
      const row = Object.fromEntries(
        Object.entries(raw).map(([k, v]) => [k, typeof v === 'string' ? storable(v) : v]),
      ) as typeof raw;
      const hash = hashOf(prev, row);
      const n = params.length;
      values.push(`(${Array.from({ length: 20 }, (_, i) => `$${n + i + 1}`).join(',')})`);
      params.push(
        seqs[k]!.toString(),
        row.id,
        row.tenant_id,
        row.occurred_at,
        row.actor_type,
        row.actor_id,
        row.actor_label,
        row.action,
        row.target_type,
        row.target_id,
        row.target_label,
        row.result,
        row.source_ip,
        row.device_id,
        row.request_id,
        row.reason,
        JSON.stringify(row.details),
        JSON.stringify(row.risk_context),
        prev,
        hash,
      );
      prev = hash;
    }
    await t.query(
      `INSERT INTO audit_events (seq, id, tenant_id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label,
         result, source_ip, device_id, request_id, reason, details, risk_context, prev_hash, hash)
       VALUES ${values.join(',')}`,
      params,
    );
  }

  /**
   * Walk the chain (in batches: constant memory for any history size) from genesis, or from the latest
   * retention checkpoint when older months were archived; report the first broken link, if any.
   */
  async verify(
    tenantId: string,
    batch = 1000,
  ): Promise<{ ok: boolean; checked: number; brokenAt?: string; from?: 'genesis' | 'checkpoint' }> {
    const cp = await this.db.one<{ seq: string; hash: string }>(
      'SELECT seq, hash FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1',
      [tenantId],
    );
    // Archiving takes the events out in the same transaction that writes the checkpoint. Events at or before it that are still
    // here mean that someone added a checkpoint, to have the events before it left unchecked.
    const covered =
      cp &&
      (await this.db.one<{ id: string }>(
        'SELECT id FROM audit_events WHERE tenant_id = $1 AND seq <= $2 ORDER BY seq LIMIT 1',
        [tenantId, cp.seq],
      ));
    if (covered) return { ok: false, checked: 0, brokenAt: covered.id, from: 'checkpoint' };
    let prev = cp?.hash ?? GENESIS;
    let after = cp ? String(cp.seq) : '0';
    let checked = 0;
    for (;;) {
      const rows = await this.db.query<AuditRow>(
        'SELECT * FROM audit_events WHERE tenant_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3',
        [tenantId, after, batch],
      );
      for (const r of rows) {
        const { seq: _s, hash, prev_hash, ...rest } = r;
        checked++;
        if (prev_hash !== prev || hashOf(prev, rest) !== hash)
          return { ok: false, checked, brokenAt: r.id, from: cp ? 'checkpoint' : 'genesis' };
        prev = hash;
      }
      if (rows.length < batch) break;
      after = String(rows.at(-1)!.seq);
    }
    return { ok: true, checked, from: cp ? 'checkpoint' : 'genesis' };
  }
}
