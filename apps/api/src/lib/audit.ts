import type { Db } from '../db/index.ts';
import { newId, sha256 } from './crypto.ts';

export type AuditResult = 'success' | 'failure' | 'denied' | 'info';

export interface AuditInput {
  tenantId: string;
  actor: { type: 'user' | 'connector' | 'system' | 'device' | 'agent'; id?: string | null; label?: string | null };
  action: string;                // dotted verb: auth.login, access.denied, policy.updated, ...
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
  seq: string | number; id: string; tenant_id: string; occurred_at: Date | string; actor_type: string; actor_id: string | null;
  actor_label: string | null; action: string; target_type: string | null; target_id: string | null; target_label: string | null;
  result: string; source_ip: string | null; device_id: string | null; request_id: string | null; reason: string | null;
  details: unknown; risk_context: unknown; prev_hash: string; hash: string;
}

const SENSITIVE = /(secret|password|passwd|token|apikey|api_key|authorization|cookie|private|credential|otp|code_verifier)/i;

/** Recursively mask values whose key looks sensitive. Applied to every audit payload and log line. */
export function redact<T>(v: T, depth = 0): T {
  if (depth > 6 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => redact(x, depth + 1)) as T;
  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) out[k] = SENSITIVE.test(k) ? '[REDACTED]' : redact(val, depth + 1);
  return out as T;
}

/** Deterministic JSON (sorted keys) so the hash is independent of JSONB key reordering. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`).join(',')}}`;
}

export function hashOf(prev: string, e: Omit<AuditRow, 'seq' | 'hash' | 'prev_hash'>): string {
  const iso = new Date(e.occurred_at).toISOString();
  return sha256(prev + canonical({ ...e, occurred_at: iso }));
}

/** Hash exactly what JSONB will store (drops undefined, normalises dates). */
const jsonRoundTrip = (v: unknown) => JSON.parse(JSON.stringify(v ?? {}));

export const GENESIS = '0'.repeat(64);

export type AuditListener = (e: AuditInput) => void;

export class AuditLog {
  private listeners: AuditListener[] = [];
  private db: Db;
  constructor(db: Db) { this.db = db; }
  onEvent(l: AuditListener) { this.listeners.push(l); }

  /** Append an event. Pass a transaction handle to make the audit write atomic with the change. */
  async record(e: AuditInput, db: Db = this.db): Promise<string> {
    const id = newId('evt');
    await db.tx(async (t) => {
      // Serialise writers per tenant so the hash chain is linear.
      await t.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`audit:${e.tenantId}`]);
      // After retention archived older months, the chain continues from the checkpoint hash.
      const last = await t.one<{ hash: string }>('SELECT hash FROM audit_events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1', [e.tenantId])
        ?? await t.one<{ hash: string }>('SELECT hash FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1', [e.tenantId]);
      const prev = last?.hash ?? GENESIS;
      const row = {
        id, tenant_id: e.tenantId, occurred_at: new Date().toISOString(), actor_type: e.actor.type, actor_id: e.actor.id ?? null,
        actor_label: e.actor.label ?? null, action: e.action, target_type: e.target?.type ?? null, target_id: e.target?.id ?? null,
        target_label: e.target?.label ?? null, result: e.result, source_ip: e.sourceIp ?? null, device_id: e.deviceId ?? null,
        request_id: e.requestId ?? null, reason: e.reason ?? null, details: jsonRoundTrip(redact(e.details ?? {})), risk_context: jsonRoundTrip(redact(e.riskContext ?? {})),
      };
      const hash = hashOf(prev, row);
      await t.query(
        `INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label,
           result, source_ip, device_id, request_id, reason, details, risk_context, prev_hash, hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
        [row.id, row.tenant_id, row.occurred_at, row.actor_type, row.actor_id, row.actor_label, row.action, row.target_type, row.target_id,
         row.target_label, row.result, row.source_ip, row.device_id, row.request_id, row.reason, JSON.stringify(row.details),
         JSON.stringify(row.risk_context), prev, hash],
      );
    });
    for (const l of this.listeners) { try { l(e); } catch { /* listeners must not break auditing */ } }
    return id;
  }

  /**
   * Walk the chain (in batches: constant memory for any history size) from genesis, or from the latest
   * retention checkpoint when older months were archived; report the first broken link, if any.
   */
  async verify(tenantId: string, batch = 5000): Promise<{ ok: boolean; checked: number; brokenAt?: string; from?: 'genesis' | 'checkpoint' }> {
    const cp = await this.db.one<{ seq: string; hash: string }>('SELECT seq, hash FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1', [tenantId]);
    let prev = cp?.hash ?? GENESIS;
    let after = cp ? String(cp.seq) : '0';
    let checked = 0;
    for (;;) {
      const rows = await this.db.query<AuditRow>('SELECT * FROM audit_events WHERE tenant_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3', [tenantId, after, batch]);
      for (const r of rows) {
        const { seq: _s, hash, prev_hash, ...rest } = r;
        checked++;
        if (prev_hash !== prev || hashOf(prev, rest) !== hash) return { ok: false, checked, brokenAt: r.id, from: cp ? 'checkpoint' : 'genesis' };
        prev = hash;
      }
      if (rows.length < batch) break;
      after = String(rows.at(-1)!.seq);
    }
    return { ok: true, checked, from: cp ? 'checkpoint' : 'genesis' };
  }
}
