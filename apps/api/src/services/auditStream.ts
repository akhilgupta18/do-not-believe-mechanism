import { createHmac, randomBytes } from 'node:crypto';
import type { AppDeps } from '../app.ts';
import { safePost } from '../lib/ssrf.ts';

/**
 * Audit streaming to external destinations (SIEM, log pipelines).
 *
 *  - Ordered, at-least-once: each sink has a cursor (last delivered audit_events.seq); batches of up
 *    to 500 events are sent in seq order and the cursor only advances on a 2xx response.
 *  - Every batch is signed: X-DNB-Signature: v1=HMAC_SHA256(secret, "<timestamp>.<body>"), so the
 *    receiver can verify origin and integrity. Each event also carries its hash-chain fields.
 *  - Failures back off exponentially (5 s … 15 min) per sink; lag is visible in the console.
 *  - Destinations are admin-supplied URLs: the SSRF guard (public addresses only, pinned at connect
 *    time) applies.
 */

export interface SinkRow {
  id: string; tenant_id: string; name: string; url: string; format: 'json' | 'ndjson' | 'splunk_hec';
  auth_header_enc: string | null; signing_secret_enc: string; enabled: boolean; cursor_seq: string; failures: number;
}

const BATCH = 500;

export function formatBatch(format: SinkRow['format'], events: Record<string, unknown>[]): { body: string; contentType: string } {
  if (format === 'ndjson') return { body: events.map((e) => JSON.stringify(e)).join('\n') + '\n', contentType: 'application/x-ndjson' };
  if (format === 'splunk_hec') {
    return { body: events.map((e) => JSON.stringify({ time: new Date(String(e.occurred_at)).getTime() / 1000, sourcetype: 'dnb:audit', source: 'do-not-believe-platform', event: e })).join(''), contentType: 'application/json' };
  }
  return { body: JSON.stringify({ source: 'do-not-believe-platform', events }), contentType: 'application/json' };
}

export function signBatch(secret: string, body: string, ts = Math.floor(Date.now() / 1000)): { ts: string; signature: string } {
  return { ts: String(ts), signature: 'v1=' + createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex') };
}

async function authHeader(d: AppDeps, tenantId: string, raw: string | null): Promise<Record<string, string>> {
  if (!raw) return {};
  const v = await d.keys.decrypt(tenantId, 'audit_sink.auth_header', raw);
  const i = v.indexOf(':');
  return i > 0 ? { [v.slice(0, i).trim()]: v.slice(i + 1).trim() } : {};
}

/** Send events to one destination. Returns how many were delivered (0 on failure or nothing to send). */
export async function postToSink(d: AppDeps, sink: SinkRow, events: Record<string, unknown>[]): Promise<{ ok: boolean; status?: number; error?: string }> {
  const { body, contentType } = formatBatch(sink.format, events);
  try {
    // Inside the try: an unreadable secret (destroyed key) is this destination's failure, with its backoff.
    const { ts, signature } = signBatch(await d.keys.decrypt(sink.tenant_id, 'audit_sink.signing_secret', sink.signing_secret_enc), body);
    const r = await safePost(sink.url, d.config.allowPrivateIdpUrls, body, {
      'content-type': contentType, 'user-agent': 'dnb-audit-stream/1', 'x-dnb-timestamp': ts, 'x-dnb-signature': signature,
      ...(await authHeader(d, sink.tenant_id, sink.auth_header_enc)),
    });
    if (r.status >= 200 && r.status < 300) return { ok: true, status: r.status };
    return { ok: false, status: r.status, error: `HTTP ${r.status}: ${r.text.slice(0, 200)}` };
  } catch (e) {
    return { ok: false, error: (e as Error).message.slice(0, 300) };
  }
}

/**
 * Deliver up to `maxBatches` batches. With a lease token (deliverWithLease), every write is conditional
 * on still holding the lease, and each delivered batch renews it: a slow run can't overlap a second
 * replica's run. The cursor only ever moves forward (a stale run can never rewind it).
 */
export async function deliverSink(d: AppDeps, sink: SinkRow, maxBatches = 10, leaseToken: string | null = null): Promise<number> {
  let delivered = 0;
  let cursor = Number(sink.cursor_seq);
  for (let b = 0; b < maxBatches; b++) {
    const events = await d.db.query<Record<string, unknown> & { seq: string }>(
      `SELECT seq, id, tenant_id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label, result, source_ip, device_id,
              request_id, reason, details, risk_context, prev_hash, hash
         FROM audit_events WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT ${BATCH}`, [sink.tenant_id, cursor]);
    if (!events.length) break;
    const r = await postToSink(d, sink, events.map((e) => ({ ...e, seq: Number(e.seq) })));
    if (!r.ok) {
      const failures = sink.failures + 1;
      const backoffSec = Math.min(900, 5 * 2 ** Math.min(failures - 1, 8));
      await d.db.query(`UPDATE audit_sinks SET failures = $2, last_error = $3, next_attempt_at = now() + make_interval(secs => $4) WHERE id = $1 AND ($5::text IS NULL OR lease_owner = $5)`, [sink.id, failures, r.error ?? 'delivery failed', backoffSec, leaseToken]);
      d.metrics.auditSinkDeliveries.inc({ result: 'failure' });
      if (failures === 1) {
        await d.audit.record({ tenantId: sink.tenant_id, actor: { type: 'system', label: 'audit-stream' }, action: 'audit.sink_failing', result: 'failure', target: { type: 'audit_sink', id: sink.id, label: sink.name }, reason: r.error });
      }
      return delivered;
    }
    cursor = Number(events.at(-1)!.seq);
    delivered += events.length;
    const recovered = sink.failures > 0;
    sink.failures = 0;
    const moved = await d.db.query(`UPDATE audit_sinks SET cursor_seq = $2, failures = 0, last_error = NULL, last_delivery_at = now(), next_attempt_at = now(),
                                      lease_until = CASE WHEN $3::text IS NULL THEN lease_until ELSE now() + interval '60 seconds' END
                                     WHERE id = $1 AND cursor_seq < $2 AND ($3::text IS NULL OR lease_owner = $3) RETURNING id`, [sink.id, cursor, leaseToken]);
    if (!moved.length) break; // lease lost, or another run already delivered further: stop (never rewind)
    d.metrics.auditSinkDeliveries.inc({ result: 'success' });
    if (recovered) await d.audit.record({ tenantId: sink.tenant_id, actor: { type: 'system', label: 'audit-stream' }, action: 'audit.sink_recovered', result: 'success', target: { type: 'audit_sink', id: sink.id, label: sink.name } });
    if (events.length < BATCH) break;
  }
  return delivered;
}

/**
 * Claim a short delivery lease so exactly ONE delivery runs per sink at a time — across replicas,
 * overlapping sweeps and manual "Deliver now" (each claim has its own token). Returns null if busy.
 */
export async function deliverWithLease(d: AppDeps, sinkId: string, maxBatches = 10): Promise<number | null> {
  const token = `${d.cluster.replicaId}:${randomBytes(6).toString('hex')}`;
  const sink = await d.db.one<SinkRow>(
    `UPDATE audit_sinks SET lease_owner = $2, lease_until = now() + interval '60 seconds'
      WHERE id = $1 AND enabled AND deleted_at IS NULL AND (lease_until IS NULL OR lease_until < now()) RETURNING *`, [sinkId, token]);
  if (!sink) return null;
  try { return await deliverSink(d, sink, maxBatches, token); }
  finally { await d.db.query(`UPDATE audit_sinks SET lease_until = NULL WHERE id = $1 AND lease_owner = $2`, [sinkId, token]); }
}

/** Deliver to every due, enabled sink. */
export async function auditStreamSweep(d: AppDeps): Promise<number> {
  const due = await d.db.query<{ id: string }>(`SELECT id FROM audit_sinks WHERE enabled AND deleted_at IS NULL AND next_attempt_at <= now() ORDER BY next_attempt_at LIMIT 50`);
  let n = 0;
  for (const { id } of due) {
    // One broken destination must not stop the others (they may belong to other tenants).
    try { n += (await deliverWithLease(d, id)) ?? 0; } catch (e) { console.error('audit stream delivery failed', id, e); }
  }
  return n;
}

/**
 * Anchor the hash chain: record the current head (seq + hash) as an `audit.anchor` event. Anchors
 * stream to external sinks like any event; keeping them outside the database lets anyone later prove
 * the database chain was not rewritten (POST /api/audit/verify-anchor).
 */
export async function anchorChains(d: AppDeps): Promise<number> {
  // One anchor per interval across all replicas.
  if (!await d.cluster.lease('audit-anchor', Math.max(30, d.config.anchorMinutes * 60 - 30))) return 0;
  // One index probe per tenant (DISTINCT ON over audit_events would scan the whole index every interval).
  const heads = (await d.db.query<{ tenant_id: string; seq: string | null; hash: string | null; action: string | null }>(
    `SELECT t.id AS tenant_id, e.seq, e.hash, e.action FROM tenants t
       LEFT JOIN LATERAL (SELECT seq, hash, action FROM audit_events WHERE tenant_id = t.id ORDER BY seq DESC LIMIT 1) e ON true`))
    .filter((x): x is { tenant_id: string; seq: string; hash: string; action: string } => x.seq !== null);
  let n = 0;
  for (const h of heads) {
    if (h.action === 'audit.anchor') continue; // nothing new since the last anchor
    await d.audit.record({ tenantId: h.tenant_id, actor: { type: 'system', label: 'audit-anchor' }, action: 'audit.anchor', result: 'info', details: { seq: Number(h.seq), hash: h.hash, anchoredAt: new Date().toISOString() } });
    n++;
  }
  return n;
}
