import { withoutAddress } from './chat.ts';
import { createHmac, randomBytes } from 'node:crypto';
import type { AppDeps } from '../app.ts';
import { safePost } from '../lib/ssrf.ts';
import { INSTALLATION } from '../lib/audit.ts';
import { asSystem } from '../db/scope.ts';
import { installationTenantId } from './tenant.ts';
import { SETTLED } from './requestLog.ts';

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
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  format: 'json' | 'ndjson' | 'splunk_hec';
  auth_header_enc: string | null;
  signing_secret_enc: string;
  enabled: boolean;
  cursor_seq: string;
  failures: number;
  log: 'organization' | 'installation' | 'requests';
}
/** Whose events this destination gets. */
export const sourceOf = (s: Pick<SinkRow, 'tenant_id' | 'log'>) =>
  s.log === 'installation' ? INSTALLATION : s.tenant_id;

const BATCH = 500;
/** Receivers have limits of their own (nginx: 1 MB). One event alone is always sent, whatever its size. */
const BATCH_BYTES = 500 * 1024;
function fitting<T>(events: T[], most: number): T[] {
  let bytes = 0;
  const out: T[] = [];
  for (const e of events.slice(0, most)) {
    bytes += JSON.stringify(e).length;
    if (out.length && bytes > BATCH_BYTES) break;
    out.push(e);
  }
  return out;
}

export function formatBatch(
  format: SinkRow['format'],
  events: Record<string, unknown>[],
  log: SinkRow['log'] = 'organization',
): { body: string; contentType: string } {
  if (format === 'ndjson')
    return { body: events.map((e) => JSON.stringify(e)).join('\n') + '\n', contentType: 'application/x-ndjson' };
  if (format === 'splunk_hec') {
    return {
      body: events
        .map((e) =>
          JSON.stringify({
            time: new Date((e.occurred_at ?? e.at) as string | Date).getTime() / 1000,
            sourcetype: log === 'requests' ? 'dnb:request' : 'dnb:audit',
            source: 'do-not-believe-platform',
            event: e,
          }),
        )
        .join(''),
      contentType: 'application/json',
    };
  }
  return { body: JSON.stringify({ source: 'do-not-believe-platform', events }), contentType: 'application/json' };
}

export function signBatch(
  secret: string,
  body: string,
  ts = Math.floor(Date.now() / 1000),
): { ts: string; signature: string } {
  return { ts: String(ts), signature: 'v1=' + createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex') };
}

async function authHeader(d: AppDeps, tenantId: string, raw: string | null): Promise<Record<string, string>> {
  if (!raw) return {};
  const v = await d.keys.decrypt(tenantId, 'audit_sink.auth_header', raw);
  const i = v.indexOf(':');
  return i > 0 ? { [v.slice(0, i).trim()]: v.slice(i + 1).trim() } : {};
}

/** Send events to one destination. Returns how many were delivered (0 on failure or nothing to send). */
export async function postToSink(
  d: AppDeps,
  sink: SinkRow,
  events: Record<string, unknown>[],
): Promise<{ ok: boolean; status?: number; error?: string }> {
  const { body, contentType } = formatBatch(sink.format, events, sink.log);
  try {
    // Inside the try: an unreadable secret (destroyed key) is this destination's failure, with its backoff.
    const { ts, signature } = signBatch(
      await d.keys.decrypt(sink.tenant_id, 'audit_sink.signing_secret', sink.signing_secret_enc),
      body,
    );
    const r = await safePost(sink.url, d.config.allowPrivateIdpUrls, body, {
      'content-type': contentType,
      'user-agent': 'dnb-audit-stream/1',
      'x-dnb-timestamp': ts,
      'x-dnb-signature': signature,
      ...(await authHeader(d, sink.tenant_id, sink.auth_header_enc)),
    });
    if (r.status >= 200 && r.status < 300) return { ok: true, status: r.status };
    return {
      ok: false,
      status: r.status,
      error: `HTTP ${r.status}: ${withoutAddress(r.text, sink.url).slice(0, 200)}`,
    };
  } catch (e) {
    // "fetch failed" alone helps nobody: the reason (refused, unknown name, untrusted certificate) is in its cause.
    const x = e as Error & { cause?: Error };
    return { ok: false, error: withoutAddress(x.cause?.message || x.message, sink.url).slice(0, 300) };
  }
}

/**
 * Deliver up to `maxBatches` batches. With a lease token (deliverWithLease), every write is conditional
 * on still holding the lease, and each delivered batch renews it: a slow run can't overlap a second
 * replica's run. The cursor only ever moves forward (a stale run can never rewind it).
 */
export async function deliverSink(
  d: AppDeps,
  sink: SinkRow,
  maxBatches = 10,
  leaseToken: string | null = null,
): Promise<number> {
  // Another organization runs the installation now (DNB_OPERATOR_TENANT): its log is no longer this one's.
  if (sink.log === 'installation' && (await installationTenantId(d.db, d.config.operatorTenant)) !== sink.tenant_id)
    return 0;
  let delivered = 0;
  let most = sink.failures > 0 ? Math.max(1, Math.floor(BATCH / 2 ** Math.min(sink.failures, 9))) : BATCH; // after a time-out, too: a slow receiver gets less at a time
  let cursor = String(sink.cursor_seq); // a BIGINT, kept as text: exact beyond 2^53 events
  for (let b = 0; b < maxBatches + 9; b++) {
    const found = await asSystem(() =>
      d.db.query<Record<string, unknown> & { seq: string }>(
        sink.log === 'requests'
          ? `SELECT seq, 'request' AS type, tenant_id, at, user_id, email, app_id, app_name, session_id, device_id, source_ip, method, path, status, bytes, ms, request_id
           FROM request_log WHERE tenant_id = $1 AND seq > $2 AND ${SETTLED} ORDER BY seq LIMIT ${BATCH}`
          : `SELECT seq, id, tenant_id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label, result, source_ip, device_id,
              request_id, reason, details, risk_context, prev_hash, hash
         FROM audit_events WHERE tenant_id = $1 AND seq > $2 ORDER BY seq LIMIT ${BATCH}`,
        [sourceOf(sink), cursor],
      ),
    );
    if (!found.length) break;
    const events = fitting(found, most);
    const r = await postToSink(
      d,
      sink,
      events.map((e) => ({ ...e, seq: Number(e.seq) })),
    );
    if (r.status === 413 && events.length > 1) {
      most = Math.floor(events.length / 2);
      continue;
    } // too large for the receiver: half of it, now
    if (!r.ok) {
      const failures = sink.failures + 1;
      const backoffSec = Math.min(900, 5 * 2 ** Math.min(failures - 1, 8));
      await d.db.query(
        `UPDATE audit_sinks SET failures = $2, last_error = $3, next_attempt_at = now() + make_interval(secs => $4) WHERE id = $1 AND ($5::text IS NULL OR lease_owner = $5)`,
        [sink.id, failures, r.error ?? 'delivery failed', backoffSec, leaseToken],
      );
      d.metrics.auditSinkDeliveries.inc({ result: 'failure' });
      if (failures === 1) {
        await d.audit.record({
          tenantId: sink.tenant_id,
          actor: { type: 'system', label: 'audit-stream' },
          action: 'audit.sink_failing',
          result: 'failure',
          target: { type: 'audit_sink', id: sink.id, label: sink.name },
          reason: r.error,
        });
      }
      return delivered;
    }
    cursor = String(events.at(-1)!.seq);
    delivered += events.length;
    const recovered = sink.failures > 0;
    sink.failures = 0;
    const moved = await d.db.query(
      `UPDATE audit_sinks SET cursor_seq = $2, failures = 0, last_error = NULL, last_delivery_at = now(), next_attempt_at = now(),
                                      lease_until = CASE WHEN $3::text IS NULL THEN lease_until ELSE now() + interval '60 seconds' END
                                     WHERE id = $1 AND cursor_seq < $2 AND ($3::text IS NULL OR lease_owner = $3) RETURNING id`,
      [sink.id, cursor, leaseToken],
    );
    if (!moved.length) break; // lease lost, or another run already delivered further: stop (never rewind)
    d.metrics.auditSinkDeliveries.inc({ result: 'success' });
    if (recovered)
      await d.audit.record({
        tenantId: sink.tenant_id,
        actor: { type: 'system', label: 'audit-stream' },
        action: 'audit.sink_recovered',
        result: 'success',
        target: { type: 'audit_sink', id: sink.id, label: sink.name },
      });
    if (found.length < BATCH && events.length === found.length) break;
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
      WHERE id = $1 AND enabled AND deleted_at IS NULL AND (lease_until IS NULL OR lease_until < now()) RETURNING *`,
    [sinkId, token],
  );
  if (!sink) return null;
  try {
    return await deliverSink(d, sink, maxBatches, token);
  } finally {
    await d.db.query(`UPDATE audit_sinks SET lease_until = NULL WHERE id = $1 AND lease_owner = $2`, [sinkId, token]);
  }
}

/** Deliver to every due, enabled sink. */
export async function auditStreamSweep(d: AppDeps): Promise<number> {
  // Every organization's first destination before anyone's second, and a few organizations at the same time: slow
  // destinations of one must not hold up the others.
  const due = await d.db.query<{
    id: string;
    tenant_id: string;
  }>(`SELECT id, tenant_id FROM (SELECT id, tenant_id, next_attempt_at, row_number() OVER (PARTITION BY tenant_id ORDER BY next_attempt_at) AS nth
      FROM audit_sinks s WHERE enabled AND deleted_at IS NULL AND next_attempt_at <= now()
       -- Only those with something to send: otherwise the quiet ones would stay first in this queue, and the others never have their turn.
       AND CASE WHEN log = 'requests' THEN EXISTS (SELECT 1 FROM request_log r WHERE r.tenant_id = s.tenant_id AND r.seq > s.cursor_seq)
             ELSE EXISTS (SELECT 1 FROM audit_events e WHERE e.tenant_id = CASE s.log WHEN 'installation' THEN '${INSTALLATION}' ELSE s.tenant_id END AND e.seq > s.cursor_seq) END) x ORDER BY nth, next_attempt_at LIMIT 50`);
  const queues = [...Map.groupBy(due, (x) => x.tenant_id).values()];
  let n = 0;
  await Promise.all(
    Array.from({ length: Math.min(5, queues.length) }, async () => {
      for (let q = queues.shift(); q; q = queues.shift())
        for (const { id } of q) {
          // One broken destination must not stop the others.
          try {
            n += (await deliverWithLease(d, id)) ?? 0;
          } catch (e) {
            console.error('audit stream delivery failed', id, e);
          }
        }
    }),
  );
  // The condition itself, not the attempts: those get rarer the longer it lasts, and another destination's successes say nothing.
  d.metrics.auditSinksFailing.set(
    (
      await d.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_sinks WHERE enabled AND deleted_at IS NULL AND failures > 0`,
      )
    )?.n ?? 0,
  );
  return n;
}

/**
 * Anchor the hash chain: record the current head (seq + hash) as an `audit.anchor` event. Anchors
 * stream to external sinks like any event; keeping them outside the database lets anyone later prove
 * the database chain was not rewritten (POST /api/audit/verify-anchor).
 */
export async function anchorChains(d: AppDeps): Promise<number> {
  // One anchor per interval across all replicas.
  if (!(await d.cluster.lease('audit-anchor', Math.max(30, d.config.anchorMinutes * 60 - 30)))) return 0;
  // One index probe per tenant (DISTINCT ON over audit_events would scan the whole index every interval).
  const heads = (
    await d.db.query<{ tenant_id: string; seq: string | null; hash: string | null; action: string | null }>(
      `SELECT t.id AS tenant_id, e.seq, e.hash, e.action FROM (SELECT id FROM tenants UNION ALL SELECT '${INSTALLATION}') t
       LEFT JOIN LATERAL (SELECT seq, hash, action FROM audit_events WHERE tenant_id = t.id ORDER BY seq DESC LIMIT 1) e ON true`,
    )
  ).filter((x): x is { tenant_id: string; seq: string; hash: string; action: string } => x.seq !== null);
  let n = 0;
  for (const h of heads) {
    if (h.action === 'audit.anchor') continue; // nothing new since the last anchor
    // One organization's trouble must not cost the others their anchor.
    try {
      await d.audit.record({
        tenantId: h.tenant_id,
        actor: { type: 'system', label: 'audit-anchor' },
        action: 'audit.anchor',
        result: 'info',
        details: { seq: Number(h.seq), hash: h.hash, anchoredAt: new Date().toISOString() },
      });
      n++;
    } catch (e) {
      console.error('audit anchor failed', h.tenant_id, e);
    }
  }
  return n;
}
