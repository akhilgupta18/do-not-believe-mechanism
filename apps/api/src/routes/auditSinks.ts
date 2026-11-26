import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { randomBytes } from 'node:crypto';
import { encrypt, newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { assertSafeOutboundUrl } from '../lib/ssrf.ts';
import { auditBase, patchSchema, requirePerm, route, safeName } from '../lib/http.ts';
import { deliverWithLease, postToSink, type SinkRow } from '../services/auditStream.ts';

const sinkBody = z.object({
  name: safeName(80),
  url: z.string().url().max(500),
  format: z.enum(['json', 'ndjson', 'splunk_hec']).default('json'),
  authHeader: z.string().max(2000).regex(/^[A-Za-z0-9-]+:\s*\S.*$/, 'Use the form "Header-Name: value", e.g. "Authorization: Splunk <token>"').optional(),
});

/** Lag is counted up to this many events (polled every 10 s; a full count over a large backlog is expensive). */
export const LAG_CAP = 10_000;

/** Admin API for SIEM/log destinations and hash-chain anchors. */
export default async function auditSinkRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const COLS = `s.id, s.name, s.url, s.format, s.enabled, s.cursor_seq, s.failures, s.next_attempt_at, s.last_delivery_at, s.last_error, s.created_at, (s.auth_header_enc IS NOT NULL) AS has_auth_header,
    (SELECT count(*)::int FROM (SELECT 1 FROM audit_events e WHERE e.tenant_id = s.tenant_id AND e.seq > s.cursor_seq LIMIT ${LAG_CAP + 1}) x) AS lag`;
  const load = (tenantId: string, id: string) => db.one<SinkRow>(`SELECT * FROM audit_sinks WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [tenantId, id]);

  route(app, { method: 'GET', url: '/api/audit/sinks', summary: 'Audit streaming destinations (SIEM) with delivery status', tag: 'Audit', permission: 'audit:read' }, async (req) => {
    const a = requirePerm(req, 'audit:read');
    return { items: await db.query(`SELECT ${COLS} FROM audit_sinks s WHERE s.tenant_id = $1 AND s.deleted_at IS NULL ORDER BY s.created_at`, [a.tenantId]) };
  });

  route(app, { method: 'POST', url: '/api/audit/sinks', summary: 'Add a SIEM destination (returns the signing secret once)', tag: 'Audit', permission: 'audit:write', body: sinkBody.extend({ fromNow: z.boolean().default(false) }) }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'audit:write');
    await assertSafeOutboundUrl(body.url, config.allowPrivateIdpUrls);
    const id = newId('sink');
    const secret = randomBytes(32).toString('base64url');
    // Start from the beginning of history (default) or only stream new events.
    const cursor = body.fromNow ? (await db.one<{ s: string | null }>(`SELECT max(seq) AS s FROM audit_events WHERE tenant_id = $1`, [a.tenantId]))?.s ?? 0 : 0;
    await db.query(`INSERT INTO audit_sinks (id, tenant_id, name, url, format, auth_header_enc, signing_secret_enc, cursor_seq) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [id, a.tenantId, body.name, body.url, body.format, body.authHeader ? await app.deps.keys.encrypt(a.tenantId, 'audit_sink.auth_header', body.authHeader) : null, await app.deps.keys.encrypt(a.tenantId, 'audit_sink.signing_secret', secret), cursor]);
    await audit.record({ ...auditBase(req), action: 'audit.sink_created', result: 'success', target: { type: 'audit_sink', id, label: body.name }, details: { url: body.url, format: body.format, authHeader: body.authHeader ? 'set' : undefined, fromNow: body.fromNow } });
    reply.status(201);
    return { id, signingSecret: secret, note: 'Verify X-DNB-Signature = v1=HMAC_SHA256(secret, "<X-DNB-Timestamp>.<raw body>"). Shown once.' };
  });

  route(app, { method: 'PATCH', url: '/api/audit/sinks/:id', summary: 'Update or pause a SIEM destination', tag: 'Audit', permission: 'audit:write', body: patchSchema(sinkBody).extend({ enabled: z.boolean().optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'audit:write');
    const s = await load(a.tenantId, req.params.id!);
    if (!s) throw notFound('Destination');
    if (body.url) await assertSafeOutboundUrl(body.url, config.allowPrivateIdpUrls);
    // A stored credential belongs to the host it was entered for. Moving the destination to another
    // origin requires entering it again; otherwise anyone with audit:write could re-point the URL and
    // receive the SIEM token someone else configured.
    const cur = await db.one<{ url: string; has_auth: boolean }>(`SELECT url, auth_header_enc IS NOT NULL AS has_auth FROM audit_sinks WHERE id = $1`, [s.id]);
    const originChanged = !!body.url && !!cur && new URL(body.url).origin !== new URL(cur.url).origin;
    if (originChanged && cur!.has_auth && !body.authHeader) throw new AppError('VALIDATION_FAILED', 'Enter the authorization header again: it was saved for the previous destination host.', { fields: [{ path: 'authHeader', message: 'Required when the host changes' }] });
    await db.query(`UPDATE audit_sinks SET name = COALESCE($2, name), url = COALESCE($3, url), format = COALESCE($4, format), auth_header_enc = COALESCE($5, auth_header_enc),
                      enabled = COALESCE($6, enabled), next_attempt_at = CASE WHEN $6 IS TRUE THEN now() ELSE next_attempt_at END, updated_at = now() WHERE id = $1`,
      [s.id, body.name ?? null, body.url ?? null, body.format ?? null, body.authHeader ? await app.deps.keys.encrypt(a.tenantId, 'audit_sink.auth_header', body.authHeader) : null, body.enabled ?? null]);
    await audit.record({ ...auditBase(req), action: body.enabled === false ? 'audit.sink_paused' : 'audit.sink_updated', result: 'success', target: { type: 'audit_sink', id: s.id, label: s.name }, details: { ...body, authHeader: body.authHeader ? 'rotated' : undefined } });
    return { ok: true };
  });

  route(app, { method: 'DELETE', url: '/api/audit/sinks/:id', summary: 'Remove a SIEM destination', tag: 'Audit', permission: 'audit:write' }, async (req) => {
    const a = requirePerm(req, 'audit:write');
    const s = await db.one<{ name: string }>(`UPDATE audit_sinks SET deleted_at = now(), enabled = false, signing_secret_enc = '', auth_header_enc = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!s) throw notFound('Destination');
    await audit.record({ ...auditBase(req), action: 'audit.sink_deleted', result: 'success', target: { type: 'audit_sink', id: req.params.id, label: s.name } });
    return { ok: true };
  });

  route(app, { method: 'POST', url: '/api/audit/sinks/:id/test', summary: 'Send a signed test event (does not move the cursor)', tag: 'Audit', permission: 'audit:write' }, async (req) => {
    const a = requirePerm(req, 'audit:write');
    const s = await load(a.tenantId, req.params.id!);
    if (!s) throw notFound('Destination');
    const r = await postToSink(app.deps, s, [{ id: 'evt_test', action: 'audit.test', occurred_at: new Date().toISOString(), result: 'info', reason: 'Test event from the Do Not Believe console', tenant_id: a.tenantId }]);
    return r.ok ? { ok: true, message: `Delivered (HTTP ${r.status}).` } : { ok: false, message: r.error ?? 'Delivery failed.' };
  });

  route(app, { method: 'POST', url: '/api/audit/sinks/:id/flush', summary: 'Deliver pending events now', tag: 'Audit', permission: 'audit:write' }, async (req) => {
    const a = requirePerm(req, 'audit:write');
    const s = await load(a.tenantId, req.params.id!);
    if (!s) throw notFound('Destination');
    if (!s.enabled) throw new AppError('VALIDATION_FAILED', 'This destination is paused. Resume it first.');
    const delivered = await deliverWithLease(app.deps, s.id, 20);
    if (delivered === null) throw new AppError('CONFLICT', 'A delivery to this destination is already in progress. Try again in a moment.');
    const after = await db.one<{ last_error: string | null }>(`SELECT last_error FROM audit_sinks WHERE id = $1`, [s.id]);
    return { delivered, error: after?.last_error ?? null };
  });

  // ---- Anchors ------------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/audit/anchors', summary: 'Hash-chain anchors (also streamed to SIEM destinations)', tag: 'Audit', permission: 'audit:read' }, async (req) => {
    const a = requirePerm(req, 'audit:read');
    return { items: await db.query(`SELECT seq, occurred_at, details FROM audit_events WHERE tenant_id = $1 AND action = 'audit.anchor' ORDER BY seq DESC LIMIT 100`, [a.tenantId]), intervalMinutes: config.anchorMinutes };
  });

  route(app, {
    method: 'POST', url: '/api/audit/verify-anchor', summary: 'Prove the stored chain matches an anchor kept outside the database (e.g. in your SIEM)', tag: 'Audit', permission: 'audit:read',
    body: z.object({ seq: z.number().int().positive(), hash: z.string().regex(/^[0-9a-f]{64}$/) }),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'audit:read');
    const chain = await audit.verify(a.tenantId);
    const row = await db.one<{ hash: string }>(`SELECT hash FROM audit_events WHERE tenant_id = $1 AND seq = $2`, [a.tenantId, body.seq]);
    const matches = !!row && row.hash === body.hash;
    const ok = chain.ok && matches;
    await audit.record({ ...auditBase(req), action: 'audit.anchor_verified', result: ok ? 'success' : 'failure', details: { seq: body.seq, chainOk: chain.ok, anchorMatches: matches } });
    return {
      ok, chainOk: chain.ok, anchorMatches: matches, checked: chain.checked,
      message: ok ? 'The audit log is intact and matches the external anchor.'
        : !row ? 'No event exists at that sequence number. The log may have been truncated or rewritten.'
        : !matches ? 'The event at that sequence number has a different hash. The log was rewritten after this anchor was taken.'
        : `The hash chain is broken at event ${chain.brokenAt}.`,
    };
  });
}
