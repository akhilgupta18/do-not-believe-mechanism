import type { FastifyInstance, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { z } from 'zod';
import { createHmac, randomBytes } from 'node:crypto';
import type { Db } from '../db/index.ts';
import { newId, safeEqual } from '../lib/crypto.ts';
import { notFound } from '../lib/errors.ts';
import { auditBase, hasForbiddenControlChars, requirePerm, route, safeName } from '../lib/http.ts';
import { recomputePosture } from '../services/posture.ts';

/**
 * MDM / EDR signal integrations.
 *
 * Each integration gets a webhook URL and an HMAC secret. Senders POST JSON to
 *   /hooks/v1/signals/<integrationId>
 * with  X-DNB-Timestamp: <unix seconds>  and  X-DNB-Signature: v1=HMAC_SHA256(secret, "<ts>.<raw body>").
 * Requests older than 5 minutes are rejected (replay window).
 *
 * Event types (allowed per integration kind):
 *   device.compliance  (mdm, generic)  { device, managed?, compliant?, diskEncrypted?, osVersion? }
 *   edr.status         (edr, generic)  { device, edrRunning }
 *   edr.alert          (edr, generic)  { device?, user?, severity, title, description? }
 *   user.risk          (generic)       { user, severity, title, description? }
 * `device` matches on { id } or { serialNumber } — the latter only against an admin-bound MDM serial.
 *
 * MDM compliance is the authoritative "managed" attestation (users can never self-assert it), and
 * EDR alerts become risk signals that immediately influence access decisions.
 */

const REPLAY_WINDOW_S = 300;
const KIND_TYPES: Record<string, string[]> = {
  mdm: ['device.compliance'],
  edr: ['edr.status', 'edr.alert'],
  generic: ['device.compliance', 'edr.status', 'edr.alert', 'user.risk'],
};

const deviceRef = z.object({ id: z.string().max(64).optional(), serialNumber: z.string().max(100).optional() });
const severity = z.enum(['low', 'medium', 'high', 'critical']);
const event = z.discriminatedUnion('type', [
  z.object({ type: z.literal('device.compliance'), device: deviceRef, managed: z.boolean().optional(), compliant: z.boolean().optional(), diskEncrypted: z.boolean().optional(),
    // Same format as agent check-ins: "macOS 14.5 (23F79)" would parse as 0 and block the device.
    osVersion: z.string().trim().regex(/^[0-9][0-9A-Za-z.\-]{0,30}$/, 'Use a version like 14.5 or 10.0.22631').optional() }),
  z.object({ type: z.literal('edr.status'), device: deviceRef, edrRunning: z.boolean() }),
  z.object({ type: z.literal('edr.alert'), device: deviceRef.optional(), user: z.object({ email: z.string().email() }).optional(), severity, title: z.string().min(1).max(200), description: z.string().max(1000).optional() }),
  z.object({ type: z.literal('user.risk'), user: z.object({ email: z.string().email() }), severity, title: z.string().min(1).max(200), description: z.string().max(1000).optional() }),
]);
const payload = z.object({ events: z.array(z.unknown()).min(1).max(100) });

/**
 * Match MDM/EDR events to devices ONLY on identifiers the agent cannot forge: our device id (an MDM can
 * be given it through the agent's managed configuration) or an admin-bound `mdm_serial`. Serial numbers
 * and hostnames reported by the device agent itself are never trusted for this (a personal laptop could
 * claim a corporate laptop's serial and inherit its "managed + compliant" verdict).
 */
async function findDevice(db: Db, tenantId: string, ref: z.infer<typeof deviceRef>) {
  const cols = 'd.id, d.user_id, d.name';
  if (ref.id) return db.one<{ id: string; user_id: string; name: string }>(`SELECT ${cols} FROM devices d WHERE d.tenant_id = $1 AND d.id = $2 AND d.deleted_at IS NULL`, [tenantId, ref.id]);
  if (ref.serialNumber) return db.one<{ id: string; user_id: string; name: string }>(`SELECT ${cols} FROM devices d WHERE d.tenant_id = $1 AND lower(d.mdm_serial) = lower($2) AND d.deleted_at IS NULL`, [tenantId, ref.serialNumber]);
  return undefined;
}

export default async function integrationRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;
  const hookUrl = (id: string) => `${config.publicUrl.replace(/\/$/, '')}/hooks/v1/signals/${id}`;

  // ---- Admin ----------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/integrations', summary: 'MDM / EDR signal integrations', tag: 'Devices', permission: 'devices:read' }, async (req) => {
    const a = requirePerm(req, 'devices:read');
    const rows = await db.query<{ id: string }>(`SELECT id, name, kind, enabled, last_event_at, events_total, created_at FROM signal_integrations WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at`, [a.tenantId]);
    return { items: rows.map((r) => ({ ...r, webhookUrl: hookUrl(r.id) })) };
  });
  route(app, { method: 'POST', url: '/api/integrations', summary: 'Create an MDM/EDR integration (secret shown once)', tag: 'Devices', permission: 'devices:write', body: z.object({ name: safeName(80), kind: z.enum(['mdm', 'edr', 'generic']) }) }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'devices:write');
    const id = newId('intg');
    const secret = randomBytes(32).toString('base64url');
    await db.query(`INSERT INTO signal_integrations (id, tenant_id, name, kind, secret_enc) VALUES ($1,$2,$3,$4,$5)`, [id, a.tenantId, body.name, body.kind, await app.deps.keys.encrypt(a.tenantId, 'integration.secret', secret)]);
    await audit.record({ ...auditBase(req), action: 'integration.created', result: 'success', target: { type: 'integration', id, label: body.name }, details: { kind: body.kind } });
    reply.status(201);
    return { id, webhookUrl: hookUrl(id), secret, allowedEvents: KIND_TYPES[body.kind] };
  });
  route(app, { method: 'DELETE', url: '/api/integrations/:id', summary: 'Delete an integration (its webhook stops working)', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const r = await db.one<{ name: string }>(`UPDATE signal_integrations SET deleted_at = now(), enabled = false, secret_enc = '' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Integration');
    await audit.record({ ...auditBase(req), action: 'integration.deleted', result: 'success', target: { type: 'integration', id: req.params.id, label: r.name } });
    return { ok: true };
  });

  // ---- Webhook (server-to-server; outside /api so cookie/CSRF logic never applies) ----------------
  await app.register(async (hooks) => {
    hooks.addContentTypeParser('application/json', { parseAs: 'string', bodyLimit: 512 * 1024 }, (_req, body, done) => done(null, body));
    hooks.post('/hooks/v1/signals/:id', { config: { rateLimit: { max: config.env === 'test' ? 10_000 : 600, timeWindow: '1 minute' } } }, async (req: FastifyRequest<{ Params: { id: string } }>, reply) => {
      const integ = await db.one<{ id: string; tenant_id: string; name: string; kind: string; secret_enc: string; enabled: boolean }>(
        `SELECT id, tenant_id, name, kind, secret_enc, enabled FROM signal_integrations WHERE id = $1 AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [req.params.id]);
      if (integ) scopeToTenant(integ.tenant_id);
      const raw = typeof req.body === 'string' ? req.body : '';
      const ts = String(req.headers['x-dnb-timestamp'] ?? '');
      const sig = String(req.headers['x-dnb-signature'] ?? '');
      const fresh = /^\d{9,11}$/.test(ts) && Math.abs(Date.now() / 1000 - Number(ts)) <= REPLAY_WINDOW_S;
      const valid = !!integ && integ.enabled && fresh && safeEqual(sig, 'v1=' + createHmac('sha256', integ ? await app.deps.keys.decrypt(integ.tenant_id, 'integration.secret', integ.secret_enc) : 'x').update(`${ts}.${raw}`).digest('hex'));
      // Replay protection: each signature is accepted once within the replay window.
      if (valid) {
        await db.query(`DELETE FROM webhook_nonces WHERE seen_at < now() - interval '10 minutes'`);
        const first = await db.query(`INSERT INTO webhook_nonces (signature_hash) VALUES ($1) ON CONFLICT DO NOTHING RETURNING signature_hash`, [createHmac('sha256', 'dnb-nonce').update(`${integ!.id}.${sig}`).digest('hex')]);
        if (!first.length) {
          await audit.record({ tenantId: integ!.tenant_id, actor: { type: 'system', id: integ!.id, label: `Integration: ${integ!.name}` }, action: 'integration.rejected', result: 'denied', sourceIp: req.clientIp, requestId: req.id, reason: 'replayed request' });
          return reply.status(409).send({ error: { code: 'CONFLICT', message: 'This signed request was already processed (replay).', requestId: req.id } });
        }
      }
      if (!valid) {
        if (integ) await audit.record({ tenantId: integ.tenant_id, actor: { type: 'system', id: integ.id, label: `Integration: ${integ.name}` }, action: 'integration.rejected', result: 'denied', sourceIp: req.clientIp, requestId: req.id, reason: !integ.enabled ? 'integration disabled' : !fresh ? 'timestamp outside the 5-minute window' : 'bad signature' });
        return reply.status(401).send({ error: { code: 'UNAUTHENTICATED', message: 'Invalid or expired signature.', requestId: req.id } });
      }
      let body: z.infer<typeof payload>;
      try { body = payload.parse(JSON.parse(raw)); } catch { return reply.status(400).send({ error: { code: 'VALIDATION_FAILED', message: 'Body must be {"events":[...]} with 1–100 events.', requestId: req.id } }); }
      const actor = { type: 'system' as const, id: integ!.id, label: `Integration: ${integ!.name}` };
      const results: { index: number; status: 'applied' | 'unmatched' | 'invalid' | 'not_allowed'; deviceId?: string; message?: string }[] = [];
      const touched = new Set<string>();
      for (const [index, rawEv] of body.events.entries()) {
        // This body is parsed here (the signature covers the raw bytes), so the global input hygiene didn't see it.
        if (hasForbiddenControlChars(rawEv)) { results.push({ index, status: 'invalid', message: 'Control characters are not allowed.' }); continue; }
        const parsed = event.safeParse(rawEv);
        if (!parsed.success) { results.push({ index, status: 'invalid', message: parsed.error.issues[0]?.message }); continue; }
        const ev = parsed.data;
        if (!KIND_TYPES[integ!.kind]!.includes(ev.type)) { results.push({ index, status: 'not_allowed', message: `A ${integ!.kind} integration cannot send ${ev.type}` }); continue; }
        const tenantId = integ!.tenant_id;
        if (ev.type === 'device.compliance' || ev.type === 'edr.status') {
          const d = await findDevice(db, tenantId, ev.device);
          if (!d) { results.push({ index, status: 'unmatched' }); continue; }
          if (ev.type === 'device.compliance') {
            // Vendor attestation is stored apart from what the agent reports; effective = agent AND vendor.
            await db.query(`UPDATE devices SET managed = COALESCE($2, managed), mdm_compliant = COALESCE($3, mdm_compliant), os_version = COALESCE($5, os_version),
                              vendor_disk_encrypted = COALESCE($4, vendor_disk_encrypted),
                              disk_encrypted = CASE WHEN $4::boolean IS NULL THEN disk_encrypted ELSE $4::boolean AND COALESCE(agent_disk_encrypted, true) END,
                              mdm_source = $6, mdm_updated_at = now(), updated_at = now() WHERE id = $1`, [d.id, ev.managed ?? null, ev.compliant ?? null, ev.diskEncrypted ?? null, ev.osVersion ?? null, integ!.name]);
            await audit.record({ tenantId, actor, action: 'device.mdm_attested', result: ev.compliant === false ? 'failure' : 'info', target: { type: 'device', id: d.id, label: d.name }, deviceId: d.id, requestId: req.id, details: { managed: ev.managed, compliant: ev.compliant, diskEncrypted: ev.diskEncrypted, osVersion: ev.osVersion } });
          } else {
            await db.query(`UPDATE devices SET vendor_edr_running = $2, edr_running = $2 AND COALESCE(agent_edr_running, true), updated_at = now() WHERE id = $1`, [d.id, ev.edrRunning]);
            await audit.record({ tenantId, actor, action: 'device.edr_status', result: ev.edrRunning ? 'info' : 'failure', target: { type: 'device', id: d.id, label: d.name }, deviceId: d.id, requestId: req.id, details: { edrRunning: ev.edrRunning } });
          }
          touched.add(d.id);
          results.push({ index, status: 'applied', deviceId: d.id });
        } else {
          const d = ev.type === 'edr.alert' && ev.device ? await findDevice(db, tenantId, ev.device) : undefined;
          const user = ev.user ? await db.one<{ id: string }>(`SELECT id FROM users WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL`, [tenantId, ev.user.email]) : undefined;
          const userId = user?.id ?? d?.user_id;
          if (!userId && !d) { results.push({ index, status: 'unmatched' }); continue; }
          const riskId = newId('risk');
          await db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
            [riskId, tenantId, userId ?? null, d?.id ?? null, ev.type === 'edr.alert' ? 'edr_alert' : 'idp_risk', ev.severity, `${ev.title}${ev.description ? ` — ${ev.description}` : ''}`.slice(0, 500), integ!.name]);
          await audit.record({ tenantId, actor, action: 'risk.raised', result: 'info', target: { type: userId ? 'user' : 'device', id: userId ?? d?.id }, deviceId: d?.id, requestId: req.id, reason: ev.title, riskContext: { severity: ev.severity, kind: ev.type } });
          results.push({ index, status: 'applied', deviceId: d?.id });
        }
      }
      for (const id of touched) await recomputePosture(db, audit, metrics, integ!.tenant_id, id, req.id);
      await db.query(`UPDATE signal_integrations SET last_event_at = now(), events_total = events_total + $2 WHERE id = $1`, [integ!.id, results.filter((r) => r.status === 'applied').length]);
      return { accepted: results.filter((r) => r.status === 'applied').length, results };
    });
  });
}

