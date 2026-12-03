import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { safeEqual } from '../lib/crypto.ts';
import { isInternalSource } from '../lib/ssrf.ts';
import { buildOpenApi, auditBase, requirePerm, route, can, likeParam, safeName, safeText } from '../lib/http.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { superAdminHasSso } from '../services/federation.ts';
import { getSettings } from '../services/tenant.ts';
import { canonical } from '../lib/audit.ts';
import { asSystem, dbScope } from '../db/scope.ts';
import { aliasFromHost, envNumber } from '../config.ts';
import { recomputeAllPostures } from '../services/posture.ts';
import { updateStatus } from '../services/updates.ts';
import { backupStatus, updateBackupMetrics } from '../services/backups.ts';

/** Sessions, audit, risk signals, settings, overview dashboard, health/metrics/docs. */
export default async function opsRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;

  // ---- Health -----------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/healthz', summary: 'Liveness probe', tag: 'Health', auth: 'none' }, async () => ({ status: 'ok' }));
  route(app, { method: 'GET', url: '/readyz', summary: 'Readiness probe (database reachable, schema migrated)', tag: 'Health', auth: 'none' }, async (_req, reply) => {
    try {
      await db.ping();
      const m = await db.one<{ n: number }>('SELECT count(*)::int AS n FROM schema_migrations');
      return { status: 'ready', database: db.driver, migrations: m?.n ?? 0 };
    } catch {
      return reply.status(503).send({ status: 'not_ready' });
    }
  });
  route(app, { method: 'GET', url: '/metrics', summary: 'Prometheus metrics (bearer DNB_METRICS_TOKEN, or private-network sources only)', tag: 'Health', auth: 'none' }, async (req, reply) => {
    // Metrics reveal routes, denial reasons and volumes. Require the scrape token when configured;
    // otherwise only answer private/loopback sources (in-cluster Prometheus), never the internet.
    const token = process.env.DNB_METRICS_TOKEN;
    const auth = req.headers.authorization ?? '';
    // Without a token: only direct in-cluster scrapes. Anything relayed by a proxy (X-Forwarded-For) is
    // refused even if TRUST_PROXY is misconfigured and req.ip is the ingress's private address.
    const allowed = token ? safeEqual(auth, `Bearer ${token}`) : (req.headers['x-forwarded-for'] === undefined && isInternalSource(req.ip));
    if (!allowed) return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
    // Database reachability at scrape time, bounded so a hung database can't hang the scrape: the
    // DNBDatabaseDown alert and the outage runbook rely on it (the process itself still answers).
    let timer: NodeJS.Timeout | undefined;
    const up = await Promise.race([db.ping().then(() => 1, () => 0), new Promise<number>((r) => { timer = setTimeout(() => r(0), 3000); })]);
    clearTimeout(timer);
    metrics.databaseUp.set(up);
    if (up) await updateBackupMetrics(db, metrics, config.backupMaxAgeHours).catch((e) => req.log.warn({ err: e }, 'backup status unavailable'));
    reply.type(metrics.registry.contentType);
    return metrics.registry.metrics();
  });
  // On-demand TLS (single-server install: Caddy obtains each certificate the first time a hostname is
  // visited). Caddy asks here first, so strangers can't make it request certificates for arbitrary names:
  // only the console host and <alias>.<DNB_APPS_DOMAIN> of an existing app are approved. Answered only to
  // direct private-network callers (the proxy itself), never through the proxy.
  route(app, { method: 'GET', url: '/tls/ask', summary: 'On-demand TLS: may a certificate be issued for this hostname? (reverse proxy only)', tag: 'Health', auth: 'none', query: z.object({ domain: z.string().max(253) }) }, async (req, reply, { query }) => {
    if (req.headers['x-forwarded-for'] !== undefined || !isInternalSource(req.ip)) return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
    const host = query.domain.toLowerCase().replace(/\.$/, '');
    const consoleHosts = new Set([new URL(config.publicUrl).hostname.toLowerCase(), new URL(config.webOrigin).hostname.toLowerCase()]);
    let ok = consoleHosts.has(host);
    const alias = aliasFromHost(config, host);
    if (!ok && alias) ok = !!(await asSystem(() => db.one(`SELECT 1 FROM applications WHERE lower(public_alias) = $1 AND app_type = 'web' AND deleted_at IS NULL AND status <> 'decommissioned'`, [alias])));
    return reply.status(ok ? 200 : 403).send({ ok });
  });
  route(app, { method: 'GET', url: '/api/openapi.json', summary: 'OpenAPI 3 document', tag: 'Health', auth: 'none' }, async () => buildOpenApi(config.publicUrl));
  route(app, { method: 'GET', url: '/api/docs', summary: 'Interactive API documentation', tag: 'Health', auth: 'none' }, async (_req, reply) => {
    // CDN assets are pinned with SRI; the one inline script is allowed by a per-response nonce (no 'unsafe-inline').
    const nonce = randomBytes(16).toString('base64');
    reply.type('text/html').header('content-security-policy', `default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'nonce-${nonce}'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data: https://cdn.jsdelivr.net; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`);
    return `<!doctype html><html><head><meta charset="utf-8"><title>Do Not Believe Platform API</title><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui.css" integrity="sha384-wxLW6kwyHktdDGr6Pv1zgm/VGJh99lfUbzSn6HNHBENZlCN7W602k9VkGdxuFvPn" crossorigin="anonymous"></head><body><div id="ui"></div>
<script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui-bundle.js" integrity="sha384-wmyclcVGX/WhUkdkATwhaK1X1JtiNrr2EoYJ+diV3vj4v6OC5yCeSu+yW13SYJep" crossorigin="anonymous"></script>
<script nonce="${nonce}">SwaggerUIBundle({ url: '/api/openapi.json', dom_id: '#ui', withCredentials: true });</script></body></html>`;
  });

  // ---- Access sessions (admin) ------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/sessions', summary: 'Application access sessions', tag: 'Sessions', permission: 'sessions:read', query: z.object({ active: z.enum(['true', 'false']).optional(), userId: z.string().max(64).optional(), appId: z.string().max(64).optional() }) }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'sessions:read');
    return {
      items: await db.query(
        `SELECT s.id, s.outcome, s.created_at, s.last_activity_at, s.expires_at, s.terminated_at, s.terminated_by, s.termination_reason, s.source_ip, s.obligations,
                u.id AS user_id, u.email AS user_email, ap.id AS app_id, ap.name AS app_name, ap.sensitivity, d.name AS device_name, d.posture_status
           FROM access_sessions s JOIN users u ON u.id = s.user_id JOIN applications ap ON ap.id = s.application_id LEFT JOIN devices d ON d.id = s.device_id
          WHERE s.tenant_id = $1 AND ($2::text IS NULL OR ($2 = 'true') = (s.terminated_at IS NULL AND s.expires_at > now()))
            AND ($3::text IS NULL OR s.user_id = $3) AND ($4::text IS NULL OR s.application_id = $4)
          ORDER BY s.created_at DESC LIMIT 200`, [a.tenantId, query.active ?? null, query.userId ?? null, query.appId ?? null]),
    };
  });
  route(app, { method: 'POST', url: '/api/sessions/:id/terminate', summary: 'Terminate an access session immediately', tag: 'Sessions', permission: 'sessions:write', body: z.object({ reason: z.string().max(200).default('terminated by admin') }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'sessions:write');
    const s = await db.one<{ app: string; email: string }>(
      `UPDATE access_sessions s SET terminated_at = now(), terminated_by = $3, termination_reason = $4 FROM applications ap, users u
        WHERE s.tenant_id = $1 AND s.id = $2 AND s.terminated_at IS NULL AND ap.id = s.application_id AND u.id = s.user_id RETURNING ap.name AS app, u.email`,
      [a.tenantId, req.params.id, a.userId, body.reason]);
    if (!s) throw notFound('Active session');
    await audit.record({ ...auditBase(req), action: 'session.terminated', result: 'success', target: { type: 'access_session', id: req.params.id, label: `${s.email} → ${s.app}` }, reason: body.reason });
    return { ok: true };
  });

  // ---- Audit log --------------------------------------------------------------------------------
  const auditQuery = z.object({
    action: z.string().max(60).optional(), result: z.enum(['success', 'failure', 'denied', 'info']).optional(), actorId: z.string().max(64).optional(),
    targetId: z.string().max(64).optional(), q: z.string().max(100).optional(), from: z.string().datetime().optional(), to: z.string().datetime().optional(),
    before: z.coerce.number().int().optional(), limit: z.coerce.number().int().min(1).max(500).default(100),
  });
  const auditScope = async (tenantId: string, userId: string, full: boolean) => full ? null
    : (await db.query<{ id: string }>(`SELECT id FROM applications WHERE tenant_id = $1 AND owner_user_id = $2`, [tenantId, userId])).map((r) => r.id);

  route(app, { method: 'GET', url: '/api/audit', summary: 'Search audit events (newest first, cursor = seq)', tag: 'Audit', permission: 'audit:read', query: auditQuery }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'audit:read', 'audit:read:owned');
    const owned = await auditScope(a.tenantId, a.userId, can(a, 'audit:read'));
    const rows = await db.query<{ seq: string }>(
      `SELECT seq, id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label, result, source_ip, device_id, request_id, reason, details, risk_context, hash
         FROM audit_events
        WHERE tenant_id = $1 AND ($2::text IS NULL OR action LIKE $2) AND ($3::text IS NULL OR result = $3) AND ($4::text IS NULL OR actor_id = $4)
          AND ($5::text IS NULL OR target_id = $5) AND ($6::text IS NULL OR lower(coalesce(actor_label,'') || ' ' || coalesce(target_label,'') || ' ' || action || ' ' || coalesce(reason,'') || ' ' || coalesce(request_id,'')) LIKE $6)
          AND ($7::timestamptz IS NULL OR occurred_at >= $7) AND ($8::timestamptz IS NULL OR occurred_at <= $8) AND ($9::bigint IS NULL OR seq < $9)
          AND ($10::text[] IS NULL OR target_id = ANY($10))
        ORDER BY seq DESC LIMIT $11`,
      [a.tenantId, query.action ? `${query.action.replace(/[\\%_]/g, '\\$&')}%` : null, query.result ?? null, query.actorId ?? null, query.targetId ?? null,
       likeParam(query.q), query.from ?? null, query.to ?? null, query.before ?? null, owned, query.limit]);
    const last = rows.at(-1);
    return { items: rows, nextCursor: rows.length === query.limit && last ? Number(last.seq) : null };
  });
  route(app, { method: 'GET', url: '/api/audit/verify', summary: 'Verify the audit hash chain (tamper evidence)', tag: 'Audit', permission: 'audit:read' }, async (req) => {
    const a = requirePerm(req, 'audit:read');
    return audit.verify(a.tenantId);
  });
  route(app, { method: 'GET', url: '/api/audit/export', summary: 'Export audit events as NDJSON (for SIEM ingestion)', tag: 'Audit', permission: 'audit:read', query: z.object({ from: z.string().datetime().optional() }) }, async (req, reply, { query }) => {
    const a = requirePerm(req, 'audit:read');
    await audit.record({ ...auditBase(req), action: 'audit.exported', result: 'success', details: { from: query.from } });
    // The WHOLE history, streamed in seq-ordered batches: constant memory, and never silently truncated
    // (the old fixed LIMIT dropped the newest events of large tenants without any indication).
    const batch = envNumber('DNB_AUDIT_EXPORT_BATCH', 5000, { min: 1 });
    const tenantId = a.tenantId; const from = query.from ?? null;
    async function* lines() {
      let after = '0';
      for (;;) {
        const rows = await db.query<{ seq: string }>(`SELECT * FROM audit_events WHERE tenant_id = $1 AND ($2::timestamptz IS NULL OR occurred_at >= $2) AND seq > $3 ORDER BY seq ASC LIMIT $4`, [tenantId, from, after, batch]);
        for (const r of rows) yield JSON.stringify(r) + '\n';
        if (rows.length < batch) return;
        after = String(rows.at(-1)!.seq);
      }
    }
    reply.type('application/x-ndjson').header('content-disposition', `attachment; filename="audit-${new Date().toISOString().slice(0, 10)}.ndjson"`);
    return reply.send(Readable.from(lines()));
  });

  // ---- Risk signals -----------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/risk-signals', summary: 'Risk signals', tag: 'Risk', permission: 'risk:read', query: z.object({ status: z.enum(['open', 'resolved']).optional() }) }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'risk:read');
    return { items: await db.query(`SELECT r.*, u.email AS user_email, d.name AS device_name FROM risk_signals r LEFT JOIN users u ON u.id = r.user_id LEFT JOIN devices d ON d.id = r.device_id WHERE r.tenant_id = $1 AND ($2::text IS NULL OR r.status = $2) ORDER BY r.created_at DESC LIMIT 200`, [a.tenantId, query.status ?? null]) };
  });
  route(app, {
    method: 'POST', url: '/api/risk-signals', summary: 'Raise a risk signal (manual or from an integration)', tag: 'Risk', permission: 'risk:write',
    body: z.object({ userId: z.string().max(64).optional(), deviceId: z.string().max(64).optional(), kind: z.string().regex(/^[a-z_]{2,40}$/), severity: z.enum(['low', 'medium', 'high', 'critical']), description: safeText(500).refine((v) => v.trim().length > 0, 'Required'), source: safeName(60).default('manual') })
      .refine((b) => b.userId || b.deviceId, 'A user or device is required'),
  }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'risk:write');
    if (body.userId && !await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2`, [a.tenantId, body.userId])) throw notFound('User');
    if (body.deviceId && !await db.one(`SELECT 1 FROM devices WHERE tenant_id = $1 AND id = $2`, [a.tenantId, body.deviceId])) throw notFound('Device');
    const id = newId('risk');
    await db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [id, a.tenantId, body.userId ?? null, body.deviceId ?? null, body.kind, body.severity, body.description, body.source]);
    await audit.record({ ...auditBase(req), action: 'risk.raised', result: 'info', target: { type: body.userId ? 'user' : 'device', id: body.userId ?? body.deviceId }, reason: body.description, riskContext: { severity: body.severity, kind: body.kind } });
    reply.status(201);
    return { id };
  });
  route(app, { method: 'POST', url: '/api/risk-signals/:id/resolve', summary: 'Resolve a risk signal', tag: 'Risk', permission: 'risk:write', body: z.object({ note: z.string().max(300).default('') }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'risk:write');
    const r = await db.one<{ kind: string; user_id: string | null }>(`UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $3 WHERE tenant_id = $1 AND id = $2 AND status = 'open' RETURNING kind, user_id`, [a.tenantId, req.params.id, a.userId]);
    if (!r) throw notFound('Open risk signal');
    await audit.record({ ...auditBase(req), action: 'risk.resolved', result: 'success', target: { type: 'risk_signal', id: req.params.id, label: r.kind }, reason: body.note || undefined });
    return { ok: true };
  });

  // ---- Settings ---------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/settings', summary: 'Tenant settings (guardrails, posture profile, sign-in)', tag: 'Settings', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const t = await db.one<{ name: string; slug: string }>(`SELECT name, slug FROM tenants WHERE id = $1`, [a.tenantId]);
    return { tenant: t, settings: await getSettings(db, a.tenantId), mtlsConfigured: !!config.clientCertHeader, session: { ttlMinutes: config.sessionTtlMinutes, idleMinutes: config.sessionIdleMinutes, accessSessionMinutes: config.accessSessionMinutes } };
  });
  route(app, {
    method: 'PATCH', url: '/api/settings', summary: 'Update tenant settings (super admin)', tag: 'Settings', permission: 'settings:write',
    body: z.object({
      enforceGuardrails: z.boolean().optional(), supportContact: z.string().max(120).optional(), localLoginEnabled: z.boolean().optional(),
      posture: z.object({ requireManaged: z.boolean(), requireDiskEncryption: z.boolean(), requireEdr: z.boolean(), requireFirewall: z.boolean(), requireDeviceCertificate: z.boolean(), requireBrowserCertificate: z.boolean().optional(), maxCheckinAgeMinutes: z.number().int().min(5).max(60 * 24 * 30), minOsVersions: z.record(z.string(), z.string().regex(/^[0-9][0-9.]{0,20}$/)) }).partial().optional(),
    }).strict(),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'settings:write');
    const before = await getSettings(db, a.tenantId);
    if (body.localLoginEnabled === false) {
      const idp = await db.one(`SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND enabled AND deleted_at IS NULL`, [a.tenantId]);
      if (!idp) throw new AppError('VALIDATION_FAILED', 'Enable and test an identity provider before disabling password sign-in, or you will lock everyone out.');
      if (before.localLoginEnabled && !await superAdminHasSso(db, a.tenantId)) {
        throw new AppError('VALIDATION_FAILED', 'No super admin can sign in with single sign-on yet, so turning off passwords would lock you out. Link your account first: Security → Single sign-on.', { fields: [{ path: 'localLoginEnabled', message: 'Link a super admin to single sign-on first' }] });
      }
    }
    if (body.posture?.requireBrowserCertificate && !config.clientCertHeader) {
      throw new AppError('VALIDATION_FAILED', 'Browser certificates need mutual TLS at your ingress (set DNB_CLIENT_CERT_HEADER). Without it every app request would be refused.', { fields: [{ path: 'posture.requireBrowserCertificate', message: 'Ingress mTLS not configured' }] });
    }
    const next = { ...before, ...body, posture: { ...before.posture, ...(body.posture ?? {}) } };
    // MERGE into the stored settings: other keys live there too (e.g. the agent kill switch, which a
    // replace would silently lift).
    await db.query(`UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || $2::jsonb, updated_at = now() WHERE id = $1`, [a.tenantId, JSON.stringify({ enforceGuardrails: next.enforceGuardrails, supportContact: next.supportContact, localLoginEnabled: next.localLoginEnabled, posture: next.posture })]);
    await audit.record({ ...auditBase(req), action: 'admin.setting_changed', result: 'success', target: { type: 'tenant', id: a.tenantId }, details: { changes: body, before: { enforceGuardrails: before.enforceGuardrails, localLoginEnabled: before.localLoginEnabled, posture: before.posture } } });
    // Stored posture is refreshed only when the PROFILE actually changed, and in the background: access
    // decisions already evaluate posture live against the current profile, so nothing waits on this,
    // and a tenant with many devices doesn't hold the request (or time it out) while it runs.
    let devicesRechecked = 0;
    if (body.posture && canonical(next.posture) !== canonical(before.posture)) {
      devicesRechecked = (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL`, [a.tenantId]))?.n ?? 0;
      const tenantId = a.tenantId; const log = req.log;
      setImmediate(() => void dbScope.run({ system: true }, () => recomputeAllPostures(db, audit, metrics, tenantId, req.id))
        .catch((e) => log.warn({ err: (e as Error).message }, 'background posture re-check failed')));
    }
    return { ok: true, devicesRechecked };
  });

  // ---- Overview dashboard -----------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/overview', summary: 'Admin dashboard summary', tag: 'Overview', permission: 'apps:read' }, async (req) => {
    const a = requirePerm(req, 'apps:read');
    const one = async (sql: string) => (await db.one<{ n: number }>(sql, [a.tenantId]))?.n ?? 0;
    const [users, apps, published, policies, activeSessions, openRisks] = await Promise.all([
      one(`SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person' AND status = 'active'`),
      one(`SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`),
      one(`SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'published'`),
      one(`SELECT count(*)::int AS n FROM policies WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'active' AND enabled`),
      one(`SELECT count(*)::int AS n FROM access_sessions WHERE tenant_id = $1 AND terminated_at IS NULL AND expires_at > now()`),
      one(`SELECT count(*)::int AS n FROM risk_signals WHERE tenant_id = $1 AND status = 'open'`),
    ]);
    const connectors = await db.query<{ status: string; n: number }>(`SELECT status, count(*)::int AS n FROM connectors WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY status`, [a.tenantId]);
    const devices = await db.query<{ posture_status: string; n: number }>(`SELECT posture_status, count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY posture_status`, [a.tenantId]);
    const decisions = await db.query<{ hour: string; allowed: number; denied: number }>(
      `SELECT date_trunc('hour', occurred_at) AS hour, count(*) FILTER (WHERE action = 'access.allowed')::int AS allowed, count(*) FILTER (WHERE action IN ('access.denied','access.challenge'))::int AS denied
         FROM audit_events WHERE tenant_id = $1 AND occurred_at > now() - interval '24 hours' AND action LIKE 'access.%' GROUP BY 1 ORDER BY 1`, [a.tenantId]);
    // Application owners: only events about their own apps, exactly as in their audit view.
    const owned = await auditScope(a.tenantId, a.userId, can(a, 'audit:read'));
    const topDenials = await db.query(
      `SELECT details->>'code' AS code, count(*)::int AS n FROM audit_events WHERE tenant_id = $1 AND action IN ('access.denied','access.challenge') AND occurred_at > now() - interval '7 days' AND ($2::text[] IS NULL OR target_id = ANY($2)) GROUP BY 1 ORDER BY 2 DESC LIMIT 5`, [a.tenantId, owned]);
    const recent = await db.query(`SELECT id, occurred_at, action, actor_label, target_label, result, reason FROM audit_events WHERE tenant_id = $1 AND ($2::text[] IS NULL OR target_id = ANY($2)) ORDER BY seq DESC LIMIT 8`, [a.tenantId, owned]);
    const unhealthyApps = await db.query(
      `SELECT ap.id, ap.name FROM applications ap WHERE ap.tenant_id = $1 AND ap.status = 'published' AND ap.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM connectors c WHERE c.connector_group_id = ap.connector_group_id AND c.status = 'healthy' AND c.deleted_at IS NULL)`, [a.tenantId]);
    return {
      counts: { users, apps, published, policies, activeSessions, openRisks },
      connectors: Object.fromEntries(connectors.map((c) => [c.status, c.n])),
      devices: Object.fromEntries(devices.map((d) => [d.posture_status, d.n])),
      decisions, topDenials, recent, unhealthyApps,
      // Installation-wide, so only for super admins (in a self-hosted install: the operators).
      backup: a.roles.includes('super_admin') ? await backupStatus(db, config.backupMaxAgeHours) : null,
      updates: a.roles.includes('super_admin') ? await updateStatus(db, config) : null,
    };
  });
}
