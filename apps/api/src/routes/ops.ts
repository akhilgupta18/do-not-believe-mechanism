import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { safeEqual } from '../lib/crypto.ts';
import { isInternalSource } from '../lib/ssrf.ts';
import {
  buildOpenApi,
  auditBase,
  requirePerm,
  route,
  can,
  likeParam,
  safeName,
  safeText,
  denyInEmergencySession,
  type AuthContext,
} from '../lib/http.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { superAdminHasSso } from '../services/federation.ts';
import { countryStatus } from '../services/countryFile.ts';
import { getSettings, seesInstallation, type TenantSettings } from '../services/tenant.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { changeLines, secondAdmin } from '../services/secondAdmin.ts';
import { usableSuperAdmins } from '../services/superAdmins.ts';
import { canonical, INSTALLATION } from '../lib/audit.ts';
import { asSystem, dbScope } from '../db/scope.ts';
import { aliasFromHost, envNumber } from '../config.ts';
import { recomputeAllPostures } from '../services/posture.ts';
import { compareVersions, DEEPER_CHECKS, DEEPER_OS, loosenedChecks, SOFTWARE_NAME } from '@dnb/policy';
import { updateStatus } from '../services/updates.ts';
import { backupStatus, updateBackupMetrics } from '../services/backups.ts';

const level = z.enum(['off', 'warn', 'block']);
/** Who people contact: a name, an address or a phone number. It goes into emails from the organization's own server,
 *  where mail programs turn web addresses into links: so none (a phishing channel), and no line breaks. */
const EMAIL_IN_TEXT = /[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,10}/g;
/** A domain name anywhere (mail programs link a bare "evil.example" too), except inside an email address. */
const looksLikeWebAddress = (v: string) =>
  /:\/\/|\bwww\./i.test(v) || /[\p{L}\p{N}-]\.\p{L}{2,}/iu.test(v.replace(EMAIL_IN_TEXT, ' '));
const SUPPORT_CONTACT = z
  .string()
  .trim()
  .max(120)
  .regex(/^[^\u0000-\u001f\u007f\u2028\u2029]*$/, 'No line breaks')
  .refine((v) => !looksLikeWebAddress(v), 'Write a name, an email address or a phone number, not a web address');
const names = z
  .array(
    z
      .string()
      .regex(
        SOFTWARE_NAME,
        'Use a package or program name with at least 3 letters or digits; * stands for any characters',
      ),
  )
  .max(50);
const graceDays = z.number().int().min(0).max(90);
/** Deeper device checks (packages/policy/src/deeper.ts). `since` is the server's: never accepted from a client. */
const deeperSchema = z
  .object({
    os: z.array(z.enum(DEEPER_OS)).max(3),
    securityUpdates: z.object({ level, graceDays }),
    restart: z.object({ level, graceDays }),
    screenLock: z.object({ level, maxMinutes: z.number().int().min(1).max(240) }),
    localAdmins: z.object({ level, allowed: z.array(safeName(64)).max(100) }),
    appProtection: z.object({ level }),
    secureBoot: z.object({ level }),
    requiredSoftware: z.object({ level, names }),
    forbiddenSoftware: z.object({ level, names }),
    knownBadFiles: z.object({ level }),
    startupEntries: z.object({ level: z.enum(['off', 'warn']) }),
  })
  .partial();
const sameSoftware = (d: {
  requiredSoftware: { level: string; names: string[] };
  forbiddenSoftware: { level: string; names: string[] };
}) =>
  d.requiredSoftware.level !== 'off' &&
  d.forbiddenSoftware.level !== 'off' &&
  d.requiredSoftware.names.some((n) => d.forbiddenSoftware.names.some((f) => f.toLowerCase() === n.toLowerCase()));

/** Sessions, audit, risk signals, settings, overview dashboard, health/metrics/docs. */
/** Headers that show a request came through a proxy: such a request is never an in-cluster scrape. */
export const RELAY_HEADERS = [
  'x-forwarded-for',
  'forwarded',
  'via',
  'x-real-ip',
  'x-forwarded-host',
  'x-forwarded-proto',
] as const;

async function within<T>(ms: number, p: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_r, no) => {
        timer = setTimeout(() => no(new Error('took too long')), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    p.catch(() => undefined);
  }
}

const LOOSENED: Record<string, string> = {
  requestLog: 'the log of requests to apps',
  requestLogDays: 'how long requests to apps are kept',
  readAudit: 'the log of who opens pages about people',
  unusualActivity: 'noticing unusual activity',
  fourEyes: 'a second administrator for risky changes',
  enforceGuardrails: 'minimum requirements per sensitivity',
  localLoginEnabled: 'sign-in with passwords is on again',
  recoveryCooloffHours: 'waiting time after a reset',
  maxCheckinAgeMinutes: 'how recent a device report must be',
  requireManaged: 'managed computers',
  requireDiskEncryption: 'disk encryption',
  requireEdr: 'endpoint protection',
  requireFirewall: 'firewall',
  requireDeviceCertificate: 'device certificate',
  requireBrowserCertificate: 'device certificate in the browser',
  minOsVersions: 'minimum system versions',
  os: 'which computers the device checks apply to',
  securityUpdates: 'device check: security updates',
  restart: 'device check: pending restart',
  screenLock: 'device check: screen lock',
  localAdmins: 'device check: administrator accounts',
  appProtection: 'device check: application protection',
  secureBoot: 'device check: Secure Boot',
  requiredSoftware: 'device check: required software',
  forbiddenSoftware: 'device check: forbidden software',
  knownBadFiles: 'device check: known-bad files',
  startupEntries: 'device check: new startup entries',
};
/** Which protections would this change weaken? */
function loosens(
  before: TenantSettings,
  next: {
    requestLog?: boolean;
    requestLogDays?: number;
    readAudit?: boolean;
    unusualActivity?: boolean;
    fourEyes?: boolean;
    enforceGuardrails?: boolean;
    localLoginEnabled?: boolean;
    recoveryCooloffHours?: number;
    posture?: Record<string, unknown>;
  },
): string[] {
  const out: string[] = [];
  const was = before.posture as unknown as Record<string, unknown>;
  if (next.unusualActivity === false && before.unusualActivity) out.push('unusualActivity');
  if (next.fourEyes === false && before.fourEyes) out.push('fourEyes');
  if (next.requestLog === false && before.requestLog) out.push('requestLog');
  // Also while the log is off: its earlier lines are still there.
  if (next.requestLogDays !== undefined && next.requestLogDays < before.requestLogDays) out.push('requestLogDays');
  if (next.readAudit === false && before.readAudit) out.push('readAudit');
  if (next.enforceGuardrails === false && before.enforceGuardrails) out.push('enforceGuardrails');
  if (next.localLoginEnabled && !before.localLoginEnabled) out.push('localLoginEnabled');
  if (next.recoveryCooloffHours !== undefined && next.recoveryCooloffHours < before.recoveryCooloffHours)
    out.push('recoveryCooloffHours');
  for (const [k, v] of Object.entries(next.posture ?? {}))
    if ((v === false && was[k] === true) || (k === 'maxCheckinAgeMinutes' && Number(v) > Number(was[k]))) out.push(k);
  const versions = before.posture.minOsVersions;
  const wanted = (next.posture?.minOsVersions ?? {}) as typeof versions;
  if (
    (Object.keys(wanted) as (keyof typeof versions)[]).some(
      (os) => compareVersions(wanted[os]!, versions[os] ?? '0') < 0,
    )
  )
    out.push('minOsVersions');
  if (next.posture?.deeper)
    out.push(...loosenedChecks(before.posture.deeper, next.posture.deeper as typeof before.posture.deeper));
  return out;
}

/** Every setting the request changes, old and new value: the approver sees all of it, not only what loosens something. */
function settingChanges(before: TenantSettings, body: Record<string, unknown>): string[] {
  const out: string[] = [];
  const walk = (was: Record<string, unknown>, now: Record<string, unknown>, path: string) => {
    for (const [k, v] of Object.entries(now)) {
      const old = was?.[k];
      if (k === 'since' || canonical(old ?? null) === canonical(v ?? null)) continue;
      if (path === '' ? k === 'posture' : k === 'deeper' || k === 'minOsVersions')
        walk(old as Record<string, unknown>, v as Record<string, unknown>, `${path}${k}.`);
      else out.push(...changeLines(LOOSENED[k] ?? `${path}${k}`, old ?? null, v));
    }
  };
  walk(before as unknown as Record<string, unknown>, body, '');
  return out;
}

export default async function opsRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;

  // ---- Health -----------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/healthz', summary: 'Liveness probe', tag: 'Health', auth: 'none' }, async () => ({
    status: 'ok',
  }));
  route(
    app,
    {
      method: 'GET',
      url: '/readyz',
      summary: 'Readiness probe (database reachable, schema present)',
      tag: 'Health',
      auth: 'none',
    },
    async (req, reply) => {
      try {
        // A database that hangs is as far away as one that refuses: say so in time for whoever asks.
        const m = await within(
          5000,
          db.ping().then(() => db.one<{ n: number }>('SELECT count(*)::int AS n FROM schema_migrations')),
        );
        // The database kind and the number of migrations (= the version) only for direct in-cluster callers, not strangers.
        if (RELAY_HEADERS.some((h) => req.headers[h] !== undefined) || !isInternalSource(req.ip))
          return { status: 'ready' };
        return { status: 'ready', database: db.driver, migrations: m?.n ?? 0 };
      } catch {
        return reply.status(503).send({ status: 'not_ready' });
      }
    },
  );
  route(
    app,
    {
      method: 'GET',
      url: '/metrics',
      summary: 'Prometheus metrics (bearer DNB_METRICS_TOKEN, or private-network sources only)',
      tag: 'Health',
      auth: 'none',
    },
    async (req, reply) => {
      // Metrics reveal routes, denial reasons and volumes. Require the scrape token when configured;
      // otherwise only answer private/loopback sources (in-cluster Prometheus), never the internet.
      const token = process.env.DNB_METRICS_TOKEN;
      const auth = req.headers.authorization ?? '';
      // Without a token: only direct in-cluster scrapes. Anything relayed by a proxy (X-Forwarded-For) is
      // refused even if TRUST_PROXY is misconfigured and req.ip is the ingress's private address.
      // Proxies mark relayed requests in different ways (X-Forwarded-For, Forwarded, Via, X-Real-IP): any of them counts.
      const relayed = RELAY_HEADERS.some((h) => req.headers[h] !== undefined);
      const allowed = token ? safeEqual(auth, `Bearer ${token}`) : !relayed && isInternalSource(req.ip);
      if (!allowed)
        return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
      // Database reachability at scrape time, bounded so a hung database can't hang the scrape: the
      // DNBDatabaseDown alert and the outage runbook rely on it (the process itself still answers).
      let timer: NodeJS.Timeout | undefined;
      const up = await Promise.race([
        db.ping().then(
          () => 1,
          () => 0,
        ),
        new Promise<number>((r) => {
          timer = setTimeout(() => r(0), 3000);
        }),
      ]);
      clearTimeout(timer);
      metrics.databaseUp.set(up);
      if (up)
        await updateBackupMetrics(db, metrics, config.backupMaxAgeHours).catch((e) =>
          req.log.warn({ err: e }, 'backup status unavailable'),
        );
      reply.type(metrics.registry.contentType);
      return metrics.registry.metrics();
    },
  );
  // On-demand TLS (single-server install: the gateway obtains each certificate the first time a hostname is
  // visited). It asks here first, so strangers can't make it request certificates for arbitrary names:
  // only the console host and <alias>.<DNB_APPS_DOMAIN> of an existing app are approved. Answered only to
  // direct private-network callers (the proxy itself), never through the proxy.
  route(
    app,
    {
      method: 'GET',
      url: '/tls/ask',
      summary: 'On-demand TLS: may a certificate be issued for this hostname? (reverse proxy only)',
      tag: 'Health',
      auth: 'none',
      query: z.object({ domain: z.string().max(253) }),
    },
    async (req, reply, { query }) => {
      if (RELAY_HEADERS.some((h) => req.headers[h] !== undefined) || !isInternalSource(req.ip))
        return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
      const host = query.domain.toLowerCase().replace(/\.$/, '');
      const consoleHosts = new Set([
        new URL(config.publicUrl).hostname.toLowerCase(),
        new URL(config.webOrigin).hostname.toLowerCase(),
      ]);
      let ok = consoleHosts.has(host);
      const alias = aliasFromHost(config, host);
      if (!ok && alias)
        ok = !!(await asSystem(() =>
          db.one(
            `SELECT 1 FROM applications WHERE lower(public_alias) = $1 AND app_type = 'web' AND deleted_at IS NULL AND status <> 'decommissioned'`,
            [alias],
          ),
        ));
      return reply.status(ok ? 200 : 403).send({ ok });
    },
  );
  route(
    app,
    { method: 'GET', url: '/api/openapi.json', summary: 'OpenAPI 3 document', tag: 'Health', auth: 'none' },
    async () => buildOpenApi(config.publicUrl),
  );
  route(
    app,
    { method: 'GET', url: '/api/docs', summary: 'Interactive API documentation', tag: 'Health', auth: 'none' },
    async (_req, reply) => {
      // CDN assets are pinned with SRI. Scripts run only with this response's nonce: not any script the CDN serves (this page
      // is on the console's origin, where the session lives; a DOM XSS in Swagger UI must not load more from the CDN).
      const nonce = randomBytes(16).toString('base64');
      reply
        .type('text/html')
        .header(
          'content-security-policy',
          `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data: https://cdn.jsdelivr.net; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
        );
      return `<!doctype html><html><head><meta charset="utf-8"><title>Do Not Believe Platform API</title><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui.css" integrity="sha384-wxLW6kwyHktdDGr6Pv1zgm/VGJh99lfUbzSn6HNHBENZlCN7W602k9VkGdxuFvPn" crossorigin="anonymous"></head><body><div id="ui"></div>
<script nonce="${nonce}" src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui-bundle.js" integrity="sha384-wmyclcVGX/WhUkdkATwhaK1X1JtiNrr2EoYJ+diV3vj4v6OC5yCeSu+yW13SYJep" crossorigin="anonymous"></script>
<script nonce="${nonce}">SwaggerUIBundle({ url: '/api/openapi.json', dom_id: '#ui', withCredentials: true });</script></body></html>`;
    },
  );

  // ---- Access sessions (admin) ------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/sessions',
      summary: 'Application access sessions (the latest 200 that match; truncated says there are more)',
      tag: 'Sessions',
      view: 'app sessions',
      permission: 'sessions:read',
      query: z.object({
        q: z.string().max(100).optional(),
        active: z.enum(['true', 'false']).optional(),
        userId: z.string().max(64).optional(),
        appId: z.string().max(64).optional(),
      }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'sessions:read');
      const rows = await db.query(
        `SELECT s.id, s.outcome, s.created_at, s.last_activity_at, s.expires_at, s.terminated_at, s.terminated_by, s.termination_reason, s.source_ip, s.obligations,
                u.id AS user_id, u.email AS user_email, u.kind AS user_kind, ap.id AS app_id, ap.name AS app_name, ap.sensitivity, d.name AS device_name, d.posture_status
           FROM access_sessions s JOIN users u ON u.id = s.user_id JOIN applications ap ON ap.id = s.application_id LEFT JOIN devices d ON d.id = s.device_id
          WHERE s.tenant_id = $1 AND ($2::text IS NULL OR ($2 = 'true') = (s.terminated_at IS NULL AND s.expires_at > now()))
            AND ($3::text IS NULL OR s.user_id = $3) AND ($4::text IS NULL OR s.application_id = $4)
            AND ($5::text IS NULL OR lower(u.email) LIKE $5 OR lower(u.display_name) LIKE $5 OR lower(ap.name) LIKE $5 OR lower(s.source_ip) LIKE $5)
          ORDER BY s.created_at DESC LIMIT 201`,
        [a.tenantId, query.active ?? null, query.userId ?? null, query.appId ?? null, likeParam(query.q)],
      );
      return { items: rows.slice(0, 200), truncated: rows.length > 200 };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/sessions/:id/terminate',
      summary: 'Terminate an access session immediately',
      tag: 'Sessions',
      permission: 'sessions:write',
      body: z.object({ reason: z.string().max(200).default('terminated by admin') }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'sessions:write');
      const s = await db.one<{ app: string; email: string }>(
        `UPDATE access_sessions s SET terminated_at = now(), terminated_by = $3, termination_reason = $4 FROM applications ap, users u
        WHERE s.tenant_id = $1 AND s.id = $2 AND s.terminated_at IS NULL AND ap.id = s.application_id AND u.id = s.user_id RETURNING ap.name AS app, u.email`,
        [a.tenantId, req.params.id, a.userId, body.reason],
      );
      if (!s) throw notFound('Active session');
      await audit.record({
        ...auditBase(req),
        action: 'session.terminated',
        result: 'success',
        target: { type: 'access_session', id: req.params.id, label: `${s.email} → ${s.app}` },
        reason: body.reason,
      });
      return { ok: true };
    },
  );

  // ---- Audit log --------------------------------------------------------------------------------
  const LOG = z
    .enum(['organization', 'installation'])
    .optional()
    .describe("installation: the operator's own log, for super admins of the organization that runs the installation");
  /** Whose log? The installation's own is outside every organization, so row-level security has to be left for it: only here, after this check. */
  const logOf = async (
    a: AuthContext,
    log?: string,
  ): Promise<{ id: string; read: <T>(fn: () => Promise<T>) => Promise<T> }> => {
    if (log !== 'installation') return { id: a.tenantId, read: (fn) => fn() };
    if (!(await seesInstallation(db, config.operatorTenant, a)))
      throw new AppError(
        'FORBIDDEN',
        'Only super admins of the organization that runs this installation can see its log.',
      );
    return { id: INSTALLATION, read: asSystem };
  };
  const auditFilters = z.object({
    log: LOG,
    action: z.string().max(60).optional(),
    result: z.enum(['success', 'failure', 'denied', 'info']).optional(),
    actorId: z.string().max(64).optional(),
    targetId: z.string().max(64).optional(),
    q: z.string().max(100).optional(),
    from: z.string().datetime().optional(),
    to: z.string().datetime().optional(),
  });
  const auditQuery = auditFilters.extend({
    before: z.coerce.number().int().optional(),
    limit: z.coerce.number().int().min(1).max(500).default(100),
  });
  /** The filters on screen and in the export must mean the same thing: one WHERE ($1..$8) for both. */
  const AUDIT_WHERE = `tenant_id = $1 AND ($2::text IS NULL OR action LIKE $2) AND ($3::text IS NULL OR result = $3) AND ($4::text IS NULL OR actor_id = $4)
          AND ($5::text IS NULL OR target_id = $5) AND ($6::text IS NULL OR lower(coalesce(actor_label,'') || ' ' || coalesce(target_label,'') || ' ' || action || ' ' || coalesce(reason,'') || ' ' || coalesce(request_id,'')) LIKE $6)
          AND ($7::timestamptz IS NULL OR occurred_at >= $7) AND ($8::timestamptz IS NULL OR occurred_at <= $8)`;
  const auditParams = (tenantId: string, f: z.infer<typeof auditFilters>) => [
    tenantId,
    f.action ? `${f.action.replace(/[\\%_]/g, '\\$&')}%` : null,
    f.result ?? null,
    f.actorId ?? null,
    f.targetId ?? null,
    likeParam(f.q),
    f.from ?? null,
    f.to ?? null,
  ];
  const auditScope = async (tenantId: string, userId: string, full: boolean) =>
    full
      ? null
      : (
          await db.query<{ id: string }>(`SELECT id FROM applications WHERE tenant_id = $1 AND owner_user_id = $2`, [
            tenantId,
            userId,
          ])
        ).map((r) => r.id);

  route(
    app,
    {
      method: 'GET',
      url: '/api/audit',
      summary: 'Search audit events (newest first, cursor = seq)',
      tag: 'Audit',
      view: 'audit log',
      permission: 'audit:read',
      query: auditQuery,
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'audit:read', 'audit:read:owned');
      const owned = await auditScope(a.tenantId, a.userId, can(a, 'audit:read'));
      const log = await logOf(a, query.log);
      const rows = await log.read(() =>
        db.query<{ seq: string }>(
          `SELECT seq, id, occurred_at, actor_type, actor_id, actor_label, action, target_type, target_id, target_label, result, source_ip, device_id, request_id, reason, details, risk_context, hash
         FROM audit_events
        WHERE ${AUDIT_WHERE} AND ($9::bigint IS NULL OR seq < $9)
          AND ($10::text[] IS NULL OR target_id = ANY($10))
        ORDER BY seq DESC LIMIT $11`,
          [...auditParams(log.id, query), query.before ?? null, owned, query.limit],
        ),
      );
      const last = rows.at(-1);
      return {
        installationLog: await seesInstallation(db, config.operatorTenant, a),
        items: rows,
        nextCursor: rows.length === query.limit && last ? Number(last.seq) : null,
      };
    },
  );
  route(
    app,
    {
      method: 'GET',
      url: '/api/audit/verify',
      summary: 'Verify the audit hash chain (tamper evidence)',
      tag: 'Audit',
      permission: 'audit:read',
      query: z.object({ log: LOG }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'audit:read');
      const log = await logOf(a, query.log);
      return log.read(() => audit.verify(log.id));
    },
  );
  route(
    app,
    {
      method: 'GET',
      url: '/api/audit/export',
      summary: 'Export audit events as NDJSON (for SIEM ingestion; same filters as the search)',
      tag: 'Audit',
      permission: 'audit:read',
      query: auditFilters,
    },
    async (req, reply, { query }) => {
      const a = requirePerm(req, 'audit:read');
      const log = await logOf(a, query.log);
      await audit.record({ ...auditBase(req), action: 'audit.exported', result: 'success', details: { ...query } });
      // Everything that matches, streamed in seq-ordered batches: constant memory, and never silently truncated
      // (the old fixed LIMIT dropped the newest events of large tenants without any indication).
      const batch = envNumber('DNB_AUDIT_EXPORT_BATCH', 1000, { min: 1 });
      const params = auditParams(log.id, query);
      async function* lines() {
        let after = '0';
        for (;;) {
          const rows = await log.read(() =>
            db.query<{ seq: string }>(
              `SELECT * FROM audit_events WHERE ${AUDIT_WHERE} AND seq > $9 ORDER BY seq ASC LIMIT $10`,
              [...params, after, batch],
            ),
          );
          for (const r of rows) yield JSON.stringify(r) + '\n';
          if (rows.length < batch) return;
          after = String(rows.at(-1)!.seq);
        }
      }
      reply
        .type('application/x-ndjson')
        .header('content-disposition', `attachment; filename="audit-${new Date().toISOString().slice(0, 10)}.ndjson"`);
      return reply.send(Readable.from(lines()));
    },
  );

  // ---- Risk signals -----------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/risk-signals',
      summary: 'Risk signals',
      tag: 'Risk',
      view: 'risk signals',
      permission: 'risk:read',
      query: z.object({ status: z.enum(['open', 'resolved']).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'risk:read');
      const rows = await db.query(
        `SELECT r.*, u.email AS user_email, u.kind AS user_kind, d.name AS device_name FROM risk_signals r LEFT JOIN users u ON u.id = r.user_id LEFT JOIN devices d ON d.id = r.device_id WHERE r.tenant_id = $1 AND ($2::text IS NULL OR r.status = $2) ORDER BY r.created_at DESC LIMIT 201`,
        [a.tenantId, query.status ?? null],
      );
      return { items: rows.slice(0, 200), truncated: rows.length > 200 };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/risk-signals',
      summary: 'Raise a risk signal (manual or from an integration)',
      tag: 'Risk',
      permission: 'risk:write',
      body: z
        .object({
          userId: z.string().max(64).optional(),
          deviceId: z.string().max(64).optional(),
          kind: z.string().regex(/^[a-z_]{2,40}$/),
          severity: z.enum(['low', 'medium', 'high', 'critical']),
          description: safeText(500).refine((v) => v.trim().length > 0, 'Required'),
          source: safeName(60).default('manual'),
        })
        .refine((b) => b.userId || b.deviceId, 'A user or device is required'),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'risk:write');
      if (
        body.userId &&
        !(await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2`, [a.tenantId, body.userId]))
      )
        throw notFound('User');
      if (
        body.deviceId &&
        !(await db.one(`SELECT 1 FROM devices WHERE tenant_id = $1 AND id = $2`, [a.tenantId, body.deviceId]))
      )
        throw notFound('Device');
      const id = newId('risk');
      await db.query(
        `INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          id,
          a.tenantId,
          body.userId ?? null,
          body.deviceId ?? null,
          body.kind,
          body.severity,
          body.description,
          body.source,
        ],
      );
      await audit.record({
        ...auditBase(req),
        action: 'risk.raised',
        result: 'info',
        target: { type: body.userId ? 'user' : 'device', id: body.userId ?? body.deviceId },
        reason: body.description,
        riskContext: { severity: body.severity, kind: body.kind },
      });
      reply.status(201);
      return { id };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/risk-signals/:id/resolve',
      summary: 'Resolve a risk signal',
      tag: 'Risk',
      permission: 'risk:write',
      body: z.object({ note: z.string().max(300).default('') }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'risk:write');
      const r = await db.one<{ kind: string; user_id: string | null }>(
        `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $3 WHERE tenant_id = $1 AND id = $2 AND status = 'open' RETURNING kind, user_id`,
        [a.tenantId, req.params.id, a.userId],
      );
      if (!r) throw notFound('Open risk signal');
      await audit.record({
        ...auditBase(req),
        action: 'risk.resolved',
        result: 'success',
        target: { type: 'risk_signal', id: req.params.id, label: r.kind },
        reason: body.note || undefined,
      });
      return { ok: true };
    },
  );

  // ---- Settings ---------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/settings',
      summary: 'Tenant settings (guardrails, posture profile, sign-in)',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const t = await db.one<{ name: string; slug: string }>(`SELECT name, slug FROM tenants WHERE id = $1`, [
        a.tenantId,
      ]);
      return {
        tenant: t,
        countries: await countryStatus(app.deps),
        settings: await getSettings(db, a.tenantId),
        mtlsConfigured: !!config.clientCertHeader,
        session: {
          ttlMinutes: config.sessionTtlMinutes,
          idleMinutes: config.sessionIdleMinutes,
          accessSessionMinutes: config.accessSessionMinutes,
        },
      };
    },
  );
  route(
    app,
    {
      method: 'PATCH',
      url: '/api/settings',
      summary: 'Update tenant settings (super admin)',
      tag: 'Settings',
      permission: 'settings:write',
      body: z
        .object({
          requestLog: z.boolean().optional(),
          requestLogDays: z.number().int().min(1).max(365).optional(),
          readAudit: z.boolean().optional(),
          unusualActivity: z.boolean().optional(),
          fourEyes: z.boolean().optional(),
          enforceGuardrails: z.boolean().optional(),
          supportContact: SUPPORT_CONTACT.optional(),
          localLoginEnabled: z.boolean().optional(),
          recoveryCooloffHours: z.number().int().min(0).max(168).optional(),
          posture: z
            .object({
              requireManaged: z.boolean(),
              requireDiskEncryption: z.boolean(),
              requireEdr: z.boolean(),
              requireFirewall: z.boolean(),
              requireDeviceCertificate: z.boolean(),
              requireBrowserCertificate: z.boolean().optional(),
              maxCheckinAgeMinutes: z
                .number()
                .int()
                .min(5)
                .max(60 * 24 * 30),
              minOsVersions: z.record(z.string(), z.string().regex(/^[0-9][0-9.]{0,20}$/)),
              deeper: deeperSchema,
            })
            .partial()
            .optional(),
        })
        .strict(),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'settings:write');
      const before = await getSettings(db, a.tenantId);
      // Only the checks and versions that were sent change: two people with the page open must not undo each other's.
      if (body.posture?.deeper) {
        const deeper = { ...before.posture.deeper!, ...body.posture.deeper };
        if (sameSoftware(deeper))
          throw new AppError('VALIDATION_FAILED', "The same name can't be required and forbidden.", {
            fields: [
              {
                path: 'posture.deeper.forbiddenSoftware.names',
                message: "The same name can't be required and forbidden",
              },
            ],
          });
        body.posture = { ...body.posture, deeper };
      }
      if (body.posture?.minOsVersions) {
        body.posture = {
          ...body.posture,
          minOsVersions: { ...before.posture.minOsVersions, ...body.posture.minOsVersions },
        };
      }
      const loosened = loosens(before, body);
      if (loosened.length) {
        // Turning passwords back on is how an emergency session gets people in again; the rest stays as it is until normal times.
        if (loosened.some((x) => x !== 'localLoginEnabled'))
          denyInEmergencySession(a, "loosen the organization's protections");
        requireRecentStrongAuth(a, 'loosening a protection of the whole organization');
      }
      if (body.fourEyes && !before.fourEyes) {
        denyInEmergencySession(a, 'change who has to approve risky changes');
        requireRecentStrongAuth(a, 'requiring a second administrator');
        if ((await usableSuperAdmins(db, a.tenantId)) < 2)
          throw new AppError(
            'VALIDATION_FAILED',
            'You need at least two super admins who can sign in: nobody can approve their own changes. Three are better, in case one is away.',
            { fields: [{ path: 'fourEyes', message: 'Needs two super admins' }] },
          );
      }
      if (body.localLoginEnabled === false) {
        const idp = await db.one(
          `SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND enabled AND NOT for_guests AND deleted_at IS NULL`,
          [a.tenantId],
        );
        if (!idp)
          throw new AppError(
            'VALIDATION_FAILED',
            'Enable and test an identity provider before disabling password sign-in, or you will lock everyone out.',
          );
        if (before.localLoginEnabled && !(await superAdminHasSso(db, a.tenantId))) {
          throw new AppError(
            'VALIDATION_FAILED',
            'No super admin can sign in with single sign-on yet, so turning off passwords would lock you out. Link your account first: Security → Single sign-on.',
            { fields: [{ path: 'localLoginEnabled', message: 'Link a super admin to single sign-on first' }] },
          );
        }
      }
      // Only when it is being switched on: with it on and the header gone, everything else (and switching it off) must still be savable.
      if (
        body.posture?.requireBrowserCertificate &&
        !config.clientCertHeader &&
        !(await getSettings(db, a.tenantId)).posture.requireBrowserCertificate
      ) {
        throw new AppError(
          'VALIDATION_FAILED',
          'Browser certificates need mutual TLS at your ingress (set DNB_CLIENT_CERT_HEADER). Without it every app request would be refused.',
          { fields: [{ path: 'posture.requireBrowserCertificate', message: 'Ingress mTLS not configured' }] },
        );
      }
      // Letting people sign in with passwords again is what an emergency session is for: nobody else may be able to sign in.
      if (loosened.length && !a.breakGlass) {
        const said = Object.fromEntries(
          Object.entries(body)
            .filter(([k]) => k !== 'supportContact')
            .map(([k, v]) => [
              k,
              k === 'posture'
                ? Object.fromEntries(
                    Object.keys(v as object).map((p) => [p, before.posture[p as keyof typeof before.posture] ?? null]),
                  )
                : before[k as keyof TenantSettings],
            ]),
        );
        const what = loosened.map((x) => LOOSENED[x] ?? x);
        await secondAdmin(app.deps, req, {
          kind: 'settings.loosen',
          summary: `Loosen protections of the whole organization: ${what.join(', ')}`,
          changes: settingChanges(before, body),
          target: { type: 'tenant', id: a.tenantId },
          superOnly: true,
          state: said,
        });
      }
      // Agents need a check-in or two before they can answer a check that was just switched on.
      if (body.posture?.deeper) {
        const { since: _s, ...was } = before.posture.deeper!;
        const { since: _t, ...now } = body.posture.deeper as typeof before.posture.deeper & object;
        // Unchanged: exactly what is stored, or every save of another setting would re-check all devices.
        body.posture = {
          ...body.posture,
          deeper: (canonical(was) === canonical(now)
            ? before.posture.deeper
            : { ...body.posture.deeper, since: new Date().toISOString() }) as typeof body.posture.deeper,
        };
      }
      const next = { ...before, ...body, posture: { ...before.posture, ...(body.posture ?? {}) } };
      // MERGE into the stored settings: other keys live there too (e.g. the agent kill switch, which a
      // replace would silently lift).
      // Only the keys that were sent, in one statement: what someone else saved meanwhile stays.
      const { posture, ...top } = body;
      await db.query(
        `UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || $2::jsonb
                      || CASE WHEN $3::jsonb IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('posture', COALESCE(settings->'posture', '{}'::jsonb) || $3::jsonb) END, updated_at = now() WHERE id = $1`,
        [a.tenantId, JSON.stringify(top), posture ? JSON.stringify(posture) : null],
      );
      if (loosened.length)
        await audit.record({
          ...auditBase(req),
          action: 'settings.protection_loosened',
          result: 'success',
          target: { type: 'tenant', id: a.tenantId },
          reason: `Loosened: ${loosened.map((x) => LOOSENED[x] ?? x).join(', ')}.`,
        });
      await audit.record({
        ...auditBase(req),
        action: 'admin.setting_changed',
        result: 'success',
        target: { type: 'tenant', id: a.tenantId },
        details: {
          changes: body,
          before: {
            requestLog: before.requestLog,
            requestLogDays: before.requestLogDays,
            readAudit: before.readAudit,
            unusualActivity: before.unusualActivity,
            fourEyes: before.fourEyes,
            enforceGuardrails: before.enforceGuardrails,
            localLoginEnabled: before.localLoginEnabled,
            recoveryCooloffHours: before.recoveryCooloffHours,
            posture: before.posture,
          },
        },
      });
      // Stored posture is refreshed only when the PROFILE actually changed, and in the background: access
      // decisions already evaluate posture live against the current profile, so nothing waits on this,
      // and a tenant with many devices doesn't hold the request (or time it out) while it runs.
      // Switched off: what was collected for it goes now, not at each device's next check-in.
      if (body.posture?.deeper) {
        const d = next.posture.deeper as NonNullable<TenantSettings['posture']['deeper']>;
        await db.query(
          `UPDATE devices SET health = CASE WHEN os_type = ANY($3::text[]) THEN NULLIF(health - $2::text[], '{}'::jsonb) END WHERE tenant_id = $1 AND health IS NOT NULL`,
          [a.tenantId, DEEPER_CHECKS.filter((k) => d[k].level === 'off'), d.os],
        );
        if (d.startupEntries.level === 'off')
          await db.query(
            `UPDATE devices SET detection_memory = detection_memory - 'added' WHERE tenant_id = $1 AND detection_memory ? 'added'`,
            [a.tenantId],
          );
      }
      let devicesRechecked = 0;
      if (body.posture && canonical(next.posture) !== canonical(before.posture)) {
        devicesRechecked =
          (
            await db.one<{ n: number }>(
              `SELECT count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL`,
              [a.tenantId],
            )
          )?.n ?? 0;
        const tenantId = a.tenantId;
        const log = req.log;
        setImmediate(
          () =>
            void dbScope
              .run({ system: true }, () => recomputeAllPostures(db, audit, metrics, tenantId, req.id))
              .catch((e) => log.warn({ err: (e as Error).message }, 'background posture re-check failed')),
        );
      }
      return { ok: true, devicesRechecked };
    },
  );

  // ---- Overview dashboard -----------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/overview',
      summary: 'Admin dashboard summary',
      tag: 'Overview',
      permission: 'apps:read',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:read');
      const one = async (sql: string) => (await db.one<{ n: number }>(sql, [a.tenantId]))?.n ?? 0;
      const [users, apps, published, policies, activeSessions, openRisks] = await Promise.all([
        one(
          `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person' AND status = 'active'`,
        ),
        one(
          `SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`,
        ),
        one(
          `SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'published'`,
        ),
        one(
          `SELECT count(*)::int AS n FROM policies WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'active' AND enabled`,
        ),
        one(
          `SELECT count(*)::int AS n FROM access_sessions WHERE tenant_id = $1 AND terminated_at IS NULL AND expires_at > now()`,
        ),
        one(`SELECT count(*)::int AS n FROM risk_signals WHERE tenant_id = $1 AND status = 'open'`),
      ]);
      const connectors = await db.query<{ status: string; n: number }>(
        `SELECT status, count(*)::int AS n FROM connectors WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY status`,
        [a.tenantId],
      );
      const devices = await db.query<{ posture_status: string; n: number }>(
        `SELECT posture_status, count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY posture_status`,
        [a.tenantId],
      );
      const decisions = await db.query<{ hour: string; allowed: number; denied: number }>(
        `SELECT date_trunc('hour', occurred_at) AS hour, count(*) FILTER (WHERE action = 'access.allowed')::int AS allowed, count(*) FILTER (WHERE action IN ('access.denied','access.challenge'))::int AS denied
         FROM audit_events WHERE tenant_id = $1 AND occurred_at > now() - interval '24 hours' AND action LIKE 'access.%' GROUP BY 1 ORDER BY 1`,
        [a.tenantId],
      );
      // Application owners: only events about their own apps, exactly as in their audit view.
      const owned = await auditScope(a.tenantId, a.userId, can(a, 'audit:read'));
      const topDenials = await db.query(
        `SELECT details->>'code' AS code, count(*)::int AS n FROM audit_events WHERE tenant_id = $1 AND action IN ('access.denied','access.challenge') AND occurred_at > now() - interval '7 days' AND ($2::text[] IS NULL OR target_id = ANY($2)) GROUP BY 1 ORDER BY 2 DESC LIMIT 5`,
        [a.tenantId, owned],
      );
      const recent = await db.query(
        `SELECT id, occurred_at, action, actor_label, target_label, result, reason FROM audit_events WHERE tenant_id = $1 AND ($2::text[] IS NULL OR target_id = ANY($2)) ORDER BY seq DESC LIMIT 8`,
        [a.tenantId, owned],
      );
      const unhealthyApps = await db.query(
        `SELECT ap.id, ap.name FROM applications ap WHERE ap.tenant_id = $1 AND ap.status = 'published' AND ap.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM connectors c WHERE c.connector_group_id = ap.connector_group_id AND c.status = 'healthy' AND c.deleted_at IS NULL)
          AND ($2::text IS NULL OR ap.owner_user_id = $2)`,
        [a.tenantId, can(a, 'apps:write') || a.roles.includes('auditor') ? null : a.userId],
      ); // same rule as the app list
      const installation = await seesInstallation(db, config.operatorTenant, a);
      return {
        counts: { users, apps, published, policies, activeSessions, openRisks },
        connectors: Object.fromEntries(connectors.map((c) => [c.status, c.n])),
        devices: Object.fromEntries(devices.map((d) => [d.posture_status, d.n])),
        decisions,
        topDenials,
        recent,
        unhealthyApps,
        // Installation-wide, so only for the super admins of the organization that runs the installation.
        backup: installation ? await backupStatus(db, config.backupMaxAgeHours) : null,
        updates: installation ? await updateStatus(db, config) : null,
      };
    },
  );
}
