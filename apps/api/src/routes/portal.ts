import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { z } from 'zod';
import { createHmac } from 'node:crypto';
import type { Decision } from '@dnb/policy';
import { APP_COOKIE, DEVICE_COOKIE, LAUNCH_COOKIE, PLATFORM_COOKIE_RE, clearOpts, type AppDeps } from '../app.ts';
import { aliasFromHost, appOrigin, envNumber } from '../config.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requireAuth, route, type AuthContext } from '../lib/http.ts';
import { isGranted } from '../services/access.ts';
import { loadUserFacts, type AppFacts, type DeviceRow } from '../services/context.ts';
import { TunnelTimeoutError } from '../services/tunnel.ts';
import { NoStreamError } from '../services/streams.ts';
import { authCache } from '../services/authCache.ts';
import { getSettings } from '../services/tenant.ts';
import { parseForwardedCert, verifyPresented } from '../services/deviceCa.ts';
import { AGENT_TOKEN_PREFIX, decideAgent, LOGGED_REFUSALS_PER_MINUTE, resolveAgentToken, type AgentPrincipal } from '../services/agents.ts';
import { InFlight } from '../services/rateLimit.ts';
import { RECHECK_FAILURES_TOLERATED } from './tunnel.ts';
import { agentAction, canonicalAgentPath } from '@dnb/policy';

/** Keep the path and parameter NAMES of a request target; drop query VALUES (tokens, personal data). */
export function redactQuery(target: string): string {
  const i = target.indexOf('?');
  if (i < 0) return target;
  const names = target.slice(i + 1).split('&').filter(Boolean).map((kv) => kv.split('=')[0]);
  return `${target.slice(0, i)}?${names.map((n) => `${n}=…`).join('&')}`;
}
import { WebStreamAgents } from '../services/webStream.ts';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';

/** Requests that may run at the same time, per replica: one agent, all agents of an organization, one person. */
export const MAX_AGENT_REQUESTS = 50;
export const MAX_ALL_AGENTS_REQUESTS = 300;
export const MAX_PERSON_REQUESTS = 200;
/** Bodies up to this size are buffered so the identity signature covers their hash. */
const SIGNED_BODY_LIMIT = 1024 * 1024;
const MAX_UPLOAD = envNumber('DNB_MAX_UPLOAD_MB', 1024, { min: 1 }) * 1024 * 1024;
const UPSTREAM_IDLE_MS = envNumber('DNB_UPSTREAM_IDLE_SECONDS', 120, { min: 1 }) * 1000;

/** Read from `src` until it ends or more than `limit` bytes arrived (then pause it, untouched). */
function readUpTo(src: Readable, limit: number): Promise<{ chunks: Buffer[]; ended: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []; let n = 0;
    const done = (ended: boolean) => { src.off('data', onData); src.off('end', onEnd); src.off('error', onErr); resolve({ chunks, ended }); };
    const onData = (c: Buffer) => { chunks.push(c); n += c.length; if (n > limit) { src.pause(); done(false); } };
    const onEnd = () => done(true);
    const onErr = (e: Error) => { src.off('data', onData); src.off('end', onEnd); reject(e); };
    src.on('data', onData); src.once('end', onEnd); src.once('error', onErr);
  });
}

/** Re-emit the already-read head, then the rest of `src`, failing once `max` bytes are exceeded. */
async function* limitBytes(head: Buffer[], src: Readable, max: number) {
  let n = 0;
  for (const c of head) { n += c.length; yield c; }
  for await (const c of src as AsyncIterable<Buffer>) {
    n += c.length;
    if (n > max) throw Object.assign(new Error('upload too large'), { code: 'DNB_UPLOAD_TOO_LARGE' });
    yield c;
  }
}

/** Resolve the caller's current device from the HttpOnly device cookie (must belong to the user). */
export async function currentDevice(d: AppDeps, req: FastifyRequest, userId: string): Promise<DeviceRow | null> {
  const t = req.cookies[DEVICE_COOKIE];
  if (!t) return null;
  return (await d.db.one<DeviceRow>(`SELECT * FROM devices WHERE browser_token_hash = $1 AND user_id = $2 AND deleted_at IS NULL`, [sha256(t), userId])) ?? null;
}

/**
 * Country from an explicitly configured edge header (DNB_GEO_HEADER), else a demo override.
 * The header must be set *and overwritten* by your edge (CDN/ingress); it is never trusted by
 * default, even behind a proxy, because most ingresses pass client headers through unchanged.
 */
export function country(d: AppDeps, req: FastifyRequest): string | undefined {
  if (d.config.geoHeader) { const h = req.headers[d.config.geoHeader]; if (typeof h === 'string' && /^[A-Z]{2}$/i.test(h)) return h.toUpperCase(); }
  if (d.config.demoMode) { const c = req.cookies.dnb_demo_country; if (c && /^[A-Z]{2}$/.test(c)) return c; }
  return undefined;
}

const LOCAL_PORT: Record<string, number> = { ssh: 2222, database: 15432, kubernetes: 16443, tcp: 18443, generic: 18443 };
const USAGE: Record<string, (port: number) => string> = {
  ssh: (p) => `ssh -p ${p} <your-username>@127.0.0.1`,
  database: (p) => `psql "host=127.0.0.1 port=${p} dbname=<database> user=<user>"`,
  kubernetes: (p) => `kubectl --server https://127.0.0.1:${p} --tls-server-name <api-server-name> get pods`,
  tcp: (p) => `Connect your client to 127.0.0.1:${p}`,
  generic: (p) => `Connect your client to 127.0.0.1:${p}`,
};

const ERROR_FOR: Partial<Record<Decision['code'], string>> = {
  MFA_REQUIRED: 'MFA_REQUIRED', STEP_UP_REQUIRED: 'MFA_REQUIRED', DEVICE_NOT_REGISTERED: 'DEVICE_POSTURE_FAILED', DEVICE_UNMANAGED: 'DEVICE_POSTURE_FAILED',
  DEVICE_POSTURE_FAILED: 'DEVICE_POSTURE_FAILED', CONNECTOR_UNAVAILABLE: 'CONNECTOR_UNAVAILABLE',
};

/** End-user-safe view of a decision: reasons and remediation, never the policy trace. */
export const publicDecision = (d: Decision) => ({ outcome: d.outcome, code: d.code, reasons: d.reasons, remediation: d.remediation, obligations: d.obligations });

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

function denyPage(title: string, d: Pick<Decision, 'reasons' | 'remediation'>, requestId: string, portalOrigin = '', contact = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
.c{max-width:520px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;box-shadow:0 1px 3px #0001}h1{font-size:20px;margin:0 0 12px}
ul{padding-left:20px;line-height:1.6}a{color:#4f46e5}small{color:#64748b}@media(prefers-color-scheme:dark){body{background:#0b1120;color:#e2e8f0}.c{background:#111827;border-color:#1f2937}}</style></head>
<body><main class="c"><h1>${esc(title)}</h1><p><strong>Why:</strong></p><ul>${d.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
${d.remediation.length ? `<p><strong>What you can do:</strong></p><ul>${d.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
${contact ? `<p>Need help? Contact ${esc(contact)}.</p>` : ''}
<p><a href="${esc(portalOrigin)}/portal">Back to my apps</a></p><small>Request ID: ${esc(requestId)}</small></main></body></html>`;
}

export default async function portalRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config, hub, metrics, streams } = d;
  /** Verified fingerprint of the client certificate forwarded by the ingress (cached 5 min per value). */
  const certCache = new Map<string, { fp: string | null; at: number }>();
  const presentedFingerprint = async (req: FastifyRequest, tenantId: string): Promise<string | null> => {
    const raw = config.clientCertHeader ? req.headers[config.clientCertHeader] : undefined;
    if (typeof raw !== 'string' || !raw) return null;
    const key = `${tenantId}|${sha256(raw)}`;
    const hit = certCache.get(key);
    if (hit && Date.now() - hit.at < 300_000) return hit.fp;
    const cert = parseForwardedCert(raw);
    const fp = cert ? await verifyPresented(db, d.keys, tenantId, cert) : null;
    if (certCache.size > 50_000) certCache.clear();
    certCache.set(key, { fp, at: Date.now() });
    return fp;
  };
  const webAgents = new WebStreamAgents((g, appId, host, port) => streams.open(g, appId, host, port));
  app.addHook('onClose', async () => webAgents.close());

  const decideFor = async (req: FastifyRequest, a: AuthContext, appRow: AppFacts, action: 'connect' | 'read' | 'write' = 'connect', audited = true, deviceOverride?: DeviceRow | null) => {
    const user = await loadUserFacts(db, a.tenantId, a.userId);
    if (!user) throw new AppError('UNAUTHENTICATED', 'Please sign in again.');
    const device = deviceOverride !== undefined ? deviceOverride : await currentDevice(d, req, a.userId);
    const input = { tenantId: a.tenantId, user, app: appRow, device, authStrength: a.authStrength, sessionStartedAt: a.sessionCreatedAt, ip: req.clientIp, country: country(d, req), action, requestId: req.id, breakGlass: !!a.breakGlass };
    return { ...(audited ? await d.access.decide(input) : await d.access.evaluateOnly(input)), device };
  };

  const createAccessSession = async (req: FastifyRequest, a: AuthContext, appRow: AppFacts, decision: Decision, deviceId: string | null) => {
    const id = newId('as');
    await db.query(`INSERT INTO access_sessions (id, tenant_id, user_id, application_id, device_id, user_session_id, outcome, policy_id, obligations, source_ip, expires_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now() + make_interval(mins => $11))`,
      [id, a.tenantId, a.userId, appRow.id, deviceId, a.sessionId, decision.outcome, decision.matchedPolicyId, JSON.stringify(decision.obligations), req.clientIp, config.accessSessionMinutes]);
    metrics.activeSessions.inc();
    await audit.record({ ...auditBase(req), action: 'session.started', result: 'success', target: { type: 'application', id: appRow.id, label: appRow.name }, deviceId, details: { accessSessionId: id, outcome: decision.outcome } });
    return id;
  };

  // ---- Portal APIs ------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/portal/me', summary: 'Portal home: user, device status and required actions', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const user = await loadUserFacts(db, a.tenantId, a.userId);
    const device = await currentDevice(d, req, a.userId);
    const checks = device ? await db.one<{ checks: unknown }>(`SELECT checks FROM device_posture_checks WHERE device_id = $1 ORDER BY created_at DESC LIMIT 1`, [device.id]) : undefined;
    const actions: { kind: string; title: string; description: string }[] = [];
    if (!device) actions.push({ kind: 'register_device', title: 'Register this device', description: 'Many apps require a registered device. It takes under a minute.' });
    else if (device.posture_status === 'blocked') actions.push({ kind: 'fix_posture', title: 'Fix your device posture', description: 'Some security checks failed on this device. See "My device" for steps.' });
    else if (device.posture_status === 'warning') actions.push({ kind: 'review_posture', title: 'Review device warnings', description: 'Your device passed required checks but has warnings.' });
    if (a.authStrength === 'password') actions.push({ kind: 'mfa', title: 'Sign in with MFA', description: 'You signed in with a password only. Apps that need MFA will ask you to verify.' });
    return {
      user: { id: a.userId, email: a.email, displayName: a.displayName, groups: Object.values(user?.groupNames ?? {}), authStrength: a.authStrength },
      device: device ? { id: device.id, name: device.name, osType: device.os_type, osVersion: device.os_version, managed: device.managed, posture: device.posture_status, failedChecks: device.failed_checks, lastCheckinAt: device.last_checkin_at, checks: checks?.checks ?? [] } : null,
      requiredActions: actions,
      supportContact: (await getSettings(db, a.tenantId)).supportContact,
      demoCountry: config.demoMode ? req.cookies.dnb_demo_country ?? null : undefined,
    };
  });

  route(app, { method: 'GET', url: '/api/portal/apps', summary: 'Apps for the current user with live access status', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const apps = await db.query<AppFacts & { description: string; icon: string; environment: string }>(`SELECT * FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL ORDER BY name`, [a.tenantId]);
    const device = await currentDevice(d, req, a.userId); // once, not once per app
    const items = [];
    for (const ap of apps) {
      const { decision } = await decideFor(req, a, ap, 'connect', false, device);
      const entitled = !['NOT_ENTITLED', 'EXPLICIT_DENY'].includes(decision.code);
      items.push({
        id: ap.id, name: ap.name, description: ap.description, icon: ap.icon, appType: ap.app_type, sensitivity: ap.sensitivity, environment: ap.environment, alias: ap.public_alias,
        entitled, status: isGranted(decision) ? 'available' : ['REQUIRE_MFA', 'REQUIRE_STEP_UP', 'REQUIRE_MANAGED_DEVICE'].includes(decision.outcome) || ['DEVICE_POSTURE_FAILED', 'DEVICE_NOT_REGISTERED'].includes(decision.code) ? 'action_required' : decision.code === 'CONNECTOR_UNAVAILABLE' ? 'unavailable' : 'denied',
        decision: publicDecision(decision),
      });
    }
    return { items };
  });

  route(app, {
    method: 'POST', url: '/api/portal/apps/:id/access', summary: 'Request access to an app (policy decision point + session creation)', tag: 'Portal',
    body: z.object({ action: z.enum(['connect', 'read', 'write']).default('connect'), next: z.string().max(2000).optional() }),
  }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    const ap = await db.one<AppFacts>(`SELECT * FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!ap) throw notFound('Application');
    const { decision, device } = await decideFor(req, a, ap, body.action);
    if (!isGranted(decision)) {
      const code = ERROR_FOR[decision.code] ?? 'ACCESS_DENIED';
      throw new AppError(code as 'ACCESS_DENIED', decision.reasons.at(-1) ?? 'Access denied.', publicDecision(decision), decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403);
    }
    const sessionId = await createAccessSession(req, a, ap, decision, device?.id ?? null);
    reply.status(201);
    let launch: Record<string, unknown>;
    if (ap.app_type === 'web') {
      // One-time, 60-second launch code: exchanged on the app's own origin for a host-only cookie.
      const code = newToken('dnbl');
      await db.query(`UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '60 seconds' WHERE id = $1`, [sessionId, sha256(code)]);
      const next = safeRelativePath(body.next) ?? '/';
      launch = { kind: 'web', url: `${appOrigin(config, ap.public_alias)}/__dnb/start?code=${encodeURIComponent(code)}&next=${encodeURIComponent(next)}` };
    } else {
      // Native TCP: a 5-minute single-use code that the dnb client exchanges for a tunnel credential.
      const code = newToken('dnbc');
      await db.query(`UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '5 minutes' WHERE id = $1`, [sessionId, sha256(code)]);
      const port = LOCAL_PORT[ap.app_type] ?? 18443;
      launch = {
        kind: ap.app_type, code, expiresInSeconds: 300, localPort: port,
        command: `dnb connect ${ap.public_alias} --code ${code} --local-port ${port} --url ${config.publicUrl}`,
        usage: USAGE[ap.app_type]?.(port) ?? `Point your client at 127.0.0.1:${port}`,
        ...(config.demoMode ? { demoCommand: `npm run dnb -- connect ${ap.public_alias} --code ${code} --local-port ${port} --url ${config.publicUrl}` } : {}),
      };
    }
    return { sessionId, decision: publicDecision(decision), launch };
  });

  route(app, { method: 'GET', url: '/api/portal/sessions', summary: 'My recent app sessions', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    return { items: await db.query(`SELECT s.id, s.outcome, s.created_at, s.expires_at, s.terminated_at, s.termination_reason, ap.name AS app_name, ap.id AS app_id FROM access_sessions s JOIN applications ap ON ap.id = s.application_id WHERE s.user_id = $1 ORDER BY s.created_at DESC LIMIT 25`, [a.userId]) };
  });

  route(app, { method: 'POST', url: '/api/portal/sessions/:id/terminate', summary: 'End one of my app sessions', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const s = await db.one(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'ended by user' WHERE id = $1 AND user_id = $2 AND terminated_at IS NULL RETURNING id`, [req.params.id, a.userId]);
    if (!s) throw notFound('Session');
    await audit.record({ ...auditBase(req), action: 'session.terminated', result: 'success', target: { type: 'access_session', id: req.params.id }, reason: 'ended by user' });
    return { ok: true };
  });

  if (config.demoMode) {
    route(app, { method: 'POST', url: '/api/portal/demo-location', summary: 'DEMO ONLY: pretend to connect from another country', tag: 'Demo', body: z.object({ country: z.string().regex(/^[A-Za-z]{2}$/).nullable() }) }, async (req, reply, { body }) => {
      requireAuth(req);
      if (body.country) reply.setCookie('dnb_demo_country', body.country.toUpperCase(), { path: '/', httpOnly: true, sameSite: 'lax' });
      else reply.clearCookie('dnb_demo_country', { path: '/' });
      return { ok: true };
    });
  }

  // ---- Identity-aware reverse proxy (Policy Enforcement Point) ---------------------------------
  // Every web app is served from its own origin (<alias>.<appsDomain>). The console's session and
  // CSRF cookies are host-only on the console host, so app scripts can never read them or ride
  // them. On the app origin the browser holds a separate, app-scoped HttpOnly cookie (`dnb_app`).
  const verifyCache = new Map<string, { at: number; decision: Decision; gen: string }>();
  const lastActivity = new Map<string, number>();
  const REVERIFY_MS = config.reverifySeconds * 1000;
  const HOP = new Set(['expect', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length', 'cookie', 'x-csrf-token', 'authorization', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto']);
  const secure = config.publicUrl.startsWith('https://');
  /** Client-supplied headers apps commonly trust for the client address or to override the request
   *  path (IIS/Symfony X-Original-URL), plus the ingress's own headers: never forwarded as sent. */
  const spoofable = new Set(['x-real-ip', 'true-client-ip', 'x-client-ip', 'client-ip', 'cf-connecting-ip', 'fastly-client-ip', 'x-cluster-client-ip',
    'x-original-url', 'x-rewrite-url', 'x-original-uri', 'x-envoy-original-path', ...[config.clientCertHeader, config.geoHeader].filter((h): h is string => !!h).map(headerKey)]);
  /** CGI, WSGI, Rack and PHP servers read `X_DNB_Groups` and `X-DNB-Groups` as the same header (and join the values), so
   *  a name is compared the way the app may read it: everything that is not a letter or digit counts as a dash. */
  const dropFromClient = (name: string) => {
    const k = headerKey(name);
    return HOP.has(name) || HOP.has(k) || k.startsWith('x-dnb-') || k.startsWith('x-forwarded-') || spoofable.has(k);
  };

  const loadApp = (alias: string) => authCache(db).get(`app:${alias}`, () => db.one<AppFacts & { signing_secret_enc: string | null; tenant_id: string }>(`SELECT * FROM applications WHERE lower(public_alias) = $1 AND deleted_at IS NULL AND app_type = 'web'`, [alias]), (v) => v.tenant_id);

  /** Who a proxied request runs as (person or agent), for identity headers and the signature. */
  interface Identity {
    principalType: 'user' | 'agent'; userId: string; email: string; displayName: string; groupIds: string; groupNames: string;
    authStrength: string; access: string; sessionId: string; agentId: string; agentName: string; isolated: boolean; forwardAuthorization: boolean;
  }
  const agentSeen = new Map<string, number>();
  const inFlight = new InFlight();
  const bearerOf = (h: unknown) => (typeof h === 'string' ? /^Bearer\s+(\S+)$/i.exec(h)?.[1] : undefined);
  const agentTokenOf = (req: FastifyRequest) => bearerOf(req.headers['proxy-authorization']) ?? (bearerOf(req.headers.authorization)?.startsWith(AGENT_TOKEN_PREFIX) ? bearerOf(req.headers.authorization) : undefined);
  /** An agent looking around (names that don't exist, odd paths) counts towards its suspension like a refusal. */
  const strayAgent = async (req: FastifyRequest, p: AgentPrincipal, code: string, reason: string) => {
    if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE)) {
      await audit.record({ tenantId: p.tenantId, actor: { type: 'agent', id: p.agentId, label: p.agentName }, sourceIp: req.clientIp, requestId: req.id, action: 'agent.request', result: 'denied', reason, details: { method: req.method, code } });
    }
    await d.agentGuard.denied(p, code);
  };
  /** Authenticate + authorize one agent request (per request: method and raw path are policy inputs). */
  const agentGate = async (req: FastifyRequest, reply: FastifyReply, ap: AppFacts & { tenant_id: string }, token: string, path: string): Promise<{ idn: Identity; recheck: () => Promise<string | null> } | { reply: FastifyReply }> => {
    const p = await resolveAgentToken(db, token);
    if (!p || p.tenantId !== ap.tenant_id) {
      if (p) { scopeToTenant(p.tenantId); await strayAgent(req, p, 'UNKNOWN_APP', 'This application is not part of the agent\'s organization.'); }
      return { reply: reply.status(401).header('www-authenticate', 'Bearer error="invalid_token"').send({ error: { code: 'UNAUTHENTICATED', message: 'Invalid, expired or revoked agent token.', requestId: req.id } }) };
    }
    scopeToTenant(p.tenantId);
    // Agents are programs: an ambiguous path (encoded separators, dot segments, `//`) is never needed
    // and could be interpreted differently by the app than by the policy. Refuse it outright.
    if (canonicalAgentPath(path) === null) {
      await strayAgent(req, p, 'AMBIGUOUS_REQUEST', 'Ambiguous request path.');
      return { reply: reply.status(400).send({ error: { code: 'VALIDATION_FAILED', message: 'Ambiguous request path (encoded separators, dot segments or empty segments) is not allowed for agents.', requestId: req.id } }) };
    }
    // Policies name HTTP methods. An app that honours an override would run another one than was decided on.
    if (overridesMethod(req.headers, path)) {
      await strayAgent(req, p, 'AMBIGUOUS_REQUEST', 'Method override.');
      return { reply: reply.status(400).send({ error: { code: 'VALIDATION_FAILED', message: 'Method overrides (X-HTTP-Method-Override, _method) are not allowed for agents. Use the HTTP method itself.', requestId: req.id } }) };
    }
    try { await d.tenantLimiter.check(p.tenantId, 'agent'); } catch (e) { return { reply: reply.status(429).send({ error: { code: 'RATE_LIMITED', message: (e as Error).message, requestId: req.id } }) }; }
    const action = agentAction(req.method);
    const decision = await decideAgent(d, p, ap, action, req.clientIp, { method: req.method, path });
    const base = { tenantId: p.tenantId, actor: { type: 'agent' as const, id: p.agentId, label: p.agentName }, sourceIp: req.clientIp, requestId: req.id, target: { type: 'application', id: ap.id, label: ap.name } };
    const details = { method: req.method, path: redactQuery(path).slice(0, 500), policy: decision.matchedPolicyId, ...(p.delegation ? { onBehalfOf: p.delegation.userEmail, delegationId: p.delegation.id } : {}) };
    const deny = async (status: number, code: string, message: string) => {
      if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE)) await audit.record({ ...base, action: 'agent.request', result: 'denied', reason: message, details: { ...details, code } });
      const suspended = await d.agentGuard.denied(p, code);
      return { reply: reply.status(status).send({ error: { code: status === 429 ? 'RATE_LIMITED' : status === 503 ? 'CONNECTOR_UNAVAILABLE' : 'ACCESS_DENIED', message, details: { reason: code, ...(suspended ? { agentSuspended: true } : {}) }, requestId: req.id } }) };
    };
    if (!isGranted(decision)) return deny(decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403, decision.code, decision.reasons.join(' '));
    if (!d.agentGuard.take(p.agentId, decision.obligations.requestsPerMinute ?? config.agentRatePerMinute)) return deny(429, 'RATE_LIMITED', 'This agent exceeded its request budget. Slow down.');
    if ((decision.obligations.logRequests ?? 'all') === 'all' || action === 'write') await audit.record({ ...base, action: 'agent.request', result: 'success', details });
    if (Date.now() - (agentSeen.get(p.agentId) ?? 0) > 60_000) { agentSeen.set(p.agentId, Date.now()); void db.query(`UPDATE agents SET last_used_at = now() WHERE id = $1`, [p.agentId]).catch(() => undefined); }
    const facts = p.delegation ? await loadUserFacts(db, p.tenantId, p.delegation.userId) : undefined;
    const recheck = async () => {
      const q = await resolveAgentToken(db, token);
      if (!q) return 'agent token revoked or expired';
      const now = await decideAgent(d, q, await loadApp(ap.public_alias.toLowerCase()) ?? { ...ap, status: 'decommissioned' }, action, req.clientIp, { method: req.method, path });
      return isGranted(now) ? null : now.reasons.at(-1) ?? 'policy';
    };
    return { recheck, idn: {
      principalType: 'agent', userId: p.delegation?.userId ?? '', email: p.delegation?.userEmail ?? '', displayName: p.delegation?.userName ?? '',
      groupIds: (facts?.groups ?? []).join(','), groupNames: Object.values(facts?.groupNames ?? {}).map(encodeURIComponent).join(','),
      authStrength: 'agent', access: decision.outcome, sessionId: p.tokenId, agentId: p.agentId, agentName: p.agentName, isolated: false,
      forwardAuthorization: typeof req.headers['proxy-authorization'] === 'string',
    } };
  };

  // Step (b) of the bound launch: runs on the CONSOLE origin with the console session.
  route(app, { method: 'GET', url: '/api/portal/launch/confirm', summary: 'Confirm an app launch for the signed-in user (bound launch, step 2)', tag: 'Portal', auth: 'none' }, async (req, reply) => {
    const q = req.query as Record<string, string>;
    if (!req.auth || req.auth.state !== 'active') return reply.redirect(`${config.webOrigin}/login?next=${encodeURIComponent(req.url)}`);
    const row = q.code ? await db.one<{ id: string; user_id: string; alias: string; name: string; tenant_id: string }>(
      `SELECT s.id, s.user_id, a.public_alias AS alias, a.name, s.tenant_id FROM access_sessions s JOIN applications a ON a.id = s.application_id
        WHERE s.launch_code_hash = $1 AND s.launch_code_expires_at > now() AND s.launch_nonce_hash IS NOT NULL AND s.terminated_at IS NULL AND s.expires_at > now()`, [sha256(q.code)]) : undefined;
    if (!row) return reply.status(400).type('text/html').send(denyPage('This launch link has expired', { reasons: ['App launch links work once, for a short time.'], remediation: ['Open the app again from your portal.'] }, req.id, config.webOrigin));
    if (row.user_id !== req.auth.userId) {
      // Possible fixation attempt: end the whole access session, not just this launch.
      await db.query(`UPDATE access_sessions SET launch_code_hash = NULL, launch_nonce_hash = NULL, terminated_at = now(), termination_reason = 'launch link opened by another account' WHERE id = $1`, [row.id]);
      await audit.record({ ...auditBase(req), action: 'session.launch_mismatch', result: 'denied', target: { type: 'application', label: row.name }, reason: 'A launch link created for another account was opened (possible session-fixation attempt).' });
      return reply.status(403).type('text/html').send(denyPage('This link was created for someone else', { reasons: ['App launch links only work for the person who requested them.'], remediation: ['Open the app from your own portal. If someone sent you this link, report it to your security team.'] }, req.id, config.webOrigin));
    }
    const code2 = newToken('dnbl');
    await db.query(`UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '60 seconds' WHERE id = $1`, [row.id, sha256(code2)]);
    return reply.redirect(`${appOrigin(config, row.alias)}/__dnb/finish?code=${encodeURIComponent(code2)}&next=${encodeURIComponent(safeRelativePath(q.next) ?? '/')}`);
  });

  // Legacy/same-origin links: /a/<alias>/… on the console origin just starts a portal launch.
  route(app, { method: 'GET', url: '/a/:alias/*', summary: 'Legacy app link: redirects to a portal launch', tag: 'Portal', auth: 'none' }, async (req, reply) => {
    const alias = (req.params.alias ?? '').toLowerCase();
    const next = safeRelativePath('/' + ((req.params as Record<string, string>)['*'] ?? '')) ?? '/';
    return reply.redirect(`/portal?launch=${encodeURIComponent(alias)}&next=${encodeURIComponent(next)}`);
  });
  app.get('/a/:alias', async (req, reply) => reply.redirect(`/portal?launch=${encodeURIComponent((req.params as { alias: string }).alias)}`));

  await app.register(async (proxy) => {
    proxy.removeAllContentTypeParsers();
    // Request bodies are NOT buffered: the raw stream is handed to the handler (streaming uploads).
    proxy.addContentTypeParser('*', (_req, payload, done) => done(null, payload));

    const relaunch = (reply: FastifyReply, alias: string, path: string) =>
      reply.redirect(`${config.webOrigin}/portal?launch=${encodeURIComponent(alias)}&next=${encodeURIComponent((path.length <= 2000 ? safeRelativePath(path) : null) ?? '/')}`);

    const handler = async (req: FastifyRequest<{ Params: { alias: string; '*': string } }>, reply: FastifyReply) => {
      reply.removeHeader('content-security-policy'); // the app supplies its own CSP on its own origin
      const alias = req.params.alias.toLowerCase();
      // Only reachable through the Host-based rewrite; a console-origin request to /__dnb_app is refused.
      if (aliasFromHost(config, req.headers.host) !== alias) return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
      const rest = '/' + (req.params['*'] ?? '');
      // Forward the RAW (still percent-encoded) path: route params are decoded, which would turn
      // %3F into a query, %2F into a separator, %2e%2e into a traversal and %0d%0a into raw CR/LF.
      const prefix = `/__dnb_app/${req.params.alias}`;
      // req.url is the original request target (Host-routed) or the internal /__dnb_app/<alias>/… form.
      const rawTarget = req.url.toLowerCase().startsWith(prefix) ? req.url.slice(prefix.length) || '/' : req.url;
      if (!rawTarget.startsWith('/') || /[\u0000-\u0020\u007f-\uffff#]/.test(rawTarget)) { // browsers never send '#'; servers that strip it would see another path
        return reply.status(400).type('text/html').send(denyPage('Bad request', { reasons: ['The address contains characters that are not allowed.'], remediation: ['Check the link and try again.'] }, req.id, config.webOrigin));
      }
      const ap = await loadApp(alias);
      if (!ap) {
        const stray = agentTokenOf(req); const p = stray ? await resolveAgentToken(db, stray) : undefined;
        if (p) { scopeToTenant(p.tenantId); await strayAgent(req, p, 'UNKNOWN_APP', `There is no application called ${alias.slice(0, 60)}.`); }
      }
      if (!ap) return reply.status(404).type('text/html').send(denyPage('Application not found', { reasons: ['There is no application at this address.'], remediation: ['Open the app from your portal.'] }, req.id, config.webOrigin));

      // 1. Launch, bound to the requesting browser AND user (prevents login-CSRF / session fixation with
      //    a forwarded launch link):
      //    a) /__dnb/start?code=C1  (app origin): set a nonce cookie N, bounce to the console;
      //    b) console /api/portal/launch/confirm?code=C1: the SAME user must be signed in → mint C2 bound to N;
      //    c) /__dnb/finish?code=C2 (app origin): requires cookie N → issue the app-session cookie.
      if (rest === '/__dnb/start') {
        const q = req.query as Record<string, string>;
        // Single use, and the code is SWAPPED: the confirm step needs C1', which only this browser's
        // redirect carries. Someone who knows C1 (e.g. who sent the victim this link) can no longer
        // confirm it with their own console session and bind the victim's browser to their session.
        const nonce = newToken('dnbn'); const code1b = newToken('dnbl');
        const row = q.code ? await db.one<{ id: string }>(
          `UPDATE access_sessions SET launch_nonce_hash = $3, launch_code_hash = $4, launch_code_expires_at = now() + interval '60 seconds'
            WHERE launch_code_hash = $1 AND launch_nonce_hash IS NULL AND launch_code_expires_at > now() AND terminated_at IS NULL AND expires_at > now() AND application_id = $2 RETURNING id`,
          [sha256(q.code), ap.id, sha256(nonce), sha256(code1b)]) : undefined;
        if (!row) return relaunch(reply, alias, '/');
        reply.setCookie(LAUNCH_COOKIE, nonce, { path: '/', httpOnly: true, sameSite: 'lax', secure, maxAge: 120 });
        return reply.redirect(`${config.webOrigin}/api/portal/launch/confirm?code=${encodeURIComponent(code1b)}&next=${encodeURIComponent(safeRelativePath(q.next) ?? '/')}`);
      }
      if (rest === '/__dnb/finish') {
        const q = req.query as Record<string, string>;
        const nonce = req.cookies[LAUNCH_COOKIE];
        const row = q.code && nonce ? await db.one<{ id: string }>(
          `SELECT id FROM access_sessions WHERE launch_code_hash = $1 AND launch_nonce_hash = $2 AND launch_code_expires_at > now() AND terminated_at IS NULL AND expires_at > now() AND application_id = $3`,
          [sha256(q.code), sha256(nonce), ap.id]) : undefined;
        reply.clearCookie(LAUNCH_COOKIE, clearOpts(config));
        if (!row) return relaunch(reply, alias, '/');
        const token = newToken('dnbapp');
        await db.query(`UPDATE access_sessions SET token_hash = $2, launch_code_hash = NULL, launch_code_expires_at = NULL, launch_nonce_hash = NULL WHERE id = $1`, [row.id, sha256(token)]);
        reply.setCookie(APP_COOKIE, token, { path: '/', httpOnly: true, sameSite: 'lax', secure, maxAge: config.accessSessionMinutes * 60 });
        return reply.redirect(safeRelativePath(q.next) ?? '/');
      }

      // 2a. Agents (service accounts / AI agents): OAuth bearer token in Proxy-Authorization (preferred:
      //     the app's own Authorization header then passes through untouched) or in Authorization.
      const agentToken = agentTokenOf(req);
      /** Is this still allowed? Asked again while a request lasts: downloads and event streams can run for hours. */
      let recheck: () => Promise<string | null>;
      let idn: Identity;
      if (agentToken) {
        const gate = await agentGate(req, reply, ap, agentToken, rawTarget);
        if ('reply' in gate) return gate.reply;
        idn = gate.idn; recheck = gate.recheck;
      } else {
        // 2. Authenticate the app-origin session (and the portal session it belongs to).
        const tok = req.cookies[APP_COOKIE];
        // Cached per app session (authCache): termination, logout, user/role/tenant changes invalidate it
        // instantly; both expiries are still checked on every request.
        const loadAppSession = async () => tok ? await authCache(db).get(`as:${sha256(tok)}:${ap.id}`, async () => {
          const row = await db.one<{ id: string; device_id: string | null; tenant_id: string; user_id: string; user_session_id: string; email: string; display_name: string; status: string; auth_strength: string; us_created: Date; s_exp: Date; us_exp: Date; break_glass: boolean }>(
            `SELECT s.id, s.device_id, s.tenant_id, s.user_id, s.user_session_id, u.email, u.display_name, u.status, us.auth_strength, us.break_glass, us.created_at AS us_created, s.expires_at AS s_exp, us.expires_at AS us_exp
               FROM access_sessions s JOIN users u ON u.id = s.user_id JOIN user_sessions us ON us.id = s.user_session_id
               JOIN tenants tn ON tn.id = s.tenant_id AND tn.status = 'active'
              WHERE s.token_hash = $1 AND s.application_id = $2 AND s.terminated_at IS NULL AND s.expires_at > now()
                AND us.revoked_at IS NULL AND us.expires_at > now() AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(tok), ap.id]);
          if (!row) return undefined;
          const roles = (await db.query<{ role_key: string }>('SELECT role_key FROM role_assignments WHERE user_id = $1', [row.user_id])).map((r) => r.role_key);
          return { row, roles };
        }, (v) => v.row.tenant_id) : undefined;
        const loaded = await loadAppSession();
        const now = Date.now();
        const sess = loaded && new Date(loaded.row.s_exp).getTime() > now && new Date(loaded.row.us_exp).getTime() > now ? loaded.row : undefined;
        if (sess && sess.tenant_id === ap.tenant_id) {
          scopeToTenant(sess.tenant_id);
          try { await d.tenantLimiter.check(sess.tenant_id); } catch { return reply.status(429).type('text/html').send(denyPage('Too many requests', { reasons: ['Your organization has reached its request limit.'], remediation: ['Wait a moment and try again.'] }, req.id, config.webOrigin)); }
          if (!d.limiter.take(`as:${sess.id}`, config.appSessionRatePerMinute)) return reply.status(429).type('text/html').send(denyPage('Too many requests', { reasons: ['This app session is sending too many requests.'], remediation: ['Wait a minute and try again.'] }, req.id, config.webOrigin));
        }
        if (!sess || sess.tenant_id !== ap.tenant_id) {
          reply.clearCookie(APP_COOKIE, clearOpts(config));
          return relaunch(reply, alias, rawTarget); // raw: decoding would turn %2F or %3F into another address
        }
        const roles = loaded!.roles;
        const a: AuthContext = { tenantId: sess.tenant_id, userId: sess.user_id, email: sess.email, displayName: sess.display_name, roles, sessionId: sess.user_session_id, authStrength: sess.auth_strength as AuthContext['authStrength'], sessionCreatedAt: new Date(sess.us_created).toISOString(), state: 'active', breakGlass: !!sess.break_glass };
        req.auth = a;
        const loadDevice = async () => sess.device_id ? (await authCache(db).get(`dev:${sess.device_id}`, () => db.one<DeviceRow & { tenant_id: string }>(`SELECT * FROM devices WHERE id = $1 AND deleted_at IS NULL`, [sess.device_id]), (v) => v.tenant_id)) ?? null : null;
        const device = await loadDevice();

        // 2b. Browser ↔ device proof (posture "require browser certificate"): the browser must present
        //     this device's certificate via mutual TLS at the ingress. A copied device cookie or claim
        //     link on another machine has no private key, so it is refused here.
        if ((await getSettings(db, sess.tenant_id)).posture.requireBrowserCertificate) {
          const fp = await presentedFingerprint(req, sess.tenant_id);
          const dv = device as (DeviceRow & { cert_fingerprint?: string | null; prev_cert_fingerprint?: string | null; prev_cert_valid_until?: string | null }) | null;
          const ok = !!dv && !!fp && (fp === dv.cert_fingerprint || (fp === dv.prev_cert_fingerprint && !!dv.prev_cert_valid_until && new Date(dv.prev_cert_valid_until) > new Date()));
          if (!ok) {
            await audit.record({ ...auditBase(req), action: 'access.browser_certificate_refused', result: 'denied', target: { type: 'application', id: ap.id, label: ap.name }, deviceId: dv?.id ?? null,
              reason: !fp ? 'No valid device certificate presented by the browser' : !dv ? 'No device bound to this browser' : 'Browser presented a certificate of a different device' });
            return reply.status(403).type('text/html').send(denyPage(`${ap.name} needs your device`, {
              reasons: ['This browser could not prove it runs on your enrolled device (no matching device certificate).'],
              remediation: ['Use a browser on the device you enrolled, where your IT team or the device agent installed its certificate.', 'If you just renewed or re-enrolled the device, restart the browser.'],
            }, req.id, config.webOrigin));
          }
        }

        // 3. Continuous verification (cached ≤30 s per session and action).
        // A GET that asks the app to treat it as a DELETE is a write.
        const action = (req.method === 'GET' || req.method === 'HEAD') && !overridesMethod(req.headers, rawTarget) ? 'read' : 'write';
        // The country is part of the key: a stolen session used from a blocked country must not live on the owner's decision.
        const cacheKey = `${sess.id}:${action}:${country(d, req) ?? ''}`;
        const cached = verifyCache.get(cacheKey);
        const gen = authCache(db).gen(sess.tenant_id); // any policy/user/device change → re-evaluate now
        let decision: Decision;
        if (cached && cached.gen === gen && Date.now() - cached.at < REVERIFY_MS) decision = cached.decision;
        else {
          decision = (await decideFor(req, a, ap, action, false, device)).decision;
          if (verifyCache.size > 100_000) verifyCache.clear();
          verifyCache.set(cacheKey, { at: Date.now(), decision, gen });
        }
        const isolated = decision.outcome === 'BROWSER_ISOLATION';
        const readOnly = decision.outcome === 'ALLOW_READ_ONLY' || isolated;
        if (!isGranted(decision) || (readOnly && action === 'write')) {
          // A write refused by a read-only/isolated grant is not a reason to end the session.
          const keepSession = (decision.obligations.readOnly || readOnly) && action === 'write';
          if (!keepSession) {
            await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'policy', termination_reason = $2 WHERE id = $1 AND terminated_at IS NULL`, [sess.id, `re-evaluation: ${decision.code}`]);
            verifyCache.delete(cacheKey);
            await audit.record({ ...auditBase(req), action: 'session.terminated', result: 'denied', target: { type: 'application', id: ap.id, label: ap.name }, reason: `Continuous verification failed: ${decision.reasons.join(' ')}`, details: { accessSessionId: sess.id, code: decision.code } });
          }
          const view = keepSession ? { reasons: ['Your access to this application is read-only.'], remediation: ['Request write access from the application owner.'] } : decision;
          return reply.status(decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403).type('text/html').send(denyPage(`You can't do that in ${ap.name}`, view, req.id, config.webOrigin, (await getSettings(db, sess.tenant_id)).supportContact));
        }
        // At most one activity write per session every 30 s (no DB round trip on every proxied request).
        if ((lastActivity.get(sess.id) ?? 0) < Date.now() - 30_000) {
          if (lastActivity.size > 100_000) lastActivity.clear();
          lastActivity.set(sess.id, Date.now());
          void db.query(`UPDATE access_sessions SET last_activity_at = now() WHERE id = $1 AND last_activity_at < now() - interval '30 seconds'`, [sess.id]).catch(() => undefined);
        }
        recheck = async () => {
          const still = await loadAppSession();
          if (!still || new Date(still.row.s_exp).getTime() <= Date.now() || new Date(still.row.us_exp).getTime() <= Date.now()) return 'access session ended';
          const again = (await decideFor(req, { ...a, roles: still.roles }, await loadApp(alias) ?? { ...ap, status: 'decommissioned' }, action, false, await loadDevice())).decision;
          return isGranted(again) && (action === 'read' || again.outcome === 'ALLOW') ? null : again.reasons.at(-1) ?? 'policy';
        };
        const facts = await loadUserFacts(db, a.tenantId, a.userId);
        idn = { principalType: 'user', userId: a.userId, email: a.email, displayName: a.displayName, groupIds: (facts?.groups ?? []).join(','), groupNames: Object.values(facts?.groupNames ?? {}).map(encodeURIComponent).join(','),
          authStrength: a.authStrength, access: decision.outcome, sessionId: sess.id, agentId: '', agentName: '', isolated, forwardAuthorization: false };
      }

      // 3b. At the same time: each request may hold a megabyte of body and a connection to the app.
      const isAgent = idn.principalType === 'agent';
      const release = inFlight.takeAll(isAgent ? [[`a:${idn.agentId}`, MAX_AGENT_REQUESTS], [`ta:${ap.tenant_id}`, MAX_ALL_AGENTS_REQUESTS]] : [[`u:${idn.userId}`, MAX_PERSON_REQUESTS]]);
      if (!release) {
        return isAgent ? reply.status(429).send({ error: { code: 'RATE_LIMITED', message: 'Too many requests at the same time. Wait for some to finish.', requestId: req.id } })
          : reply.status(429).type('text/html').send(denyPage('Too many requests', { reasons: ['Too many of your requests are running at the same time.'], remediation: ['Close some tabs or wait for downloads to finish, then try again.'] }, req.id, config.webOrigin));
      }
      // 3c. While it runs: the kill switch ends agents' transfers at once; everything else is asked again regularly.
      const cut = (why: string) => {
        if (reply.raw.destroyed || reply.raw.writableFinished) return;
        req.log.info({ app: ap.id, why }, 'transfer ended: access was withdrawn');
        reply.raw.destroy();
      };
      let failures = 0;
      const timer = setInterval(() => void recheck().then((why) => { failures = 0; if (why !== null) cut(why); }, (e: Error) => {
        req.log.warn({ err: e }, 're-verification of a running request failed');
        if (++failures >= RECHECK_FAILURES_TOLERATED) cut('re-verification failed');
      }), Math.max(1000, REVERIFY_MS));
      const untrack = isAgent ? d.agentGuard.track(idn.agentId, () => cut('agent stopped')) : () => undefined;
      const over = () => { clearInterval(timer); untrack(); release(); };
      reply.raw.once('close', over); reply.raw.once('finish', over);

      // 4. Request body: small bodies are buffered (so the signature can cover their hash); larger ones
      //    stream through untouched and are marked UNSIGNED-PAYLOAD (cf. AWS SigV4).
      if (!ap.connector_group_id) return reply.status(503).type('text/html').send(denyPage(`${ap.name} is unavailable`, { reasons: ['No connector group is assigned to this application.'], remediation: ['Contact the application owner.'] }, req.id, config.webOrigin));
      const declared = Number(req.headers['content-length'] ?? 0);
      if (declared > MAX_UPLOAD) return reply.status(413).type('text/html').send(denyPage('Upload too large', { reasons: [`Uploads are limited to ${Math.round(MAX_UPLOAD / 1048576)} MB.`], remediation: ['Contact your administrator if you need to send larger files.'] }, req.id, config.webOrigin));
      let bodyBuf: Buffer | undefined;
      let bodyStream: Readable | undefined;
      const src = req.body as Readable | undefined;
      if (src && typeof src.pipe === 'function') {
        const head = await readUpTo(src, SIGNED_BODY_LIMIT);
        if (head.ended) bodyBuf = Buffer.concat(head.chunks);
        else bodyStream = Readable.from(limitBytes(head.chunks, src, MAX_UPLOAD));
      }

      // 5. Identity headers. (Header values are ASCII: an internationalised address is percent-encoded, not a 500.)
      idn.email = asciiHeader(idn.email);
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (!dropFromClient(k) && typeof v === 'string') headers[k] = v;
      // The broker states the client address itself (apps often trust these for allowlists and audit).
      headers['x-forwarded-for'] = req.clientIp; headers['x-real-ip'] = req.clientIp;
      // Agents authenticated via Proxy-Authorization keep the app's own credential (e.g. an API key).
      if (idn.forwardAuthorization && typeof req.headers.authorization === 'string') headers.authorization = req.headers.authorization;
      const upstreamCookies = (req.headers.cookie ?? '').split(';').map((c) => c.trim()).filter((c) => c && !PLATFORM_COOKIE_RE.test(c));
      if (upstreamCookies.length) headers.cookie = upstreamCookies.join('; ');
      const path = rawTarget; // exactly what the browser sent (path + query), never decoded
      const ts = Math.floor(Date.now() / 1000).toString();
      Object.assign(headers, {
        'x-dnb-principal-type': idn.principalType, ...(idn.agentId ? { 'x-dnb-agent-id': idn.agentId, 'x-dnb-agent-name': encodeURIComponent(idn.agentName) } : {}),
        'x-dnb-user-id': idn.userId, 'x-dnb-user-email': idn.email, 'x-dnb-groups': idn.groupNames, 'x-dnb-group-ids': idn.groupIds, 'x-dnb-user-name': encodeURIComponent(idn.displayName),
        'x-dnb-session': idn.sessionId, 'x-dnb-auth-strength': idn.authStrength, 'x-dnb-request-id': req.id, 'x-dnb-timestamp': ts,
        'x-dnb-access': idn.access, 'x-dnb-header-version': '2', // groups and names are percent-encoded; group ids are canonical
        'x-forwarded-proto': secure ? 'https' : 'http', 'x-forwarded-host': String(req.headers.host ?? ''),
      });
      if (ap.signing_secret_enc) {
        const key = await d.keys.decrypt(ap.tenant_id, 'app.signing_secret', ap.signing_secret_enc);
        // v2 binds every identity header, so a captured signature cannot be replayed with other groups/email,
        // and the body hash, so it cannot be replayed with another body.
        headers['x-dnb-content-sha256'] = bodyStream ? 'UNSIGNED-PAYLOAD' : sha256(bodyBuf ?? Buffer.alloc(0));
        const canonical = [ts, idn.userId, idn.email, headers['x-dnb-group-ids'], headers['x-dnb-groups'], headers['x-dnb-auth-strength'], headers['x-dnb-access'], idn.sessionId, req.method, path, headers['x-dnb-content-sha256'], idn.principalType, idn.agentId].join('\n');
        headers['x-dnb-signature'] = 'v2=' + createHmac('sha256', key).update(canonical).digest('hex');
      }

      // Shared response post-processing (both data paths).
      const respondHeaders = (h: Record<string, string | string[] | undefined>, decoded: boolean): FastifyReply | undefined => {
        // Ours are for the console. On an app's pages no-referrer makes browsers send `Origin: null` with form posts
        // (the app's CSRF check fails), and the cross-origin policies break its sign-in popups and shared assets.
        for (const k of ['referrer-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'origin-agent-cluster']) reply.removeHeader(k);
        for (const [k, v] of Object.entries(h)) {
          const lk = k.toLowerCase();
          if (v === undefined || HOP.has(lk) || lk === 'set-cookie' || (decoded && lk === 'content-encoding')) continue;
          if (lk === 'location') reply.header(k, rewriteLocation(String(v), ap));
          else reply.header(k, v);
        }
        // Upstream cookies stay host-only on the app origin and may not shadow platform cookies.
        // Rebuilt attribute by attribute: browsers trim spaces around attribute names (`; Domain =x`),
        // so a regex on `domain=` is not enough to keep cookies host-only.
        const cookies = ([] as string[]).concat(h['set-cookie'] ?? []).filter((c) => !PLATFORM_COOKIE_RE.test(c))
          .map((c) => c.split(';').filter((part, i) => i === 0 || part.split('=')[0]!.trim().toLowerCase() !== 'domain').join(';'));
        if (cookies.length) reply.header('set-cookie', cookies);
        if (idn.isolated) {
          // Until a remote browser isolation service is integrated: read-only, no downloads, no caching.
          if (/attachment/i.test(String(h['content-disposition'] ?? ''))) {
            reply.removeHeader('content-length'); reply.removeHeader('content-type'); reply.removeHeader('content-disposition'); reply.removeHeader('content-encoding');
            return reply.status(403).type('text/html').send(denyPage('Downloads are blocked', { reasons: ['Your device is not managed, so this app is available in restricted (isolated) mode, which blocks downloads.'], remediation: ['Use a managed, healthy device for full access.'] }, req.id, config.webOrigin));
          }
          reply.header('cache-control', 'no-store');
        }
        return undefined;
      };
      const unavailable = (why: string, status = 502) => reply.status(status).type('text/html').send(denyPage(`${ap.name} did not respond`, { reasons: [why], remediation: ['Try again shortly. If this continues, contact the application owner.'] }, req.id, config.webOrigin));

      // 6a. Streaming data path (default): HTTP/1.1 over a flow-controlled tunnel stream.
      const group = ap.connector_group_id;
      const streamable = streams.connected(group).length > 0 || (await d.cluster.ownersCached(group, 'stream')).length > 0;
      if (streamable) {
        // Per-principal pool: a person, or an agent (plus the user it acts for). Never shared.
        const principal = idn.principalType === 'agent' ? `a:${idn.agentId}:${idn.userId}` : `u:${idn.userId}`;
        const agent = webAgents.get(group, ap.id, ap.internal_host, ap.internal_port, ap.protocol === 'https', principal);
        const upstream = (ap.protocol === 'https' ? httpsRequest : httpRequest)({
          agent, host: ap.internal_host, port: ap.internal_port, method: req.method, path,
          headers: { ...headers, host: `${ap.internal_host}:${ap.internal_port}`, ...(bodyBuf ? { 'content-length': String(bodyBuf.length) } : {}) },
          timeout: UPSTREAM_IDLE_MS,
        });
        // Browser went away → abort upstream. (Watch the RESPONSE: IncomingMessage 'close' fires as soon as the
        // request body has been read, which would kill every streamed upload.)
        reply.raw.once('close', () => { if (!reply.raw.writableFinished) upstream.destroy(); });
        try {
          const res = await new Promise<IncomingMessage>((resolve, reject) => {
            upstream.once('response', resolve);
            upstream.once('error', reject);
            // Neither a response nor an error: a "101 Switching Protocols" nobody asked for would hang the request forever.
            upstream.once('upgrade', (_res, socket) => { socket.destroy(); reject(new Error('the application switched protocols without being asked')); });
            upstream.once('timeout', () => upstream.destroy(Object.assign(new Error('upstream timed out'), { code: 'ETIMEDOUT' })));
            if (bodyStream) { bodyStream.on('error', (e) => upstream.destroy(e)); bodyStream.pipe(upstream); }
            else upstream.end(bodyBuf);
          });
          metrics.tunnelRequests.inc({ result: 'ok' });
          const blocked = respondHeaders(res.headers, false);
          if (blocked) { res.destroy(); return blocked; }
          reply.status(res.statusCode ?? 502);
          return reply.send(res);
        } catch (e) {
          const err = e as NodeJS.ErrnoException;
          metrics.tunnelRequests.inc({ result: err.code === 'ETIMEDOUT' ? 'timeout' : 'error' });
          if (err.code === 'DNB_UPLOAD_TOO_LARGE') return reply.status(413).type('text/html').send(denyPage('Upload too large', { reasons: [`Uploads are limited to ${Math.round(MAX_UPLOAD / 1048576)} MB.`], remediation: ['Contact your administrator if you need to send larger files.'] }, req.id, config.webOrigin));
          if (err.code === 'ETIMEDOUT') return reply.status(504).type('text/html').send(denyPage(`${ap.name} timed out`, { reasons: ['The application did not answer in time.'], remediation: ['Try again in a moment.'] }, req.id, config.webOrigin));
          // Details (internal host, port, TLS names) go to the log, not to the user's browser.
          if (!(err instanceof NoStreamError)) { const f = upstreamFailure(err.code, req.id); req.log.warn({ err: err.message, code: err.code, app: ap.id }, f.log); return unavailable(f.user); }
          // The stream channel went away between the check and the open: fall through to long-poll.
        }
      }

      // 6b. Fallback: long-poll job relay (connectors without a stream channel). Buffered, ≤ 10 MiB.
      if (bodyStream) return unavailable('Large uploads need a connector with a streaming channel (update the connector).', 503);
      try {
        const r = await hub.dispatch(group, { kind: 'http', appId: ap.id, target: { host: ap.internal_host, port: ap.internal_port, protocol: ap.protocol }, method: req.method, path, headers, bodyB64: bodyBuf?.length ? bodyBuf.toString('base64') : undefined }, 20_000);
        metrics.tunnelRequests.inc({ result: r.ok ? 'ok' : 'upstream_error' });
        if (!r.ok) { req.log.warn({ err: r.error, app: ap.id }, 'connector could not reach app'); return unavailable(`The connector could not reach the application. Quote request ID ${req.id} to IT.`); }
        const blocked = respondHeaders({ ...(r.headers ?? {}), 'set-cookie': r.setCookies ?? (r.headers?.['set-cookie'] ? [r.headers['set-cookie']] : []) }, true);
        if (blocked) return blocked;
        return reply.status(r.status ?? 200).send(r.bodyB64 ? Buffer.from(r.bodyB64, 'base64') : '');
      } catch (e) {
        metrics.tunnelRequests.inc({ result: e instanceof TunnelTimeoutError ? 'timeout' : 'error' });
        return reply.status(504).type('text/html').send(denyPage(`${ap.name} timed out`, { reasons: ['The connector did not answer in time.'], remediation: ['Try again in a moment.'] }, req.id, config.webOrigin));
      }
    };
    proxy.all('/__dnb_app/:alias', handler as never);
    proxy.all('/__dnb_app/:alias/*', handler);
  });
}

/** Same-origin relative path only ("/x?y"), never "//host", "\\", control characters or schemes. */
export function safeRelativePath(p: string | undefined | null): string | null {
  if (!p || !p.startsWith('/') || /[\u0000-\u001f\u007f\s\\]/.test(p) || p.startsWith('//')) return null;
  try {
    const u = new URL(p, 'http://x.invalid');
    if (u.host !== 'x.invalid') return null;
    const out = u.pathname + u.search + u.hash;
    // Normalisation can CREATE a protocol-relative path ("/.//evil.com" → "//evil.com"): re-check it.
    return out.startsWith('//') || out.startsWith('/\\') ? null : out;
  } catch { return null; }
}

/** A header name as CGI-style servers compare it (`X_DNB_Groups` = `x.dnb.groups` = `x-dnb-groups`). */
export const headerKey = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, '-');

const METHOD_OVERRIDE = new Set(['x-http-method-override', 'x-http-method', 'x-method-override']);
/** Does the request ask the app to act as if it had another HTTP method (Rails, Laravel, Symfony, Express, Spring...)? */
export function overridesMethod(headers: Record<string, unknown>, target: string): boolean {
  if (Object.keys(headers).some((k) => METHOD_OVERRIDE.has(headerKey(k)))) return true;
  const i = target.indexOf('?');
  return i >= 0 && [...new URLSearchParams(target.slice(i + 1)).keys()].some((k) => k.toLowerCase() === '_method');
}

export const asciiHeader = (s: string) => (/[^\x20-\x7e]/.test(s) ? encodeURIComponent(s) : s);

/** Redirects to the app's own internal address become relative (the app's public origin). */
export function rewriteLocation(loc: string, ap: Pick<AppFacts, 'internal_host' | 'internal_port'>): string {
  // Already relative ("login.html", "?page=2", "/x"): the browser resolves it against the page it requested.
  if (!/^([a-z][a-z0-9+.-]*:|[/\\]{2})/i.test(loc)) return loc;
  const norm = (h: string) => h.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  try {
    const u = new URL(loc, `http://${ap.internal_host.includes(':') ? `[${ap.internal_host}]` : ap.internal_host}:${ap.internal_port}`);
    // Host names are case-insensitive and may carry a trailing dot; the port may be implicit or explicit.
    if (norm(u.hostname) === norm(ap.internal_host)) return `${u.pathname.startsWith('//') ? '/.' : ''}${u.pathname}${u.search}${u.hash}`; // "//x" would be another host
  } catch { /* fallthrough */ }
  return loc;
}

/** What to log (for IT) and what to show the user when the connector path to the app fails. */
export function upstreamFailure(code: string | undefined, requestId: string): { log: string; user: string } {
  if (code && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO|ERR_TLS|ALTNAME/.test(code)) {
    return {
      log: `upstream TLS certificate not trusted (${code}): if the app uses an internal CA, add it to the gateway with NODE_EXTRA_CA_CERTS, and check that the certificate names the app's internal host`,
      user: `The application's security certificate is not trusted by the access gateway. Quote request ID ${requestId} to IT.`,
    };
  }
  return { log: 'connector could not reach app', user: `The connector could not reach the application. Quote request ID ${requestId} to IT.` };
}
