import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { createHmac } from 'node:crypto';
import type { Decision } from '@zt/policy';
import { DEVICE_COOKIE, type AppDeps } from '../app.ts';
import { decrypt, newId, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requireAuth, route, type AuthContext } from '../lib/http.ts';
import { isGranted } from '../services/access.ts';
import { loadUserFacts, type AppFacts, type DeviceRow } from '../services/context.ts';
import { TunnelTimeoutError } from '../services/tunnel.ts';

/** Resolve the caller's current device from the HttpOnly device cookie (must belong to the user). */
export async function currentDevice(d: AppDeps, req: FastifyRequest, userId: string): Promise<DeviceRow | null> {
  const t = req.cookies[DEVICE_COOKIE];
  if (!t) return null;
  return (await d.db.one<DeviceRow>(`SELECT * FROM devices WHERE token_hash = $1 AND user_id = $2 AND deleted_at IS NULL`, [sha256(t), userId])) ?? null;
}

/** Country from a trusted edge header (only when behind a trusted proxy), else a demo override. */
function country(d: AppDeps, req: FastifyRequest): string | undefined {
  if (d.config.trustProxy) { const h = req.headers['x-zt-geo-country']; if (typeof h === 'string' && /^[A-Z]{2}$/i.test(h)) return h.toUpperCase(); }
  if (d.config.demoMode) { const c = req.cookies.zt_demo_country; if (c && /^[A-Z]{2}$/.test(c)) return c; }
  return undefined;
}

const ERROR_FOR: Partial<Record<Decision['code'], string>> = {
  MFA_REQUIRED: 'MFA_REQUIRED', STEP_UP_REQUIRED: 'MFA_REQUIRED', DEVICE_NOT_REGISTERED: 'DEVICE_POSTURE_FAILED', DEVICE_UNMANAGED: 'DEVICE_POSTURE_FAILED',
  DEVICE_POSTURE_FAILED: 'DEVICE_POSTURE_FAILED', CONNECTOR_UNAVAILABLE: 'CONNECTOR_UNAVAILABLE',
};

/** End-user-safe view of a decision: reasons and remediation, never the policy trace. */
export const publicDecision = (d: Decision) => ({ outcome: d.outcome, code: d.code, reasons: d.reasons, remediation: d.remediation, obligations: d.obligations });

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

function denyPage(title: string, d: Pick<Decision, 'reasons' | 'remediation'>, requestId: string) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
.c{max-width:520px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;box-shadow:0 1px 3px #0001}h1{font-size:20px;margin:0 0 12px}
ul{padding-left:20px;line-height:1.6}a{color:#4f46e5}small{color:#64748b}@media(prefers-color-scheme:dark){body{background:#0b1120;color:#e2e8f0}.c{background:#111827;border-color:#1f2937}}</style></head>
<body><main class="c"><h1>${esc(title)}</h1><p><strong>Why:</strong></p><ul>${d.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
${d.remediation.length ? `<p><strong>What you can do:</strong></p><ul>${d.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
<p><a href="/portal">Back to my apps</a></p><small>Request ID: ${esc(requestId)}</small></main></body></html>`;
}

export default async function portalRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config, hub, metrics } = d;

  const decideFor = async (req: FastifyRequest, a: AuthContext, appRow: AppFacts, action: 'connect' | 'read' | 'write' = 'connect', audited = true) => {
    const user = await loadUserFacts(db, a.tenantId, a.userId);
    if (!user) throw new AppError('UNAUTHENTICATED', 'Please sign in again.');
    const device = await currentDevice(d, req, a.userId);
    const input = { tenantId: a.tenantId, user, app: appRow, device, authStrength: a.authStrength, sessionStartedAt: a.sessionCreatedAt, ip: req.clientIp, country: country(d, req), action, requestId: req.id };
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
      demoCountry: config.demoMode ? req.cookies.zt_demo_country ?? null : undefined,
    };
  });

  route(app, { method: 'GET', url: '/api/portal/apps', summary: 'Apps for the current user with live access status', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const apps = await db.query<AppFacts & { description: string; icon: string; environment: string }>(`SELECT * FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL ORDER BY name`, [a.tenantId]);
    const items = [];
    for (const ap of apps) {
      const { decision } = await decideFor(req, a, ap, 'connect', false);
      const entitled = !['NOT_ENTITLED', 'EXPLICIT_DENY'].includes(decision.code);
      items.push({
        id: ap.id, name: ap.name, description: ap.description, icon: ap.icon, appType: ap.app_type, sensitivity: ap.sensitivity, environment: ap.environment, alias: ap.public_alias,
        entitled, status: isGranted(decision) ? 'available' : ['REQUIRE_MFA', 'REQUIRE_STEP_UP', 'REQUIRE_MANAGED_DEVICE'].includes(decision.outcome) || ['DEVICE_POSTURE_FAILED', 'DEVICE_NOT_REGISTERED'].includes(decision.code) ? 'action_required' : decision.code === 'CONNECTOR_UNAVAILABLE' ? 'unavailable' : 'denied',
        decision: publicDecision(decision),
      });
    }
    return { items };
  });

  route(app, { method: 'POST', url: '/api/portal/apps/:id/access', summary: 'Request access to an app (policy decision point + session creation)', tag: 'Portal', body: z.object({ action: z.enum(['connect', 'read', 'write']).default('connect') }) }, async (req, reply, { body }) => {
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
    const launch = ap.app_type === 'web'
      ? { kind: 'web', url: `/a/${ap.public_alias}/` }
      : { kind: ap.app_type, stub: true, command: `zt connect ${ap.public_alias} --session ${sessionId} --local-port ${ap.app_type === 'ssh' ? 2222 : ap.app_type === 'database' ? 15432 : 18443}`, note: 'Native TCP tunnelling is delivered by the zt client (roadmap). The session and policy decision are real.' };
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
      if (body.country) reply.setCookie('zt_demo_country', body.country.toUpperCase(), { path: '/', httpOnly: true, sameSite: 'lax' });
      else reply.clearCookie('zt_demo_country', { path: '/' });
      return { ok: true };
    });
  }

  // ---- Identity-aware reverse proxy (Policy Enforcement Point) ---------------------------------
  const verifyCache = new Map<string, { at: number; decision: Decision }>();
  const REVERIFY_MS = 30_000;
  const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length', 'cookie', 'x-csrf-token', 'authorization']);

  await app.register(async (proxy) => {
    proxy.removeAllContentTypeParsers();
    proxy.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: 10 * 1024 * 1024 }, (_req, body, done) => done(null, body));

    const handler = async (req: FastifyRequest<{ Params: { alias: string; '*': string } }>, reply: FastifyReply) => {
      reply.removeHeader('content-security-policy'); // upstream app supplies its own CSP
      const ap = await db.one<AppFacts & { signing_secret_enc: string | null }>(`SELECT * FROM applications WHERE lower(public_alias) = lower($1) AND deleted_at IS NULL AND app_type = 'web'`, [req.params.alias]);
      if (!ap) return reply.status(404).type('text/html').send(denyPage('Application not found', { reasons: ['There is no application at this address.'], remediation: ['Open the app from your portal.'] }, req.id));
      if (!req.auth || req.auth.state !== 'active' || req.auth.tenantId !== (await db.one<{ tenant_id: string }>('SELECT tenant_id FROM applications WHERE id = $1', [ap.id]))?.tenant_id) {
        return reply.redirect(`/login?next=${encodeURIComponent(req.url)}`);
      }
      const a = req.auth;
      let sess = await db.one<{ id: string; device_id: string | null }>(`SELECT id, device_id FROM access_sessions WHERE user_id = $1 AND application_id = $2 AND terminated_at IS NULL AND expires_at > now() AND user_session_id = $3 ORDER BY created_at DESC LIMIT 1`, [a.userId, ap.id, a.sessionId]);
      const action = req.method === 'GET' || req.method === 'HEAD' ? 'read' : 'write';
      let decision: Decision;
      const cacheKey = `${sess?.id}:${action}`;
      const cached = sess ? verifyCache.get(cacheKey) : undefined;
      if (cached && Date.now() - cached.at < REVERIFY_MS) decision = cached.decision;
      else {
        // Continuous verification: re-evaluate policy for every new session and periodically after.
        const r = await decideFor(req, a, ap, action, !sess);
        decision = r.decision;
        if (isGranted(decision) && !sess) sess = { id: await createAccessSession(req, a, ap, decision, r.device?.id ?? null), device_id: r.device?.id ?? null };
        if (sess) verifyCache.set(`${sess.id}:${action}`, { at: Date.now(), decision });
      }
      if (!isGranted(decision)) {
        if (sess) {
          await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'policy', termination_reason = $2 WHERE id = $1 AND terminated_at IS NULL`, [sess.id, `re-evaluation: ${decision.code}`]);
          verifyCache.delete(cacheKey);
          await audit.record({ ...auditBase(req), action: 'session.terminated', result: 'denied', target: { type: 'application', id: ap.id, label: ap.name }, reason: `Continuous verification failed: ${decision.reasons.join(' ')}`, details: { accessSessionId: sess.id, code: decision.code } });
        }
        return reply.status(decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403).type('text/html').send(denyPage(`You can't open ${ap.name} right now`, decision, req.id));
      }
      if (sess) void db.query(`UPDATE access_sessions SET last_activity_at = now() WHERE id = $1 AND last_activity_at < now() - interval '30 seconds'`, [sess.id]).catch(() => undefined);

      // Build the upstream request.
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k) && !k.startsWith('x-zt-') && typeof v === 'string') headers[k] = v;
      const upstreamCookies = (req.headers.cookie ?? '').split(';').map((c) => c.trim()).filter((c) => c && !c.startsWith('zt_'));
      if (upstreamCookies.length) headers.cookie = upstreamCookies.join('; ');
      const path = '/' + (req.params['*'] ?? '') + (req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '');
      const ts = Math.floor(Date.now() / 1000).toString();
      const user = await loadUserFacts(db, a.tenantId, a.userId);
      Object.assign(headers, {
        'x-zt-user-id': a.userId, 'x-zt-user-email': a.email, 'x-zt-groups': Object.values(user?.groupNames ?? {}).join(','),
        'x-zt-session': sess?.id ?? '', 'x-zt-auth-strength': a.authStrength, 'x-zt-request-id': req.id, 'x-zt-timestamp': ts,
        'x-zt-access': decision.outcome, 'x-forwarded-prefix': `/a/${ap.public_alias}`,
      });
      if (ap.signing_secret_enc) {
        const key = decrypt(ap.signing_secret_enc, config.encryptionKey);
        headers['x-zt-signature'] = 'v1=' + createHmac('sha256', key).update(`${ts}.${a.userId}.${req.method}.${path}`).digest('hex');
      }
      if (!ap.connector_group_id) return reply.status(503).type('text/html').send(denyPage(`${ap.name} is unavailable`, { reasons: ['No connector group is assigned to this application.'], remediation: ['Contact the application owner.'] }, req.id));
      try {
        const body = req.body instanceof Buffer && req.body.length ? req.body.toString('base64') : undefined;
        const r = await hub.dispatch(ap.connector_group_id, { kind: 'http', appId: ap.id, target: { host: ap.internal_host, port: ap.internal_port, protocol: ap.protocol }, method: req.method, path, headers, bodyB64: body }, 20_000);
        metrics.tunnelRequests.inc({ result: r.ok ? 'ok' : 'upstream_error' });
        if (!r.ok) return reply.status(502).type('text/html').send(denyPage(`${ap.name} did not respond`, { reasons: [`The connector could not reach the application (${r.error ?? 'unknown error'}).`], remediation: ['Try again shortly. If this continues, contact the application owner.'] }, req.id));
        for (const [k, v] of Object.entries(r.headers ?? {})) {
          const lk = k.toLowerCase();
          if (HOP.has(lk) || lk === 'content-encoding') continue;
          if (lk === 'location') reply.header(k, rewriteLocation(v, ap));
          else if (lk === 'set-cookie') reply.header(k, v.replace(/;\s*path=[^;]*/gi, '') + `; Path=/a/${ap.public_alias}/`);
          else reply.header(k, v);
        }
        return reply.status(r.status ?? 200).send(r.bodyB64 ? Buffer.from(r.bodyB64, 'base64') : '');
      } catch (e) {
        metrics.tunnelRequests.inc({ result: e instanceof TunnelTimeoutError ? 'timeout' : 'error' });
        return reply.status(504).type('text/html').send(denyPage(`${ap.name} timed out`, { reasons: ['The connector did not answer in time.'], remediation: ['Try again in a moment.'] }, req.id));
      }
    };
    proxy.all('/a/:alias', async (req, reply) => reply.redirect(`/a/${(req.params as { alias: string }).alias}/`));
    proxy.all('/a/:alias/*', handler);
  });
}

function rewriteLocation(loc: string, ap: AppFacts): string {
  try {
    const u = new URL(loc, `http://${ap.internal_host}:${ap.internal_port}`);
    if (u.hostname === ap.internal_host) return `/a/${ap.public_alias}${u.pathname}${u.search}`;
  } catch { /* fallthrough */ }
  return loc.startsWith('/') ? `/a/${ap.public_alias}${loc}` : loc;
}
