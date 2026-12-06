import { InFlight } from '../services/rateLimit.ts';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import type { AuthStrength } from '@dnb/shared';
import { newToken, sha256 } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import { route } from '../lib/http.ts';
import { isGranted } from '../services/access.ts';
import { LOGGED_REFUSALS_PER_MINUTE, AGENT_TOKEN_PREFIX, decideAgent, resolveAgentToken } from '../services/agents.ts';
import { closeReason, waitForSocket } from '../services/streams.ts';
import { keepAlive } from '@dnb/shared/keepalive';
import { EventEmitter } from 'node:events';
import { loadUserFacts, type AppFacts, type DeviceRow } from '../services/context.ts';
import { authCache } from '../services/authCache.ts';
import { authenticateConnector, type AuthedConnector } from '../services/connectorAuth.ts';
import { country } from './portal.ts';

/**
 * Native TCP access (SSH, databases, Kubernetes, generic TCP) through outbound-only connectors.
 *
 *  1. Portal access request (policy decision) → access session + 5-minute single-use launch code.
 *  2. `dnb connect <alias> --code …` → POST /api/tunnel/exchange → tunnel credential bound to that
 *     access session (valid until the session ends).
 *  3. Each local TCP connection → WebSocket /api/tunnel/connect (Bearer credential) → policy
 *     re-evaluated → stream opened through a connector of the app's group → bytes piped.
 *  4. While open, the decision is re-checked periodically; a deny, a terminated access session or a
 *     revoked portal session closes the connection.
 */

const WS_CLOSE = { unauthorized: 4401, certificate: 4495, denied: 4403, unavailable: 4503, ended: 4410 } as const;

interface TunnelSession {
  id: string; tenant_id: string; user_id: string; user_session_id: string; device_id: string | null; application_id: string;
  email: string; auth_strength: string; us_created: Date; s_exp: Date; us_exp: Date; break_glass: boolean;
}
/** Consecutive failed re-checks (database unreachable) tolerated before a tunnel fails closed. */
export const RECHECK_FAILURES_TOLERATED = 3;

/** Connections one person or agent may have open at the same time (per replica): each can buffer megabytes. */
export const MAX_TUNNELS = 200;
/** All agents of one organization together. */
export const MAX_AGENT_TUNNELS = 1000;

export default async function tunnelRoutes(app: FastifyInstance) {
  const inFlight = new InFlight();
  const { db, audit, config, streams, access, metrics } = app.deps;
  const recheckMs = Math.max(1, config.reverifySeconds) * 1000;

  const loadSession = (tokenHash: string) => db.one<TunnelSession>(
    `SELECT s.id, s.tenant_id, s.user_id, s.user_session_id, s.device_id, s.application_id, u.email, us.auth_strength, us.break_glass, us.created_at AS us_created,
            s.expires_at AS s_exp, us.expires_at AS us_exp
       FROM access_sessions s JOIN users u ON u.id = s.user_id JOIN user_sessions us ON us.id = s.user_session_id
       JOIN tenants tn ON tn.id = s.tenant_id AND tn.status = 'active'
      WHERE s.token_hash = $1 AND s.terminated_at IS NULL AND s.expires_at > now()
        AND us.revoked_at IS NULL AND us.expires_at > now() AND u.status = 'active' AND u.deleted_at IS NULL`, [tokenHash]);

  /**
   * Periodic re-checks of long-lived tunnels go through the trigger-invalidated auth cache (a revoked
   * session, user, device or policy reaches them at the next re-check), so thousands of tunnels don't each
   * query the database every interval. Expiry is checked here, on every re-check.
   */
  const loadSessionCached = async (tokenHash: string) => {
    const s = await authCache(db).get(`tun:${tokenHash}`, () => loadSession(tokenHash), (v) => v.tenant_id);
    const now = Date.now();
    return s && new Date(s.s_exp).getTime() > now && new Date(s.us_exp).getTime() > now ? s : undefined;
  };
  const decide = async (req: FastifyRequest, s: TunnelSession, ap: AppFacts, audited: boolean) => {
    const user = await loadUserFacts(db, s.tenant_id, s.user_id);
    if (!user) return null;
    const device = s.device_id ? (await authCache(db).get(`dev:${s.device_id}`, () => db.one<DeviceRow & { tenant_id: string }>(`SELECT * FROM devices WHERE id = $1 AND deleted_at IS NULL`, [s.device_id]), (v) => v.tenant_id)) ?? null : null;
    const input = { tenantId: s.tenant_id, user, app: ap, device, authStrength: s.auth_strength as AuthStrength, sessionStartedAt: new Date(s.us_created).toISOString(), ip: req.clientIp, country: country(app.deps, req), action: 'connect' as const, requestId: req.id, breakGlass: !!s.break_glass };
    return (audited ? await access.decide(input) : await access.evaluateOnly(input)).decision;
  };

  // ---- Connector side: persistent multiplexed stream ------------------------------------------
  app.get('/connector/v1/stream', { websocket: true }, async (socket: WebSocket, req) => {
    // Same check as the HTTP connector API: secret, plus the bound client certificate when mTLS is on.
    // A certificate problem is not a revocation: the connector keeps retrying (and renews) instead of stopping.
    let c: AuthedConnector;
    try { c = await authenticateConnector({ db, keys: app.deps.keys, audit, clientCertHeader: config.clientCertHeader, certRequired: config.connectorCertRequired }, req); }
    catch (e) {
      const reason = e instanceof AppError ? (e.details as { reason?: string } | undefined)?.reason : undefined;
      if (reason === 'CONNECTOR_CREDENTIAL_REVOKED') socket.close(WS_CLOSE.unauthorized, 'invalid connector credential');
      else if (reason?.startsWith('CONNECTOR_CERTIFICATE_')) socket.close(WS_CLOSE.certificate, 'connector certificate rejected');
      else { app.log.warn({ err: e }, 'connector stream authentication failed'); socket.close(WS_CLOSE.unavailable, 'temporarily unavailable'); }
      return;
    }
    if (socket.readyState !== socket.OPEN) return; // gone while we checked: its 'close' will not fire again
    streams.attach(c.id, c.connector_group_id, socket);
    await audit.record({ tenantId: c.tenant_id, actor: { type: 'connector', id: c.id, label: c.name }, action: 'connector.stream_connected', result: 'info', target: { type: 'connector', id: c.id, label: c.name }, sourceIp: req.clientIp, requestId: req.id });
  });

  // ---- Client side: exchange the portal launch code for a tunnel credential ---------------------
  route(app, {
    method: 'POST', url: '/api/tunnel/exchange', summary: 'Exchange a portal launch code for a tunnel credential (dnb client)', tag: 'Tunnel', auth: 'none',
    rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
    body: z.object({ code: z.string().min(10).max(200) }),
  }, async (req, _r, { body }) => {
    // Consume the code atomically: of two concurrent exchanges only one gets a credential.
    const token = newToken('dnbt');
    const row = await db.one<{ id: string; tenant_id: string; user_id: string; email: string; expires_at: Date; alias: string; name: string; app_type: string; protocol: string }>(
      `UPDATE access_sessions s SET token_hash = $2, launch_code_hash = NULL, launch_code_expires_at = NULL
         FROM applications a, users u
        WHERE a.id = s.application_id AND u.id = s.user_id AND s.launch_code_hash = $1 AND s.tenant_id IN (SELECT id FROM tenants WHERE status = 'active') AND s.launch_code_expires_at > now()
          AND s.terminated_at IS NULL AND s.expires_at > now() AND a.app_type <> 'web'
       RETURNING s.id, s.tenant_id, s.user_id, u.email, s.expires_at, a.public_alias AS alias, a.name, a.app_type, a.protocol`,
      [sha256(body.code), sha256(token)]);
    if (!row) throw new AppError('UNAUTHENTICATED', 'This connect code is invalid, already used or expired. Open the app from your portal again to get a new one.');
    await audit.record({ tenantId: row.tenant_id, actor: { type: 'user', id: row.user_id, label: row.email }, action: 'tunnel.authorized', result: 'success', target: { type: 'application', label: row.name }, sourceIp: req.clientIp, requestId: req.id, details: { accessSessionId: row.id } });
    return { token, expiresAt: new Date(row.expires_at).toISOString(), app: { alias: row.alias, name: row.name, type: row.app_type, protocol: row.protocol } };
  });

  /** Re-load the app on every re-check: decommissioned, unpublished, retargeted or moved apps close the tunnel. */
  const currentApp = async (was: AppFacts & { tenant_id: string }): Promise<(AppFacts & { tenant_id: string }) | string> => {
    // Through the trigger-invalidated auth cache: thousands of long-lived tunnels re-checking every
    // 30 s don't each hit the database, yet any change to the app reaches them on the next re-check.
    const now = await authCache(db).get(`app-id:${was.id}`, () => db.one<AppFacts & { tenant_id: string }>(`SELECT * FROM applications WHERE id = $1 AND deleted_at IS NULL`, [was.id]), (v) => v.tenant_id);
    if (!now || now.status !== 'published') return 'application removed or unpublished';
    if (now.internal_host !== was.internal_host || now.internal_port !== was.internal_port || now.connector_group_id !== was.connector_group_id || now.app_type !== was.app_type) return 'application target changed';
    return now;
  };

  // ---- Client side: one WebSocket per local TCP connection --------------------------------------
  app.get('/api/tunnel/connect', { websocket: true }, async (socket: WebSocket, req) => {
    const h = req.headers.authorization;
    const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
    // Buffer early client bytes until the upstream stream is ready.
    // Bounded memory: past 256 KiB the broker stops READING (TCP backpressure) until the upstream stream
    // is ready, instead of buffering more. Clients that send immediately (`dnb connect` pipes data the
    // moment a local connection opens) are slowed, not cut off; a failed auth closes the socket anyway.
    const early: Buffer[] = []; let earlyBytes = 0; let pausedEarly = false;
    const onEarly = (d: Buffer) => {
      earlyBytes += d.length;
      early.push(d);
      if (earlyBytes > 256 * 1024 && !pausedEarly) { pausedEarly = true; socket.pause?.(); }
    };
    socket.on('message', onEarly);
    keepAlive(socket); // an idle SSH or database session must survive NATs and proxies
    // The client may leave while we authorize (awaits below): remember it, so nothing is opened or left
    // running for a connection that is already gone (no leaked upstream stream / recheck timer).
    let aborted = false;
    socket.once('close', () => { aborted = true; });
    socket.once('error', () => { aborted = true; });

    // Who is connecting: a person (portal launch → tunnel credential) or an agent (OAuth access token,
    // app chosen with ?app=<alias>). Both end up in the same piping + continuous re-verification.
    interface Ctx { tenantId: string; actor: { type: 'user' | 'agent'; id: string; label: string }; ap: AppFacts & { tenant_id: string }; ref: Record<string, unknown>; deviceId: string | null; recheck: () => Promise<string | null>; onRevoked?: (reason: string) => Promise<void> }
    let ctx: Ctx;
    if (tok.startsWith(AGENT_TOKEN_PREFIX)) {
      const p = await resolveAgentToken(db, tok);
      if (!p) { socket.close(WS_CLOSE.unauthorized, 'agent token invalid, expired or revoked'); return; }
      scopeToTenant(p.tenantId);
      const alias = String((req.query as Record<string, string>).app ?? '').toLowerCase();
      const ap = alias ? await db.one<AppFacts & { tenant_id: string }>(`SELECT * FROM applications WHERE tenant_id = $1 AND lower(public_alias) = $2 AND deleted_at IS NULL`, [p.tenantId, alias]) : undefined;
      if (!ap || ap.app_type === 'web') { socket.close(WS_CLOSE.denied, 'application unavailable: pass ?app=<alias> of a TCP application'); return; }
      const actor = { type: 'agent' as const, id: p.agentId, label: p.agentName };
      const decision = await decideAgent(app.deps, p, ap, 'connect', req.clientIp);
      if (!isGranted(decision)) {
        if (app.deps.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE)) await audit.record({ tenantId: p.tenantId, actor, action: 'agent.request', result: 'denied', target: { type: 'application', id: ap.id, label: ap.name }, sourceIp: req.clientIp, requestId: req.id, reason: decision.reasons.join(' '), details: { tunnel: true, code: decision.code, ...(p.delegation ? { onBehalfOf: p.delegation.userEmail } : {}) } });
        await app.deps.agentGuard.denied(p, decision.code);
        socket.close(WS_CLOSE.denied, closeReason(decision.reasons.at(-1) ?? 'access denied')); return;
      }
      // Opening a tunnel spends the same budgets as an API call (per agent and per organization).
      try { await app.deps.tenantLimiter.check(p.tenantId, 'agent'); } catch { socket.close(WS_CLOSE.denied, 'organization request budget exceeded'); return; }
      if (!app.deps.agentGuard.take(p.agentId, decision.obligations.requestsPerMinute ?? app.deps.config.agentRatePerMinute)) { socket.close(WS_CLOSE.denied, 'agent request budget exceeded'); return; }
      ctx = { tenantId: p.tenantId, actor, ap, ref: { agentTokenId: p.tokenId, ...(p.delegation ? { onBehalfOf: p.delegation.userEmail } : {}) }, deviceId: null,
        recheck: async () => {
          const q = await resolveAgentToken(db, tok);
          if (!q) return 'agent token revoked or expired';
          const now = await currentApp(ap);
          if (typeof now === 'string') return now;
          const d2 = await decideAgent(app.deps, q, now, 'connect', req.clientIp);
          return isGranted(d2) ? null : d2.reasons.at(-1) ?? 'policy';
        } };
    } else {
      const s = tok ? await loadSession(sha256(tok)) : undefined;
      if (!s) { socket.close(WS_CLOSE.unauthorized, 'tunnel credential invalid or session ended'); return; }
      scopeToTenant(s.tenant_id);
      const ap = await db.one<AppFacts & { tenant_id: string }>(`SELECT * FROM applications WHERE id = $1 AND deleted_at IS NULL`, [s.application_id]);
      if (!ap || ap.tenant_id !== s.tenant_id || ap.app_type === 'web') { socket.close(WS_CLOSE.denied, 'application unavailable'); return; }
      const decision = await decide(req, s, ap, true);
      if (!decision || !isGranted(decision)) { socket.close(WS_CLOSE.denied, closeReason(decision?.reasons.at(-1) ?? 'access denied')); return; }
      ctx = { tenantId: s.tenant_id, actor: { type: 'user', id: s.user_id, label: s.email }, ap, ref: { accessSessionId: s.id }, deviceId: s.device_id,
        recheck: async () => {
          const still = await loadSessionCached(sha256(tok));
          if (!still) return 'access session ended';
          const now = await currentApp(ap);
          if (typeof now === 'string') return now;
          const d = await decide(req, still, now, false);
          return !d || !isGranted(d) ? `access revoked: ${d?.reasons.at(-1) ?? 'policy'}` : null;
        },
        onRevoked: async (reason) => { await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = 'policy', termination_reason = $2 WHERE id = $1 AND terminated_at IS NULL`, [s.id, `re-evaluation: ${reason}`]); } };
    }
    const { ap } = ctx;
    if (aborted) return;
    const release = inFlight.takeAll([[ctx.actor.id, MAX_TUNNELS], ...(ctx.actor.type === 'agent' ? [[`agents:${ctx.tenantId}`, MAX_AGENT_TUNNELS] as [string, number]] : [])]);
    if (!release) { socket.close(WS_CLOSE.denied, `too many open connections (limit ${MAX_TUNNELS}, all agents together ${MAX_AGENT_TUNNELS})`); return; }
    socket.once('close', release);
    if (!ap.connector_group_id) { socket.close(WS_CLOSE.unavailable, 'no connector group assigned'); return; }

    let stream;
    try { stream = await streams.open(ap.connector_group_id, ap.id, ap.internal_host, ap.internal_port); }
    catch (e) { metrics.tunnelRequests.inc({ result: 'error' }); socket.close(WS_CLOSE.unavailable, closeReason((e as Error).message)); return; }
    if (aborted || socket.readyState !== socket.OPEN) { stream.end(); return; }
    metrics.tunnelRequests.inc({ result: 'ok' });
    const started = Date.now();
    // IMPORTANT: wire every listener synchronously, before any await. Server-speaks-first protocols
    // (SSH banners, database greetings) can deliver bytes immediately after the stream opens; an
    // await here would let them be emitted with no listener and silently dropped.
    let timer: NodeJS.Timeout | undefined;
    let closing = false;
    let untrack = () => {};
    const shutdown = async (reason: string, code: number = 1000) => {
      if (closing) return;
      closing = true;
      if (timer) clearInterval(timer);
      untrack();
      stream.end();
      if (socket.readyState === socket.OPEN) socket.close(code, closeReason(reason));
      await audit.record({ tenantId: ctx.tenantId, actor: ctx.actor, action: 'tunnel.closed', result: code === WS_CLOSE.denied || code === WS_CLOSE.ended ? 'denied' : 'info', target: { type: 'application', id: ap.id, label: ap.name }, requestId: req.id, reason, details: { ...ctx.ref, bytesUp: stream.bytesOut, bytesDown: stream.bytesIn, seconds: Math.round((Date.now() - started) / 1000) } });
    };
    // Agent kill switches (disable, kill switch, auto-suspension) close live tunnels immediately.
    if (ctx.actor.type === 'agent') untrack = app.deps.agentGuard.track(ctx.actor.id, () => void shutdown('agent access revoked', WS_CLOSE.denied).catch(() => undefined));

    socket.off('message', onEarly);
    for (const d of early) stream.write(d);
    early.length = 0;
    if (pausedEarly) socket.resume?.();
    socket.on('message', (d: Buffer) => { if (!stream.write(Buffer.isBuffer(d) ? d : Buffer.from(d as ArrayBuffer))) socket.pause?.(); });
    stream.on('drain', () => socket.resume?.());
    const clientDrain = new EventEmitter();
    clientDrain.on('drain', () => stream.resume());
    stream.on('data', (d: Buffer) => {
      if (socket.readyState !== socket.OPEN) return;
      socket.send(d);
      // A slow client pauses only its own stream (bounded broker memory).
      if (socket.bufferedAmount >= 4 * 1024 * 1024) { stream.pause(); waitForSocket(socket, clientDrain); }
    });
    const quiet = (p: Promise<void>) => void p.catch((e) => req.log.warn({ err: e }, 'tunnel shutdown failed'));
    stream.on('close', (why?: string) => quiet(shutdown(why ?? 'upstream closed')));
    socket.on('close', () => quiet(shutdown('client closed')));
    socket.on('error', () => quiet(shutdown('client error')));
    audit.record({ tenantId: ctx.tenantId, actor: ctx.actor, action: 'tunnel.opened', result: 'success', target: { type: 'application', id: ap.id, label: ap.name }, sourceIp: req.clientIp, requestId: req.id, deviceId: ctx.deviceId, details: { ...ctx.ref, connectorId: stream.connectorId, protocol: ap.protocol } }).catch((e) => req.log.warn({ err: e }, 'audit failed'));

    // Stopped while the connection was being opened: closeAll did not know about it yet.
    if (ctx.actor.type === 'agent') void ctx.recheck().then((why) => (why === null ? undefined : shutdown(why, WS_CLOSE.denied))).catch((e) => req.log.warn({ err: e }, 'tunnel check failed'));

    // Continuous verification for long-lived connections. A database hiccup is never an unhandled
    // rejection, and doesn't drop every SSH/database session in the cluster at once: a tunnel fails
    // closed only after several consecutive re-checks could not be completed.
    let recheckFailures = 0;
    timer = setInterval(() => {
      void (async () => {
        const why = await ctx.recheck();
        recheckFailures = 0;
        if (why === null) return;
        await ctx.onRevoked?.(why);
        await shutdown(why, why.startsWith('access session ended') ? WS_CLOSE.ended : WS_CLOSE.denied);
      })().catch((e) => {
        recheckFailures++;
        req.log.warn({ err: e, failures: recheckFailures }, 'tunnel re-verification failed');
        if (recheckFailures >= RECHECK_FAILURES_TOLERATED) void shutdown('re-verification failed', WS_CLOSE.denied).catch(() => undefined);
      });
    }, recheckMs);
  });
}
