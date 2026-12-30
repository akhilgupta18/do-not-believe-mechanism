import { StreamBudget } from './services/streamBudget.ts';
import { RequestLog } from './services/requestLog.ts';
import { AgentHabits } from './services/agentHabits.ts';
import { Countries } from './services/countryFile.ts';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { dbScope } from './db/scope.ts';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import cors from '@fastify/cors';
import websocket from '@fastify/websocket';
import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { aliasFromHost, type Config } from './config.ts';
import type { Db } from './db/index.ts';
import { AuditLog, redact } from './lib/audit.ts';
import { redactQuery } from './services/proxy/rules.ts';
import { safeEqual, sha256 } from './lib/crypto.ts';
import { AppError } from './lib/errors.ts';
import { createMetrics, type Metrics } from './lib/metrics.ts';
import { traceContext } from './lib/tracing.ts';
import { hasForbiddenControlChars } from './lib/http.ts';
import { isInternalSource, rateKey } from './lib/ssrf.ts';
import { RELAY_HEADERS } from './routes/ops.ts';
import { AccessService } from './services/access.ts';
import { TenantLimiter } from './services/tenant.ts';
import { AGENT_KILL_CHANNEL, AgentGuard } from './services/agents.ts';
import { Keyring, providerFromEnv } from './services/keys.ts';
import { authCache } from './services/authCache.ts';
import { LocalLimiter, SharedRateLimiter, sharedStore } from './services/rateLimit.ts';
import { Bandwidth, bytesPerSecond, PacedStream } from './services/bandwidth.ts';
import { TunnelHub } from './services/tunnel.ts';
import { CONNECTOR_GONE, StreamHub, NoStreamError, type TunnelStream } from './services/streams.ts';
import { Cluster } from './services/cluster.ts';
import { UsageMeter } from './services/unusual.ts';
import { LiveSessions, STOP_CHANNEL } from './services/signIn/watch.ts';
import { InstallationLog, REFUSALS } from './services/installationLog.ts';
import { startJobs } from './services/jobs.ts';
import { serves } from './services/parts.ts';
import { VERSION } from './lib/version.ts';
import { registerRoutes } from './routes/index.ts';

export interface AppDeps {
  config: Config;
  db: Db;
  audit: AuditLog;
  metrics: Metrics;
  hub: TunnelHub;
  streams: StreamHub;
  cluster: Cluster;
  access: AccessService;
  tenantLimiter: TenantLimiter;
  limiter: SharedRateLimiter;
  /** The way to an app for one person or agent, within their bandwidth and that of their organization. */
  openFor: (
    who: { tenantId: string; principal: string },
    to: { group: string; appId: string; host: string; port: number },
  ) => Promise<TunnelStream>;
  /** How many of those may be open. */ budget: StreamBudget;
  agentGuard: AgentGuard;
  keys: Keyring;
  usage: UsageMeter;
  installation: InstallationLog;
  live: LiveSessions;
  requests: RequestLog;
  agentHabits: AgentHabits;
  countries: Countries;
}

declare module 'fastify' {
  interface FastifyInstance {
    deps: AppDeps;
  }
}

/**
 * Platform cookie names. On HTTPS deployments they carry the __Host- prefix (Secure, Path=/, no Domain):
 * browsers then refuse any cookie of that name set with a Domain attribute, so a malicious app on a sibling
 * origin (e.g. x.apps.example.com) cannot toss/fixate console or app-session cookies. These are live
 * ES-module bindings, switched once in buildApp().
 */
export let SESSION_COOKIE = 'dnb_session';
export let CSRF_COOKIE = 'dnb_csrf';
export let DEVICE_COOKIE = 'dnb_device';
/** Marks a browser in which someone has signed in before (services/signInBrowsers.ts). */
export const browserCookie = (config: Pick<Config, 'publicUrl'>) =>
  `${config.publicUrl.startsWith('https://') ? '__Host-' : ''}dnb_browser`;
export let APP_COOKIE = 'dnb_app';
export let LAUNCH_COOKIE = 'dnb_launch';
/** Matches every platform cookie name (with or without prefix): never forwarded to / accepted from apps. */
export const PLATFORM_COOKIE_RE = /^\s*(__Host-|__Secure-)?dnb_/i;
export const clearOpts = (config: { publicUrl: string }) => ({
  path: '/',
  secure: config.publicUrl.startsWith('https://'),
});

/** Paths that authenticate with bearer credentials instead of cookies (no CSRF needed). */
const BEARER_PREFIXES = ['/connector/v1/', '/api/device-agent/', '/api/tunnel/'];
/** Cookie-authenticated endpoints that may be called before a CSRF cookie exists. */
const CSRF_EXEMPT = new Set(['/api/auth/login', '/api/auth/accept-invite', '/api/auth/password-reset']);
/** Endpoints that legitimately receive cross-site POSTs (no Origin/CSRF check). The SAML ACS is
 *  protected by the IdP-signed assertion and single-use InResponseTo instead. */
const CROSS_SITE_POST = new Set(['/api/auth/saml/acs']);
/** Refused requests of one session written to the audit log per minute (see `refused` below). */
export const REFUSALS_PER_MINUTE = 20;

/** Addresses for programs: an unknown one is a 404 they can read, never the console's page with a 200. */
const FOR_PROGRAMS = /^\/(api|scim|connector|platform|hooks|internal|oauth2)(\/|\?|$)/i;
/** A body has this long to arrive; one for an app (it can be a large upload) only has to go on arriving. */
export const BODY_TIME = { api: 60_000, step: 30_000 };
/**
 * Half a request and then nothing would hold a connection here, and one at the gateway, for as long as somebody likes, without
 * signing in. Node's own limit counts the whole request and would cut long uploads, so it is off.
 */
function limitBody(req: IncomingMessage, res: ServerResponse, forApp: boolean) {
  if (!Number(req.headers['content-length'] ?? 0) && req.headers['transfer-encoding'] === undefined) return;
  const started = Date.now();
  let seen = req.socket?.bytesRead ?? 0;
  const t = setInterval(() => {
    if (req.complete || req.destroyed) {
      clearInterval(t);
      return;
    }
    const now = req.socket?.bytesRead ?? 0;
    const arrives = now !== seen;
    seen = now;
    // Waiting for us (a slow app takes the upload slowly): the visitor has done their part.
    const ours = req.readableLength > 0 && !res.writableFinished;
    if (forApp ? arrives || ours : Date.now() - started < BODY_TIME.api) return;
    clearInterval(t);
    req.destroy();
  }, BODY_TIME.step);
  t.unref();
  const stop = () => clearInterval(t);
  req.once('end', stop);
  req.once('close', stop);
}

/** A request in the log. */
export function requestLine(r: { method: string; url: string; host?: string; ip?: string }) {
  const url = redactQuery(r.url);
  return {
    method: r.method,
    url: url.length > 500 ? `${url.slice(0, 500)}…` : url,
    host: r.host?.slice(0, 260),
    remoteAddress: r.ip,
  };
}

/** How long other replicas are asked for a way to an app, all together. */
const ASK_REPLICAS_MS = 9_000;

export async function buildApp(config: Config, db: Db, opts: { jobs?: boolean } = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: {
        paths: [
          'req.headers.cookie',
          'req.headers.authorization',
          'req.headers["x-csrf-token"]',
          'res.headers["set-cookie"]',
        ],
        censor: '[REDACTED]',
      },
      formatters: { level: (label) => ({ level: label }) },
      // Names of query parameters only, as in the audit log: values can be sign-in codes and apps' own tokens.
      // Addresses can be 16 KB long, and anyone can ask for anything: the log gets the beginning.
      serializers: {
        req: requestLine,
      },
      timestamp: () => `,"time":"${new Date().toISOString()}"`,
    },
    genReqId: (req) => {
      const h = req.headers['x-request-id'];
      return typeof h === 'string' && /^[A-Za-z0-9._-]{8,64}$/.test(h) ? h : randomUUID();
    },
    requestIdHeader: false,
    // What the framework refuses before any route is found (an address it can't read, an id that is far too long): in the form of all other refusals.
    frameworkErrors: (_err, req, reply) => {
      void (reply as FastifyReply)
        .status(400)
        .send({ error: { code: 'VALIDATION_FAILED', message: "This address can't be read.", requestId: req.id } });
    },
    // Requests to <alias>.<appsDomain> are app traffic: route them to the per-app proxy, never to the API.
    rewriteUrl: (req) => {
      const alias = aliasFromHost(config, req.headers.host);
      return alias ? `/__dnb_app/${alias}${req.url ?? '/'}` : (req.url ?? '/');
    },
    // Hop count → only the N nearest proxies are trusted (a client-supplied X-Forwarded-For never wins).
    trustProxy:
      typeof config.trustProxy === 'number'
        ? (_addr: string, hop: number) => hop < (config.trustProxy as number)
        : (config.trustProxy as boolean | string),
    bodyLimit: 1024 * 1024,
    forceCloseConnections: true,
  });
  // FIRST hook: every request gets its own mutable database scope (system mode until authenticated;
  // see db/scope.ts). `done` runs inside the scope, so all later hooks and the handler inherit it.
  app.addHook('onRequest', (_req, _reply, done) => dbScope.run({ system: true }, done));
  // Before anything else is read or asked: this copy may not be the one for it.
  if (config.part !== 'all')
    app.addHook('onRequest', async (req, reply) => {
      if (serves(config.part, req.routeOptions.url)) return;
      await reply.status(421).send({
        error: { code: 'NOT_FOUND', message: 'Another part of DNB answers this address.', requestId: req.id },
      });
    });
  // A refused handshake: Node gave the connection away for it, and closes it neither when we have answered nor when the other side
  // hangs up. It would stay for ever, and anybody could collect them.
  app.addHook('onResponse', async (req, reply) => {
    if (req.headers.upgrade && reply.raw.headersSent && reply.raw.statusCode !== 101) req.raw.socket.destroySoon();
  });
  app.addHook('onRequest', (req, reply, done) => {
    limitBody(req.raw, reply.raw, req.url.startsWith('/__dnb_app/'));
    done();
  });

  const host = config.publicUrl.startsWith('https://') ? '__Host-' : '';
  SESSION_COOKIE = `${host}dnb_session`;
  CSRF_COOKIE = `${host}dnb_csrf`;
  DEVICE_COOKIE = `${host}dnb_device`;
  APP_COOKIE = `${host}dnb_app`;
  LAUNCH_COOKIE = `${host}dnb_launch`;
  const metrics = createMetrics();
  metrics.buildInfo.set({ version: VERSION }, 1);
  const audit = new AuditLog(db, { groupCommit: true });
  audit.onEvent((e) => metrics.auditEvents.inc({ action: e.action, result: e.result }));
  const hub = new TunnelHub();
  const streams = new StreamHub();
  // Multi-replica: forward work to whichever replica holds a connector of the group.
  // Envelope encryption: per-tenant data keys wrapped by the configured KEK provider (services/keys.ts).
  const keys = new Keyring(db, providerFromEnv(config.encryptionKey));
  const cluster = new Cluster(db, await keys.systemSecret('dnb-replica'), config.internalUrl);
  if (cluster.enabled) hub.replicaId = cluster.replicaId;
  hub.forwarder = async (groupId, job, timeoutMs) => {
    const owners = await cluster.owners(groupId, 'poll');
    if (!owners.length) return null;
    // eslint-disable-next-line sonarjs/pseudo-random -- only picks which replica forwards a request (load spreading), not security-relevant
    return cluster.forwardDispatch(owners[Math.floor(Math.random() * owners.length)]!.url, groupId, job, timeoutMs); // nosemgrep: dnb-weak-random
  };
  streams.forwarder = async (groupId, appId, host, port) => {
    const owners = await cluster.owners(groupId, 'stream');
    let refused: Error | undefined;
    // An address that never answers takes one replica 10 seconds: the others are not asked for as long again, each.
    const until = Date.now() + ASK_REPLICAS_MS;
    for (const o of owners) {
      if (Date.now() >= until) break;
      try {
        return await cluster.forwardStream(o.url, groupId, appId, host, port);
      } catch (e) {
        if ((e as { byConnector?: boolean }).byConnector && (e as Error).message !== new NoStreamError().message)
          refused ??= e as Error; /* try the next replica */
      }
    }
    if (refused) throw refused; // a connector tried and says why: not the same as "there is no connector"
    return null;
  };
  streams.onAttach = (connectorId, groupId) =>
    void cluster.announce(connectorId, groupId, 'stream').catch(() => undefined);
  streams.onDetach = (connectorId) => void cluster.withdraw(connectorId, 'stream').catch(() => undefined);
  const access = new AccessService(db, audit, metrics);
  const decisions = authCache(db);
  await decisions.attach(db); // LISTEN dnb_invalidate (instant cross-replica invalidation)
  app.addHook('onClose', async () => decisions.detach());
  const limiter = new SharedRateLimiter(db);
  if (opts.jobs !== false) limiter.start();
  app.addHook('onClose', async () => limiter.stop());
  const tenantLimiter = new TenantLimiter(db, limiter, config.agentTotalRatePerMinute);
  const bandwidth = new Bandwidth();
  const budget = new StreamBudget(config.maxStreams, (limit) => metrics.streamsRefused.inc({ limit }));
  const openFor: AppDeps['openFor'] = async ({ tenantId, principal }, to) => {
    const one = principal.split(':').slice(0, 2).join(':'); // an agent, whoever it acts for
    const giveBack = await budget.take(tenantId, one);
    const stream = await streams.open(to.group, to.appId, to.host, to.port).catch((e: unknown) => {
      giveBack();
      throw e;
    });
    stream.whenOver(giveBack);
    return new PacedStream(stream, (n) =>
      Math.max(
        bandwidth.spend(`${tenantId}|${one}`, bytesPerSecond(config.personMbit), n),
        bandwidth.spend(tenantId, bytesPerSecond(tenantLimiter.mbit(tenantId)), n),
      ),
    );
  };
  const agentGuard = new AgentGuard({ db, audit });
  agentGuard.shared = limiter;
  // Agent kill switches reach live tunnels on every replica immediately (services/agents.ts).
  const stopAgentKill = await db.listen(AGENT_KILL_CHANNEL, (p) => agentGuard.closeAll(p.split(',').filter(Boolean)));
  app.addHook('onClose', async () => stopAgentKill());
  const stopGone = await db.listen(CONNECTOR_GONE, (id) => {
    hub.detach(id);
    streams.kick(id);
  });
  app.addHook('onClose', async () => stopGone());
  const usage = new UsageMeter();
  app.addHook('onClose', async () => usage.flush(db));
  const installation = new InstallationLog(audit);
  app.addHook('onClose', async () => installation.flush().catch(() => undefined));
  const requests = new RequestLog({ db, audit });
  app.addHook('onClose', async () => requests.flush().catch(() => undefined));
  const agentHabits = new AgentHabits({ db, audit, agentGuard });
  app.addHook('onClose', async () => {
    await agentHabits.flush();
  });
  const live = new LiveSessions();
  const stopLive = await db.listen(STOP_CHANNEL, (id) => live.stop(id));
  app.addHook('onClose', async () => stopLive());
  app.decorate('deps', {
    countries: new Countries(),
    agentHabits,
    requests,
    live,
    installation,
    usage,
    config,
    db,
    audit,
    metrics,
    hub,
    streams,
    cluster,
    access,
    tenantLimiter,
    agentGuard,
    keys,
    limiter,
    openFor,
    budget,
  });
  app.decorateRequest('auth', null);
  app.decorateRequest('clientIp', '');

  await app.register(cookie);
  await app.register(websocket, { options: { maxPayload: 1024 * 1024 } });
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'default-src': ["'self'"],
        // No CDN here: an allowed CDN that serves arbitrary npm/GitHub files is a CSP bypass for any XSS.
        // /api/docs sets its own nonce + SRI policy.
        'script-src': ["'self'"],
        'style-src': ["'self'", "'unsafe-inline'"],
        'img-src': ["'self'", 'data:'],
        'connect-src': ["'self'"],
        'frame-ancestors': ["'none'"],
        'form-action': ["'self'"],
        'upgrade-insecure-requests': config.publicUrl.startsWith('https://') ? [] : null,
      },
    },
    strictTransportSecurity: config.publicUrl.startsWith('https://')
      ? { maxAge: 31536000, includeSubDomains: true }
      : false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'no-referrer' },
  });
  await app.register(cors, {
    delegator: (req, cb) => {
      // A published app answers preflights itself: which sites may call it is its own business.
      if (req.url.startsWith('/__dnb_app/')) return cb(null, { origin: false });
      return cb(null, {
        origin: (origin, ok) =>
          ok(null, !origin || origin === config.webOrigin || origin === new URL(config.publicUrl).origin),
        credentials: true,
        methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE'],
        allowedHeaders: ['content-type', 'x-csrf-token', 'x-dnb-background', 'x-request-id', 'authorization'],
      });
    },
  });
  await app.register(rateLimit, {
    global: true,
    store: sharedStore(limiter) as never,
    max: config.rateLimitPerMinute,
    timeWindow: '1 minute',
    keyGenerator: (req) => rateKey(req.ip),
    // Replica-to-replica calls are HMAC-authenticated and must not be throttled by the per-IP limit, but
    // only real ones are exempt: signed, sent pod to pod (private source, no proxy hop). Anyone else
    // hammering /internal/ is throttled like any other client.
    // Nor the gateway's question whether a name is ours: it comes from one address for all visitors, and strangers who try invented
    // names would use up the limit, so that a new app got no certificate. The route refuses everybody else.
    allowList: (req) =>
      ((req.url ?? '').startsWith('/tls/ask?') &&
        isInternalSource(req.ip) &&
        !RELAY_HEADERS.some((h) => req.headers[h] !== undefined)) ||
      ((req.url ?? '').startsWith('/internal/') &&
        typeof req.headers['x-dnb-internal-sig'] === 'string' &&
        req.headers['x-forwarded-for'] === undefined &&
        isInternalSource(req.ip)),
    errorResponseBuilder: (req, ctx) => ({
      statusCode: 429,
      error: {
        code: 'RATE_LIMITED',
        message: `Too many requests. Try again in ${Math.ceil(ctx.ttl / 1000)} seconds.`,
        requestId: req.id,
      },
    }),
  });

  const floods = new LocalLimiter();
  // ---- Request context: request id, trace context, session ------------------------------------
  app.addHook('onRequest', async (req, reply) => {
    req.clientIp = req.ip;
    reply.header('x-request-id', req.id);
    const tc = traceContext(req.headers.traceparent);
    reply.header('traceparent', tc.traceparent);
    req.log = req.log.child({ trace_id: tc.traceId });
    const token = req.cookies[SESSION_COOKIE];
    // Counted before the session is looked up: a client over its limit must not cost a database query for each invented cookie.
    // By this copy alone, like the general limit: a flood from many addresses must not become a flood of rows.
    if (token && !floods.take(rateKey(req.ip), config.rateLimitPerMinute))
      throw new AppError('RATE_LIMITED', 'Too many requests. Try again in a minute.');
    if (token) req.auth = await resolveSession(db, config, token, req.headers['x-dnb-background'] === undefined);
    if (req.auth) {
      // Per-tenant plan budget (noisy-neighbour protection). Never in the way of stopping all agents.
      if (req.routeOptions.url !== '/api/agents/kill-switch') await tenantLimiter.check(req.auth.tenantId);
      if (!limiter.take(`s:${req.auth.sessionId}`, config.sessionRatePerMinute))
        throw new AppError('RATE_LIMITED', 'Too many requests from this session. Slow down and try again in a minute.');
    }
  });

  // What the API says about people and access stays out of caches, the browser's included. (An app's answers are the app's business.)
  app.addHook('onRequest', async (req, reply) => {
    if (/^\/(api|scim|platform|oauth2|connector)\//.test(req.url)) reply.header('cache-control', 'no-store');
  });

  // ---- Input hygiene: no control characters in any structured body (header/log injection) ----------
  app.addHook('preValidation', async (req) => {
    // Nor in the address (`%00` is refused by PostgreSQL, so anyone could cause server errors), and no parameter twice:
    // no endpoint uses that, and code that expects text would get a list. App traffic is passed on as it is.
    if (
      !aliasFromHost(config, req.headers.host) &&
      (hasForbiddenControlChars(req.params) ||
        hasForbiddenControlChars(req.query) ||
        Object.values(req.query ?? {}).some(Array.isArray))
    ) {
      throw new AppError(
        'VALIDATION_FAILED',
        'The address contains characters that are not allowed, or the same parameter twice.',
      );
    }
    const b = req.body;
    if (
      b &&
      typeof b === 'object' &&
      !Buffer.isBuffer(b) &&
      typeof (b as { pipe?: unknown }).pipe !== 'function' &&
      hasForbiddenControlChars(b)
    ) {
      throw new AppError('VALIDATION_FAILED', 'The request contains control characters, which are not allowed.');
    }
  });

  // ---- CSRF: double-submit cookie + Origin check for cookie-authenticated mutations -------------
  app.addHook('preHandler', async (req) => {
    const m = req.method;
    if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return;
    if (aliasFromHost(config, req.headers.host)) return; // app-origin traffic: the upstream app owns its CSRF model
    // Decide on the route the router MATCHED, never on the raw URL: find-my-way decodes percent-escapes
    // before matching, so `/%61pi/...` runs an /api/ handler while the raw text doesn't start with /api/.
    const matched = req.routeOptions.url;
    if (!matched) return; // nothing will handle it (404)
    const path = matched;
    if (BEARER_PREFIXES.some((p) => path.startsWith(p))) return;
    if (!path.startsWith('/api/')) return;
    if (CROSS_SITE_POST.has(path)) return;
    const origin = req.headers.origin;
    if (origin && origin !== config.webOrigin && origin !== new URL(config.publicUrl).origin) {
      throw new AppError('CSRF_FAILED', 'Cross-origin request rejected.');
    }
    if (CSRF_EXEMPT.has(path)) return;
    const c = req.cookies[CSRF_COOKIE];
    const h = req.headers['x-csrf-token'];
    if (!c || typeof h !== 'string' || !safeEqual(c, h)) {
      throw new AppError(
        'CSRF_FAILED',
        'Your session security token is missing or expired. Reload the page and try again.',
      );
    }
  });

  // ---- Metrics per route ------------------------------------------------------------------------
  app.addHook('onResponse', async (req, reply) => {
    const route = req.routeOptions.url ?? 'unmatched';
    metrics.httpDuration.observe(
      { method: req.method, route, status: String(reply.statusCode) },
      reply.elapsedTime / 1000,
    );
    if (reply.statusCode >= 500) metrics.httpErrors.inc({ route });
    try {
      if (route.startsWith('/platform/')) await installation.operatorCall(req, route, reply.statusCode);
      else if (!req.auth && route !== 'unmatched') {
        // What an app behind DNB answers is its own business, unless DNB refused the request itself.
        const credential =
          reply.statusCode === 401 &&
          !route.startsWith('/__dnb_app') &&
          (req.headers.authorization !== undefined || route === '/oauth2/token');
        const code = req.refusal?.code ?? (credential ? 'UNAUTHENTICATED' : undefined);
        if (code) await installation.refused(req, route, code, req.refusal?.about);
      }
    } catch (e) {
      req.log.warn({ err: e }, 'could not write to the installation log');
    }
  });

  // ---- Consistent error envelope; never leak internals ------------------------------------------
  /**
   * A signed-in person refused (no permission, no recent sign-in, a refused CSRF token, a limit): audited, so probing for
   * what one may not do shows up (a stolen session, an insider). Access decisions audit their own refusals (access.*).
   * At most REFUSALS_PER_MINUTE per session: a script hammering a route must not fill the log.
   */
  const REFUSED = new Set([
    'FORBIDDEN',
    'REAUTH_REQUIRED',
    'CSRF_FAILED',
    'RATE_LIMITED',
    'QUOTA_EXCEEDED',
    'TENANT_SUSPENDED',
  ]);
  const refused = async (req: FastifyRequest, code: string, message: unknown, details?: unknown) => {
    const a = req.auth;
    if (!a || !REFUSED.has(code) || !limiter.take(`refused:${a.sessionId}`, REFUSALS_PER_MINUTE)) return;
    const required =
      details && typeof details === 'object' && 'required' in details
        ? (details as { required: unknown }).required
        : undefined;
    await audit
      .record({
        tenantId: a.tenantId,
        actor: { type: 'user', id: a.userId, label: a.email },
        action: 'access.refused',
        result: 'denied',
        reason: String(message ?? code).slice(0, 300),
        sourceIp: req.clientIp,
        requestId: req.id,
        details: {
          code,
          method: req.method,
          route: req.routeOptions.url ?? 'unmatched',
          ...(required ? { required } : {}),
          ...(a.breakGlass ? { breakGlass: true } : {}),
        },
      })
      .catch((e) => req.log.warn({ err: e }, 'could not audit a refused request'));
  };
  app.setErrorHandler(async (err: Error & { statusCode?: number; validation?: unknown; code?: string }, req, reply) => {
    if (err instanceof AppError) {
      if (err.code in REFUSALS && err.code !== 'UNAUTHENTICATED') req.refusal ??= { code: err.code };
      await refused(req, err.code, err.message, err.details);
      return reply
        .status(err.status)
        .send({ error: { code: err.code, message: err.message, details: err.details, requestId: req.id } });
    }
    if (err.statusCode === 429) {
      req.refusal ??= { code: 'RATE_LIMITED' };
      await refused(req, 'RATE_LIMITED', err.message);
      return reply.status(429).send(err);
    }
    if (err.code === '23505') {
      // Unique violation (e.g. a hostname another tenant uses: invisible under row-level security).
      return reply
        .status(409)
        .send({ error: { code: 'CONFLICT', message: 'That name or address is already in use.', requestId: req.id } });
    }
    if (err.statusCode && err.statusCode < 500) {
      const code =
        err.statusCode === 415 || err.statusCode === 400
          ? 'VALIDATION_FAILED'
          : err.statusCode === 404
            ? 'NOT_FOUND'
            : 'VALIDATION_FAILED';
      return reply.status(err.statusCode).send({
        error: {
          code,
          message: err.statusCode === 413 ? 'Request body too large.' : 'The request could not be processed.',
          requestId: req.id,
        },
      });
    }
    req.log.error({ err: redact({ message: err.message, stack: err.stack }) }, 'unhandled error');
    return reply.status(500).send({
      error: {
        code: 'INTERNAL',
        message: 'Something went wrong on our side. Quote the request ID when contacting support.',
        requestId: req.id,
      },
    });
  });
  // The per-address limit covers routes; an address without one costs as much to answer (and to log).
  app.setNotFoundHandler({ preHandler: app.rateLimit() }, (req, reply) => {
    if (config.webDist && req.method === 'GET' && !FOR_PROGRAMS.test(req.url) && existsSync(config.webDist)) {
      return reply.sendFile('index.html');
    }
    return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
  });

  await registerRoutes(app);

  if (config.webDist && existsSync(config.webDist)) {
    const fstatic = (await import('@fastify/static')).default;
    await app.register(fstatic, { root: config.webDist, prefix: '/', wildcard: false });
  }

  if (opts.jobs !== false) {
    const stop = startJobs(app.deps);
    cluster.start(() => streams.local());
    app.addHook('onClose', async () => {
      stop();
      await cluster.stop();
    });
  }
  app.addHook('preClose', async () => {
    streams.close();
  });
  app.addHook('onClose', async () => {
    hub.close();
  });
  return app;
}

/** `present`: somebody did something. What an open page asks by itself doesn't keep a sign-in alive. */
async function resolveSession(db: Db, config: Config, token: string, present = true) {
  // Cached (services/authCache.ts): revocation, logout, user/role/tenant changes invalidate instantly.
  const hit = await authCache(db).get(
    `ses:${sha256(token)}`,
    () => loadSession(db, token),
    (v) => v.row.tenant_id,
  );
  if (!hit) return null;
  const { row, roles } = hit;
  if (row.revoked_at || row.status !== 'active' || new Date(row.expires_at) < new Date()) return null;
  const idleMs = Date.now() - new Date(row.last_seen_at).getTime();
  if (idleMs > config.sessionIdleMinutes * 60_000) return null;
  if (present && idleMs > 60_000) {
    row.last_seen_at = new Date();
    await db.query('UPDATE user_sessions SET last_seen_at = now() WHERE id = $1', [row.id]);
  }
  return {
    tenantId: row.tenant_id,
    userId: row.user_id,
    email: row.email,
    displayName: row.display_name,
    roles,
    sessionId: row.id,
    authStrength: row.auth_strength as 'password',
    sessionCreatedAt: new Date(row.created_at).toISOString(),
    state: row.state as 'active',
    breakGlass: row.break_glass,
    mfaVouched: row.mfa_vouched,
  };
}

async function loadSession(db: Db, token: string) {
  const row = await db.one<{
    id: string;
    tenant_id: string;
    user_id: string;
    auth_strength: string;
    state: string;
    created_at: Date;
    last_seen_at: Date;
    expires_at: Date;
    revoked_at: Date | null;
    email: string;
    display_name: string;
    status: string;
    break_glass: boolean;
    mfa_vouched: boolean;
    kind: string;
  }>(
    `SELECT s.id, s.tenant_id, s.user_id, s.auth_strength, s.state, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.break_glass, s.mfa_vouched,
            u.email, u.display_name, u.status, u.kind
       FROM user_sessions s JOIN users u ON u.id = s.user_id JOIN tenants t ON t.id = s.tenant_id AND t.status = 'active'
      WHERE s.token_hash = $1`,
    [sha256(token)],
  );
  if (!row || row.revoked_at || row.status !== 'active') return undefined;
  // An emergency account is usable ONLY through the emergency sign-in (which raises the alarms). Any other
  // session for it (password, passkey, SSO, however created) is refused, so no path can use it quietly.
  if (row.kind === 'break_glass' && !row.break_glass) return undefined;
  const roles = (
    await db.query<{ role_key: string }>('SELECT role_key FROM role_assignments WHERE user_id = $1', [row.user_id])
  ).map((r) => r.role_key);
  return { row, roles };
}

export function setCsrfCookie(reply: FastifyReply, config: Config): string {
  const token = randomBytes(24).toString('base64url');
  reply.setCookie(CSRF_COOKIE, token, {
    path: '/',
    sameSite: 'strict',
    secure: config.publicUrl.startsWith('https://'),
    httpOnly: false,
  });
  return token;
}

export function sessionCookieOpts(config: Config, maxAgeSec: number) {
  return {
    path: '/',
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: config.publicUrl.startsWith('https://'),
    maxAge: maxAgeSec,
  };
}

export type Req = FastifyRequest<{ Params: Record<string, string> }>;
