import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import cors from '@fastify/cors';
import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import type { Config } from './config.ts';
import type { Db } from './db/index.ts';
import { AuditLog, redact } from './lib/audit.ts';
import { safeEqual, sha256 } from './lib/crypto.ts';
import { AppError } from './lib/errors.ts';
import { createMetrics, type Metrics } from './lib/metrics.ts';
import { traceContext } from './lib/tracing.ts';
import { AccessService } from './services/access.ts';
import { TunnelHub } from './services/tunnel.ts';
import { startJobs } from './services/jobs.ts';
import { registerRoutes } from './routes/index.ts';

export interface AppDeps {
  config: Config;
  db: Db;
  audit: AuditLog;
  metrics: Metrics;
  hub: TunnelHub;
  access: AccessService;
}

declare module 'fastify' {
  interface FastifyInstance { deps: AppDeps }
}

export const SESSION_COOKIE = 'zt_session';
export const CSRF_COOKIE = 'zt_csrf';
export const DEVICE_COOKIE = 'zt_device';

/** Paths that authenticate with bearer credentials instead of cookies (no CSRF needed). */
const BEARER_PREFIXES = ['/connector/v1/', '/api/device-agent/'];
/** Cookie-authenticated endpoints that may be called before a CSRF cookie exists. */
const CSRF_EXEMPT = new Set(['/api/auth/login', '/api/auth/accept-invite']);

export async function buildApp(config: Config, db: Db, opts: { jobs?: boolean } = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: { paths: ['req.headers.cookie', 'req.headers.authorization', 'req.headers["x-csrf-token"]', 'res.headers["set-cookie"]'], censor: '[REDACTED]' },
      formatters: { level: (label) => ({ level: label }) },
      timestamp: () => `,"time":"${new Date().toISOString()}"`,
    },
    genReqId: (req) => {
      const h = req.headers['x-request-id'];
      return typeof h === 'string' && /^[A-Za-z0-9._-]{8,64}$/.test(h) ? h : randomUUID();
    },
    requestIdHeader: false,
    trustProxy: config.trustProxy,
    bodyLimit: 1024 * 1024,
    disableRequestLogging: config.env === 'test',
  });

  const metrics = createMetrics();
  const audit = new AuditLog(db);
  audit.onEvent((e) => metrics.auditEvents.inc({ action: e.action, result: e.result }));
  const hub = new TunnelHub();
  const access = new AccessService(db, audit, metrics);
  app.decorate('deps', { config, db, audit, metrics, hub, access });
  app.decorateRequest('auth', null);
  app.decorateRequest('clientIp', '');

  await app.register(cookie);
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'default-src': ["'self'"],
        'script-src': ["'self'", 'https://cdn.jsdelivr.net'],       // Swagger UI on /api/docs
        'style-src': ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net'],
        'img-src': ["'self'", 'data:'],
        'connect-src': ["'self'"],
        'frame-ancestors': ["'none'"],
        'form-action': ["'self'"],
        'upgrade-insecure-requests': config.publicUrl.startsWith('https://') ? [] : null,
      },
    },
    strictTransportSecurity: config.publicUrl.startsWith('https://') ? { maxAge: 31536000, includeSubDomains: true } : false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'no-referrer' },
  });
  await app.register(cors, {
    origin: (origin, cb) => cb(null, !origin || origin === config.webOrigin || origin === new URL(config.publicUrl).origin),
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE'],
    allowedHeaders: ['content-type', 'x-csrf-token', 'x-request-id', 'authorization'],
  });
  await app.register(rateLimit, {
    global: true,
    max: config.env === 'test' ? 10_000 : 600,
    timeWindow: '1 minute',
    keyGenerator: (req) => req.ip,
    errorResponseBuilder: (req, ctx) => ({ statusCode: 429, error: { code: 'RATE_LIMITED', message: `Too many requests. Try again in ${Math.ceil(ctx.ttl / 1000)} seconds.`, requestId: req.id } }),
  });

  // ---- Request context: request id, trace context, session ------------------------------------
  app.addHook('onRequest', async (req, reply) => {
    req.clientIp = req.ip;
    reply.header('x-request-id', req.id);
    const tc = traceContext(req.headers.traceparent);
    reply.header('traceparent', tc.traceparent);
    req.log = req.log.child({ trace_id: tc.traceId });
    const token = req.cookies[SESSION_COOKIE];
    if (token) req.auth = await resolveSession(db, config, token);
  });

  // ---- CSRF: double-submit cookie + Origin check for cookie-authenticated mutations -------------
  app.addHook('preHandler', async (req) => {
    const m = req.method;
    if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return;
    const path = req.url.split('?')[0]!;
    if (BEARER_PREFIXES.some((p) => path.startsWith(p))) return;
    if (!path.startsWith('/api/')) return;
    const origin = req.headers.origin;
    if (origin && origin !== config.webOrigin && origin !== new URL(config.publicUrl).origin) {
      throw new AppError('CSRF_FAILED', 'Cross-origin request rejected.');
    }
    if (CSRF_EXEMPT.has(path)) return;
    const c = req.cookies[CSRF_COOKIE];
    const h = req.headers['x-csrf-token'];
    if (!c || typeof h !== 'string' || !safeEqual(c, h)) {
      throw new AppError('CSRF_FAILED', 'Your session security token is missing or expired. Reload the page and try again.');
    }
  });

  // ---- Metrics per route ------------------------------------------------------------------------
  app.addHook('onResponse', async (req, reply) => {
    const route = req.routeOptions.url ?? 'unmatched';
    metrics.httpDuration.observe({ method: req.method, route, status: String(reply.statusCode) }, reply.elapsedTime / 1000);
    if (reply.statusCode >= 500) metrics.httpErrors.inc({ route });
  });

  // ---- Consistent error envelope; never leak internals ------------------------------------------
  app.setErrorHandler((err: Error & { statusCode?: number; validation?: unknown; code?: string }, req, reply) => {
    if (err instanceof AppError) {
      return reply.status(err.status).send({ error: { code: err.code, message: err.message, details: err.details, requestId: req.id } });
    }
    if (err.statusCode === 429) return reply.status(429).send(err);
    if (err.statusCode && err.statusCode < 500) {
      const code = err.statusCode === 415 || err.statusCode === 400 ? 'VALIDATION_FAILED' : err.statusCode === 404 ? 'NOT_FOUND' : 'VALIDATION_FAILED';
      return reply.status(err.statusCode).send({ error: { code, message: err.statusCode === 413 ? 'Request body too large.' : 'The request could not be processed.', requestId: req.id } });
    }
    req.log.error({ err: redact({ message: err.message, stack: err.stack }) }, 'unhandled error');
    return reply.status(500).send({ error: { code: 'INTERNAL', message: 'Something went wrong on our side. Quote the request ID when contacting support.', requestId: req.id } });
  });
  app.setNotFoundHandler((req, reply) => {
    if (config.webDist && req.method === 'GET' && !req.url.startsWith('/api/') && existsSync(config.webDist)) {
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
    app.addHook('onClose', async () => stop());
  }
  app.addHook('onClose', async () => hub.close());
  return app;
}

async function resolveSession(db: Db, config: Config, token: string) {
  const row = await db.one<{
    id: string; tenant_id: string; user_id: string; auth_strength: string; state: string; created_at: Date; last_seen_at: Date;
    expires_at: Date; revoked_at: Date | null; email: string; display_name: string; status: string;
  }>(
    `SELECT s.id, s.tenant_id, s.user_id, s.auth_strength, s.state, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at,
            u.email, u.display_name, u.status
       FROM user_sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1`, [sha256(token)]);
  if (!row || row.revoked_at || row.status !== 'active' || new Date(row.expires_at) < new Date()) return null;
  const idleMs = Date.now() - new Date(row.last_seen_at).getTime();
  if (idleMs > config.sessionIdleMinutes * 60_000) return null;
  if (idleMs > 60_000) await db.query('UPDATE user_sessions SET last_seen_at = now() WHERE id = $1', [row.id]);
  const roles = (await db.query<{ role_key: string }>('SELECT role_key FROM role_assignments WHERE user_id = $1', [row.user_id])).map((r) => r.role_key);
  return {
    tenantId: row.tenant_id, userId: row.user_id, email: row.email, displayName: row.display_name, roles,
    sessionId: row.id, authStrength: row.auth_strength as 'password', sessionCreatedAt: new Date(row.created_at).toISOString(),
    state: row.state as 'active',
  };
}

export function setCsrfCookie(reply: FastifyReply, config: Config): string {
  const token = randomBytes(24).toString('base64url');
  reply.setCookie(CSRF_COOKIE, token, { path: '/', sameSite: 'strict', secure: config.publicUrl.startsWith('https://'), httpOnly: false });
  return token;
}

export function sessionCookieOpts(config: Config, maxAgeSec: number) {
  return { path: '/', httpOnly: true, sameSite: 'lax' as const, secure: config.publicUrl.startsWith('https://'), maxAge: maxAgeSec };
}

export type Req = FastifyRequest<{ Params: Record<string, string> }>;
