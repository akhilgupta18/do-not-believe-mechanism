import { noteView } from '../services/viewLog.ts';
import { VERSION } from './version.ts';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { z, type ZodTypeAny } from 'zod';
import { hasPermission, type AuthStrength } from '@dnb/shared';
import { AppError } from './errors.ts';
import type { AuditInput } from './audit.ts';

export interface AuthContext {
  tenantId: string;
  userId: string;
  email: string;
  displayName: string;
  roles: string[];
  sessionId: string;
  authStrength: AuthStrength;
  sessionCreatedAt: string;
  state: 'active' | 'mfa_pending';
  /** Signed in with a break-glass (emergency) account. */
  breakGlass?: boolean;
  /** MFA only on the word of an administrator about the identity provider (identity_providers.trust_mfa). */
  mfaVouched?: boolean;
  /** This request is being made after a second administrator approved it (services/secondAdmin.ts). */
  approval?: { state: string };
}

/** Did this very sign-in use a second factor? Not when only an administrator says so about the provider. */
export const provedFactor = (a: AuthContext) =>
  !a.mfaVouched && (a.authStrength === 'mfa' || a.authStrength === 'phishing_resistant');

declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthContext | null;
    clientIp: string;
    /** Refused before anyone was known: for the installation's log. */
    refusal?: { code: string; about?: Record<string, unknown> };
  }
}

export function parse<S extends ZodTypeAny>(schema: S, data: unknown): z.infer<S> {
  const r = schema.safeParse(data ?? {});
  if (!r.success) {
    throw new AppError('VALIDATION_FAILED', 'Some fields are missing or invalid.', {
      fields: r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
  }
  return r.data;
}

export function requireAuth(req: FastifyRequest): AuthContext {
  if (!req.auth || req.auth.state !== 'active') throw new AppError('UNAUTHENTICATED', 'Please sign in to continue.');
  return req.auth;
}

/** An emergency (break-glass) session must not change its own sign-in credentials: that would let whoever
 *  opened the envelope keep access after the account is resealed. */
export function denyInEmergencySession(a: AuthContext, what: string): void {
  if (a.breakGlass)
    throw new AppError(
      'FORBIDDEN',
      `Emergency sessions cannot ${what}. Reseal the account from a normal sign-in instead.`,
    );
}

/** Emergency (break-glass) accounts live at this reserved domain; no other account may use it (a database
 *  constraint enforces it too), so no IdP, SCIM sync or invitation can claim or collide with one. */
export const BREAK_GLASS_DOMAIN = 'break-glass.invalid';
export const isReservedEmail = (email: string) => email.trim().toLowerCase().endsWith(`@${BREAK_GLASS_DOMAIN}`);

export function requirePerm(req: FastifyRequest, ...perms: string[]): AuthContext {
  const a = requireAuth(req);
  if (!perms.some((p) => hasPermission(a.roles, p))) {
    throw new AppError('FORBIDDEN', 'You do not have permission to perform this action.', { required: perms });
  }
  return a;
}

/** Build a safe LIKE pattern from user search text: % and _ are matched literally (Postgres' default LIKE escape is backslash). */
export const likeParam = (q: string | undefined) => (q ? `%${q.toLowerCase().replace(/[\\%_]/g, '\\$&')}%` : null);

/**
 * PATCH body from a create schema: every field optional and NO defaults. (`.partial()` alone keeps
 * `.default()` values in Zod 4, so a PATCH of one field would reset every defaulted field.)
 */
export function patchSchema<T extends z.ZodObject>(schema: T): ReturnType<T['partial']> {
  const shape = Object.fromEntries(
    Object.entries(schema.shape).map(([k, v]) => {
      const inner = v instanceof z.ZodDefault ? (v as z.ZodDefault<ZodTypeAny>).unwrap() : (v as ZodTypeAny);
      return [k, inner.optional()];
    }),
  );
  return z.object(shape) as unknown as ReturnType<T['partial']>;
}

/** Single-line display names: no control characters at all (they end up in HTTP headers and logs). */
export const safeName = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .regex(/^[^\u0000-\u001f\u007f\u2028\u2029]*$/, 'Must not contain control characters or line breaks');
/** Free text (descriptions): newlines and tabs allowed, other control characters not. */
export const safeText = (max: number) =>
  z
    .string()
    .max(max)
    .regex(/^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]*$/, 'Must not contain control characters');

/** Defence in depth for every parsed body: reject strings with control characters other than \t \n \r, and
 *  broken Unicode (a lone surrogate, "\ud800" in JSON): PostgreSQL stores something else, or refuses it. */
export function hasForbiddenControlChars(v: unknown, depth = 0): boolean {
  if (depth > 32) return true;
  if (typeof v === 'string') return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(v) || !v.isWellFormed();
  if (Array.isArray(v)) return v.some((x) => hasForbiddenControlChars(x, depth + 1));
  if (v && typeof v === 'object')
    return Object.entries(v).some(
      ([k, x]) => hasForbiddenControlChars(k, depth + 1) || hasForbiddenControlChars(x, depth + 1),
    );
  return false;
}

export const can = (a: AuthContext, perm: string) => hasPermission(a.roles, perm);

/** Common audit fields derived from the request. */
export function auditBase(req: FastifyRequest): Pick<AuditInput, 'tenantId' | 'actor' | 'sourceIp' | 'requestId'> {
  const a = req.auth;
  return {
    tenantId: a?.tenantId ?? '',
    actor: a ? { type: 'user', id: a.userId, label: a.email } : { type: 'system' },
    sourceIp: req.clientIp,
    requestId: req.id,
  };
}

// ---- Route registry → OpenAPI ------------------------------------------------------------------
type Method = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
export interface RouteDoc {
  method: Method;
  url: string;
  summary: string;
  tag: string;
  permission?: string;
  body?: ZodTypeAny;
  query?: ZodTypeAny;
  auth?: 'session' | 'connector' | 'device' | 'none';
  /** A page about people or what they did: opening it is logged, if the organization wants that (services/viewLog.ts). */ view?: string;
  rateLimit?: { max: number; timeWindow: string; keyGenerator?: (req: FastifyRequest) => string };
  bodyLimit?: number;
}
export const ROUTE_DOCS: RouteDoc[] = [];

type Run = (req: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
/** Each server's handlers by "METHOD /url": an approved change is made by the handler it was sent to. */
const HANDLERS = new WeakMap<object, Map<string, Run>>();
export const handlerOf = (app: FastifyInstance, key: string) => HANDLERS.get(app.deps)?.get(key);

/** Per request, once: a credential check run when the request arrives (preAuth) and again in the handler costs one lookup. */
export function once<T>(req: FastifyRequest, key: string, fn: () => Promise<T>): Promise<T> {
  const r = req as unknown as Record<string, Promise<T> | undefined>;
  return (r[key] ??= fn());
}

export function route<B extends ZodTypeAny = ZodTypeAny, Q extends ZodTypeAny = ZodTypeAny>(
  app: FastifyInstance,
  doc: Omit<RouteDoc, 'body' | 'query'> & {
    body?: B;
    query?: Q;
    /** Connector and device routes: check the credential when the request arrives, before its body is read and
     *  validated, so nobody without one can make the API read and parse a large body (up to 15 MiB). */
    preAuth?: (req: FastifyRequest) => Promise<unknown>;
  },
  handler: (
    req: FastifyRequest<{ Params: Record<string, string> }>,
    reply: FastifyReply,
    input: { body: z.infer<B>; query: z.infer<Q> },
  ) => Promise<unknown>,
) {
  ROUTE_DOCS.push(doc as RouteDoc);
  const run: Run = async (req, reply) => {
    const body = doc.body ? parse(doc.body, req.body) : (undefined as z.infer<B>);
    const query = doc.query ? parse(doc.query, req.query) : (undefined as z.infer<Q>);
    const answer = await handler(req as FastifyRequest<{ Params: Record<string, string> }>, reply, { body, query });
    if (doc.view) await noteView(app.deps, req, doc.view);
    return answer;
  };
  if (!HANDLERS.has(app.deps)) HANDLERS.set(app.deps, new Map());
  HANDLERS.get(app.deps)!.set(`${doc.method} ${doc.url}`, run);
  app.route({
    method: doc.method,
    url: doc.url,
    config: doc.rateLimit ? { rateLimit: doc.rateLimit } : undefined,
    bodyLimit: doc.bodyLimit,
    ...(doc.preAuth
      ? {
          onRequest: async (req: FastifyRequest) => {
            await doc.preAuth!(req);
          },
        }
      : {}),
    handler: async (req, reply) => {
      // Session-authenticated routes run in TENANT mode: PostgreSQL row-level security confines every
      // query of this request to the caller's tenant (db/scope.ts).
      if ((doc.auth ?? 'session') === 'session' && req.auth) scopeToTenant(req.auth.tenantId);
      return run(req, reply);
    },
  });
}

/** zod → OpenAPI 3.0 schema (request side: defaults make fields optional). */
function toSchema(schema: ZodTypeAny): unknown {
  const { $schema: _drop, ...rest } = z.toJSONSchema(schema, {
    target: 'openapi-3.0',
    io: 'input',
    unrepresentable: 'any',
  }) as Record<string, unknown>;
  return rest;
}

export function buildOpenApi(publicUrl: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  const seen = new Set<string>();
  for (const d of ROUTE_DOCS) {
    const key = `${d.method} ${d.url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const p = d.url.replace(/:(\w+)/g, '{$1}').replace(/\*$/, '{path}');
    const params = [...d.url.matchAll(/:(\w+)/g)].map((m) => ({
      name: m[1],
      in: 'path',
      required: true,
      schema: { type: 'string' },
    }));
    const op: Record<string, unknown> = {
      summary: d.summary,
      tags: [d.tag],
      description: [
        d.permission ? `Requires permission \`${d.permission}\`.` : '',
        d.auth === 'connector'
          ? 'Authenticated with a connector bearer secret.'
          : d.url.startsWith('/platform/')
            ? 'Operator API: needs `Authorization: Bearer <DNB_PLATFORM_TOKEN>`; off without that setting.'
            : d.auth === 'none'
              ? 'Unauthenticated.'
              : '',
      ]
        .filter(Boolean)
        .join(' '),
      parameters: params,
      responses: {
        200: { description: 'OK' },
        default: {
          description: 'Error',
          content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } },
        },
      },
    };
    if (d.query) {
      const js = toSchema(d.query) as { properties?: Record<string, unknown> };
      for (const [name, schema] of Object.entries(js.properties ?? {}))
        (op.parameters as unknown[]).push({ name, in: 'query', schema });
    }
    if (d.body) op.requestBody = { required: true, content: { 'application/json': { schema: toSchema(d.body) } } };
    if (d.auth === 'connector') op.security = [{ connectorBearer: [] }];
    else if (d.auth === 'device') op.security = [{ deviceBearer: [] }];
    else if (d.auth !== 'none') op.security = [{ sessionCookie: [] }];
    (paths[p] ??= {})[d.method.toLowerCase()] = op;
  }
  return {
    openapi: '3.0.3',
    info: {
      title: 'Do Not Believe Access Platform API',
      version: VERSION,
      description:
        'Control-plane and broker API. State-changing requests with a session cookie must send the `X-CSRF-Token` header (value of the `dnb_csrf` cookie).',
    },
    servers: [{ url: publicUrl }],
    components: {
      securitySchemes: {
        sessionCookie: { type: 'apiKey', in: 'cookie', name: 'dnb_session' },
        connectorBearer: { type: 'http', scheme: 'bearer' },
        deviceBearer: { type: 'http', scheme: 'bearer', description: "The device agent's token, from enrollment." },
      },
      schemas: {
        Error: {
          type: 'object',
          properties: {
            error: {
              type: 'object',
              properties: {
                code: { type: 'string' },
                message: { type: 'string' },
                details: {},
                requestId: { type: 'string' },
              },
              required: ['code', 'message'],
            },
          },
        },
      },
    },
    paths,
  };
}
