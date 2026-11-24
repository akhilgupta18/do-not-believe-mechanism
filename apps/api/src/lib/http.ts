import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z, type ZodTypeAny } from 'zod';
import { zodToJsonSchema } from 'zod-to-json-schema';
import { hasPermission, type AuthStrength } from '@zt/shared';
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
}

declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthContext | null;
    clientIp: string;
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

export function requirePerm(req: FastifyRequest, ...perms: string[]): AuthContext {
  const a = requireAuth(req);
  if (!perms.some((p) => hasPermission(a.roles, p))) {
    throw new AppError('FORBIDDEN', 'You do not have permission to perform this action.', { required: perms });
  }
  return a;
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
interface RouteDoc { method: Method; url: string; summary: string; tag: string; permission?: string; body?: ZodTypeAny; query?: ZodTypeAny; auth?: 'session' | 'connector' | 'device' | 'none'; rateLimit?: { max: number; timeWindow: string } }
export const ROUTE_DOCS: RouteDoc[] = [];

export function route<B extends ZodTypeAny = ZodTypeAny, Q extends ZodTypeAny = ZodTypeAny>(
  app: FastifyInstance, doc: Omit<RouteDoc, 'body' | 'query'> & { body?: B; query?: Q },
  handler: (req: FastifyRequest<{ Params: Record<string, string> }>, reply: FastifyReply, input: { body: z.infer<B>; query: z.infer<Q> }) => Promise<unknown>,
) {
  ROUTE_DOCS.push(doc as RouteDoc);
  app.route({
    method: doc.method,
    url: doc.url,
    config: doc.rateLimit ? { rateLimit: doc.rateLimit } : undefined,
    handler: async (req, reply) => {
      const body = doc.body ? parse(doc.body, req.body) : (undefined as z.infer<B>);
      const query = doc.query ? parse(doc.query, req.query) : (undefined as z.infer<Q>);
      return handler(req as FastifyRequest<{ Params: Record<string, string> }>, reply, { body, query });
    },
  });
}

export function buildOpenApi(publicUrl: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  const seen = new Set<string>();
  for (const d of ROUTE_DOCS) {
    const key = `${d.method} ${d.url}`;
    if (seen.has(key)) continue; seen.add(key);
    const p = d.url.replace(/:(\w+)/g, '{$1}').replace(/\*$/, '{path}');
    const params = [...d.url.matchAll(/:(\w+)/g)].map((m) => ({ name: m[1], in: 'path', required: true, schema: { type: 'string' } }));
    const op: Record<string, unknown> = {
      summary: d.summary, tags: [d.tag],
      description: [d.permission ? `Requires permission \`${d.permission}\`.` : '', d.auth === 'connector' ? 'Authenticated with a connector bearer secret.' : d.auth === 'none' ? 'Unauthenticated.' : ''].filter(Boolean).join(' '),
      parameters: params,
      responses: { 200: { description: 'OK' }, default: { description: 'Error', content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } } },
    };
    if (d.query) {
      const js = zodToJsonSchema(d.query, { target: 'openApi3' }) as { properties?: Record<string, unknown> };
      for (const [name, schema] of Object.entries(js.properties ?? {})) (op.parameters as unknown[]).push({ name, in: 'query', schema });
    }
    if (d.body) op.requestBody = { required: true, content: { 'application/json': { schema: zodToJsonSchema(d.body, { target: 'openApi3' }) } } };
    if (d.auth === 'connector') op.security = [{ connectorBearer: [] }];
    else if (d.auth !== 'none') op.security = [{ sessionCookie: [] }];
    (paths[p] ??= {})[d.method.toLowerCase()] = op;
  }
  return {
    openapi: '3.0.3',
    info: { title: 'Zero Trust Access Platform API', version: '0.1.0', description: 'Control-plane and broker API. State-changing requests with a session cookie must send the `X-CSRF-Token` header (value of the `zt_csrf` cookie).' },
    servers: [{ url: publicUrl }],
    components: {
      securitySchemes: {
        sessionCookie: { type: 'apiKey', in: 'cookie', name: 'zt_session' },
        connectorBearer: { type: 'http', scheme: 'bearer' },
      },
      schemas: {
        Error: { type: 'object', properties: { error: { type: 'object', properties: { code: { type: 'string' }, message: { type: 'string' }, details: {}, requestId: { type: 'string' } }, required: ['code', 'message'] } } },
      },
    },
    paths,
  };
}
