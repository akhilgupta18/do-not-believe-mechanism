import type { FastifyInstance } from 'fastify';
import { Readable } from 'node:stream';
import { z } from 'zod';
import { auditBase, likeParam, requirePerm, route } from '../lib/http.ts';
import { getSettings } from '../services/tenant.ts';

/** What people requested from apps (services/requestLog.ts). */
export default async function requestLogRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;
  const filters = z.object({
    userId: z.string().max(64).optional(),
    appId: z.string().max(64).optional(),
    sessionId: z.string().max(64).optional(),
    q: z.string().max(100).optional().describe('Part of a path, an email address, or a request ID'),
    status: z.enum(['1', '2', '3', '4', '5']).optional().describe('First digit of the status'),
    from: z.string().datetime().optional(),
    to: z.string().datetime().optional(),
  });
  const COLS = `seq, at, user_id, email, app_id, app_name, session_id, device_id, source_ip, method, path, status, bytes, ms, request_id`;
  const WHERE = `tenant_id = $1 AND ($2::text IS NULL OR user_id = $2) AND ($3::text IS NULL OR app_id = $3) AND ($4::text IS NULL OR session_id = $4)
    AND ($5::text IS NULL OR lower(path || ' ' || email || ' ' || request_id) LIKE $5) AND ($6::int IS NULL OR status / 100 = $6) AND ($7::timestamptz IS NULL OR at >= $7) AND ($8::timestamptz IS NULL OR at <= $8)`;
  const params = (tenantId: string, f: z.infer<typeof filters>) => [
    tenantId,
    f.userId ?? null,
    f.appId ?? null,
    f.sessionId ?? null,
    likeParam(f.q),
    f.status ? Number(f.status) : null,
    f.from ?? null,
    f.to ?? null,
  ];

  route(
    app,
    {
      method: 'GET',
      url: '/api/request-log',
      summary: 'Requests people made to apps, newest first (only while the request log is on; cursor = seq)',
      tag: 'Audit',
      permission: 'audit:read',
      view: 'request log',
      query: filters.extend({
        before: z.coerce.number().int().optional(),
        limit: z.coerce.number().int().min(1).max(500).default(100),
      }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'audit:read');
      const s = await getSettings(db, a.tenantId);
      const items = await db.query<{ seq: string }>(
        `SELECT ${COLS} FROM request_log WHERE ${WHERE} AND ($9::bigint IS NULL OR seq < $9) ORDER BY seq DESC LIMIT $10`,
        [...params(a.tenantId, query), query.before ?? null, query.limit],
      );
      return {
        on: s.requestLog,
        days: s.requestLogDays,
        items,
        nextCursor: items.length === query.limit ? Number(items.at(-1)!.seq) : null,
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/request-log/export',
      summary: 'The request log as NDJSON (same filters)',
      tag: 'Audit',
      permission: 'audit:read',
      query: filters,
    },
    async (req, reply, { query }) => {
      const a = requirePerm(req, 'audit:read');
      await audit.record({
        ...auditBase(req),
        action: 'request_log.exported',
        result: 'success',
        details: { ...query },
      });
      const p = params(a.tenantId, query);
      async function* lines() {
        for (let after = '0'; ;) {
          const rows = await db.query<{ seq: string }>(
            `SELECT ${COLS} FROM request_log WHERE ${WHERE} AND seq > $9 ORDER BY seq LIMIT 1000`,
            [...p, after],
          );
          for (const r of rows) yield `${JSON.stringify(r)}\n`;
          if (rows.length < 1000) return;
          after = rows.at(-1)!.seq;
        }
      }
      return reply
        .type('application/x-ndjson')
        .header(
          'content-disposition',
          `attachment; filename="requests-${new Date().toISOString().slice(0, 10)}.ndjson"`,
        )
        .send(Readable.from(lines()));
    },
  );
}
