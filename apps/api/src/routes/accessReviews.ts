import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import {
  auditBase,
  can,
  denyInEmergencySession,
  requirePerm,
  route,
  safeName,
  safeText,
  type AuthContext,
} from '../lib/http.ts';
import { afterMonths, closeReview, removeAccess, reviewSchedule, startReview } from '../services/accessReviews.ts';
import { requireRecentStrongAuth } from './passkeys.ts';

const SEE = ['policies:write', 'requests:read', 'apps:write:owned'];
const seesAll = (a: AuthContext) => can(a, 'policies:write') || can(a, 'requests:read');
const sensitivities = z.array(z.enum(['low', 'medium', 'high', 'critical'])).max(4);
const unanswered = z.enum(['remove', 'keep']).describe('What the deadline does with access nobody confirmed');
/** A cell of a CSV file. Names are other people's text: a spreadsheet must not run one as a formula. */
const cell = (v: unknown) => {
  const s =
    v === null || v === undefined
      ? ''
      : v instanceof Date
        ? v.toISOString()
        : Array.isArray(v)
          ? v.join('; ')
          : String(v);
  return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"`;
};

interface Item {
  id: string;
  application_id: string;
  app_name: string;
  user_id: string;
  user_email: string;
  user_name: string;
  reviewer_id: string | null;
  decision: string | null;
  decider: string | null;
  /** Answered by a security admin. */ decided_final: boolean;
}

/** Access reviews (services/accessReviews.ts). */
export default async function accessReviewRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit } = d;
  const COUNTS = `count(i.id)::int AS total, count(i.id) FILTER (WHERE i.decision IS NULL)::int AS open, count(i.id) FILTER (WHERE i.decision = 'keep')::int AS keep, count(i.id) FILTER (WHERE i.decision = 'remove')::int AS remove, count(i.id) FILTER (WHERE i.outcome = 'removed_unanswered')::int AS removed_unanswered,
    count(i.id) FILTER (WHERE i.decision IS NULL AND i.reviewer_id = $2)::int AS mine`;
  const list = (a: AuthContext, id?: string) =>
    db.query<{ id: string; name: string; status: string }>(
      `SELECT r.id, r.name, r.status, r.unanswered, r.created_at, r.due_at, r.closed_at, c.email AS created_by, ${COUNTS}
      FROM access_reviews r JOIN access_review_items i ON i.review_id = r.id AND ($3::boolean OR i.reviewer_id = $2) LEFT JOIN users c ON c.id = r.created_by
     WHERE r.tenant_id = $1 AND ($4::text IS NULL OR r.id = $4) GROUP BY r.id, c.email ORDER BY r.created_at DESC LIMIT 100`,
      [a.tenantId, a.userId, seesAll(a), id ?? null],
    );
  const one = async (a: AuthContext, id: string) => {
    const r = (await list(a, id))[0];
    if (!r) throw notFound('Access review');
    return r;
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/access-reviews',
      summary: 'Access reviews (security admins and auditors: all; app owners: those with questions for them)',
      tag: 'Access reviews',
      permission: 'policies:write',
    },
    async (req) => {
      const a = requirePerm(req, ...SEE);
      return { items: await list(a) };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-reviews',
      summary: 'Start an access review: owners are asked who still needs their apps',
      tag: 'Access reviews',
      permission: 'policies:write',
      body: z
        .object({
          name: safeName(120),
          days: z.number().int().min(1).max(90).default(14),
          unanswered: unanswered.default('remove'),
          scope: z
            .object({
              all: z.boolean().optional(),
              applications: z.array(z.string().max(64)).max(500).optional(),
              sensitivities: sensitivities.optional(),
            })
            .strict()
            .refine(
              (s) => s.all || s.applications?.length || s.sensitivities?.length,
              'Choose at least one application',
            ),
        })
        .strict(),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'policies:write');
      denyInEmergencySession(a, 'start access reviews');
      requireRecentStrongAuth(a, 'starting an access review');
      const r = await startReview(d, auditBase(req), { ...body, createdBy: a.userId });
      reply.status(201);
      return { id: r.id, questions: r.items };
    },
  );

  const schedule = z
    .object({
      everyMonths: z.union([z.literal(0), z.literal(1), z.literal(3), z.literal(6), z.literal(12)]),
      days: z.number().int().min(1).max(90),
      unanswered,
      sensitivities: sensitivities.min(1, 'Choose at least one sensitivity'),
    })
    .strict();
  route(
    app,
    {
      method: 'GET',
      url: '/api/access-reviews/schedule',
      summary: 'When access reviews start by themselves',
      tag: 'Access reviews',
      permission: 'policies:write',
    },
    async (req) => {
      const a = requirePerm(req, 'policies:write', 'requests:read');
      const { since, ...s } = await reviewSchedule(db, a.tenantId);
      const next = afterMonths(new Date(since ?? Date.now()), s.everyMonths);
      return { ...s, nextAt: s.everyMonths ? next.toISOString() : null };
    },
  );
  route(
    app,
    {
      method: 'PUT',
      url: '/api/access-reviews/schedule',
      summary: 'Repeat access reviews every 1, 3, 6 or 12 months (0: never)',
      tag: 'Access reviews',
      permission: 'settings:write',
      body: schedule,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change access reviews');
      requireRecentStrongAuth(a, 'changing access reviews');
      const before = await reviewSchedule(db, a.tenantId);
      const since = before.everyMonths === body.everyMonths && before.since ? before.since : new Date().toISOString();
      await db.query(
        `UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || jsonb_build_object('accessReviews', $2::jsonb), updated_at = now() WHERE id = $1`,
        [a.tenantId, JSON.stringify({ ...body, since })],
      );
      await audit.record({
        ...auditBase(req),
        action: 'access_review.schedule_changed',
        result: 'success',
        target: { type: 'tenant', id: a.tenantId },
        details: { from: before, to: body },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/access-reviews/:id',
      summary: 'One access review with its questions (at most 500 at a time)',
      tag: 'Access reviews',
      view: 'access review',
      permission: 'policies:write',
      query: z.object({
        state: z.enum(['open', 'answered', 'all']).default('all'),
        appId: z.string().max(64).optional(),
      }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, ...SEE);
      const review = await one(a, req.params.id!);
      const rows = await db.query<Item>(
        `SELECT i.id, i.application_id, i.app_name, i.user_id, i.user_email, i.user_name, i.via, i.last_used_at, i.reviewer_id, v.email AS reviewer, i.decision, i.decided_by AS decider, i.decided_final, x.email AS decided_by, i.decided_at, i.note, i.outcome
        FROM access_review_items i LEFT JOIN users v ON v.id = i.reviewer_id LEFT JOIN users x ON x.id = i.decided_by
       WHERE i.tenant_id = $1 AND i.review_id = $2 AND ($3::boolean OR i.reviewer_id = $4) AND ($5 = 'all' OR ($5 = 'open') = (i.decision IS NULL)) AND ($6::text IS NULL OR i.application_id = $6)
       ORDER BY i.app_name, i.application_id, i.user_name, i.id LIMIT 501`,
        [a.tenantId, review.id, seesAll(a), a.userId, query.state, query.appId ?? null],
      );
      return {
        ...review,
        truncated: rows.length > 500,
        items: rows.slice(0, 500).map(({ decider, decided_final, ...i }) => ({
          ...i,
          canDecide: review.status === 'open' && mayAnswer(a, i) && !finalFor(a, { ...i, decider, decided_final }),
        })),
      };
    },
  );
  /** The app's owner, or any security admin; nobody about their own access. */
  const mayAnswer = (a: AuthContext, i: Pick<Item, 'user_id' | 'reviewer_id'>) =>
    !a.breakGlass && i.user_id !== a.userId && (can(a, 'policies:write') || i.reviewer_id === a.userId);
  /** What a security admin removed stays removed, whatever the app's owner says: only a security admin gives it back. */
  const finalFor = (a: AuthContext, i: Pick<Item, 'decision' | 'decider' | 'decided_final'>) =>
    i.decision === 'remove' && !!i.decided_final && i.decider !== a.userId && !can(a, 'policies:write');

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-reviews/:id/decisions',
      summary:
        'Answer questions: "remove" takes the access away at once, "keep" confirms it (and gives back what this review took; what a security admin removed, only a security admin gives back)',
      tag: 'Access reviews',
      permission: 'policies:write',
      body: z
        .object({
          decision: z.enum(['keep', 'remove']),
          items: z.array(z.string().max(64)).min(1).max(200),
          note: safeText(500).optional(),
        })
        .strict(),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'policies:write', 'apps:write:owned');
      denyInEmergencySession(a, 'answer access reviews');
      const ids = [...new Set(body.items)];
      return db.tx(async (t) => {
        // The deadline takes the same row: an answer comes before it, or not at all.
        const r = await t.one<{ id: string; name: string; status: string }>(
          `SELECT id, name, status FROM access_reviews WHERE tenant_id = $1 AND id = $2 FOR SHARE`,
          [a.tenantId, req.params.id],
        );
        const items = r
          ? await t.query<Item>(
              `SELECT *, decided_by AS decider FROM access_review_items WHERE tenant_id = $1 AND review_id = $2 AND id = ANY($3::text[]) ORDER BY id FOR UPDATE`,
              [a.tenantId, r.id, ids],
            )
          : [];
        const visible = items.filter((i) => seesAll(a) || i.reviewer_id === a.userId);
        if (!r || visible.length !== ids.length) throw notFound('Access review');
        if (r.status !== 'open')
          throw new AppError(
            'CONFLICT',
            'This review is closed. To give access back, open the application or the person.',
          );
        if (!items.every((i) => mayAnswer(a, i)))
          throw new AppError('FORBIDDEN', 'Someone else has to answer for your own access.');
        if (items.some((i) => finalFor(a, i)))
          throw new AppError(
            'FORBIDDEN',
            'A security administrator removed this access. Only a security administrator can give it back.',
          );
        // Taking back someone else's "no" is what DELETE /api/access-removals does, so it asks for the same.
        if (body.decision === 'keep' && items.some((i) => i.decision === 'remove' && i.decider !== a.userId))
          requireRecentStrongAuth(a, 'giving access back');
        for (const i of items) {
          const about = { type: 'user', id: i.user_id, label: i.user_email };
          const details = { reviewId: r.id, applicationId: i.application_id, application: i.app_name };
          await t.query(
            `UPDATE access_review_items SET decision = $2, decided_by = $3, decided_at = now(), note = $4, decided_final = $5 WHERE id = $1`,
            [i.id, body.decision, a.userId, body.note ?? null, can(a, 'policies:write')],
          );
          if (body.decision === 'remove') {
            if (
              await removeAccess(t, {
                tenantId: a.tenantId,
                userId: i.user_id,
                appId: i.application_id,
                reviewId: r.id,
                by: a.userId,
                final: can(a, 'policies:write'),
              })
            )
              await audit.record(
                {
                  ...auditBase(req),
                  action: 'access.removed',
                  result: 'success',
                  target: about,
                  reason: body.note,
                  details,
                },
                t,
              );
          } else {
            // Changed their mind: only what this very review took away comes back.
            const back =
              i.decision === 'remove' &&
              (await t.one(
                `DELETE FROM access_removals WHERE tenant_id = $1 AND user_id = $2 AND application_id = $3 AND review_id = $4 RETURNING id`,
                [a.tenantId, i.user_id, i.application_id, r.id],
              ));
            await audit.record(
              {
                ...auditBase(req),
                action: back ? 'access.restored' : 'access.confirmed',
                result: 'success',
                target: about,
                reason: body.note,
                details,
              },
              t,
            );
          }
        }
        return { ok: true, answered: items.length };
      });
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-reviews/:id/close',
      summary: 'End an access review now',
      tag: 'Access reviews',
      permission: 'policies:write',
      body: z.object({ unanswered }).strict(),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'policies:write');
      denyInEmergencySession(a, 'end access reviews');
      requireRecentStrongAuth(a, 'ending an access review');
      const review = await one(a, req.params.id!);
      const out = await closeReview(d, auditBase(req), review.id, body.unanswered, a.userId);
      if (!out) throw new AppError('CONFLICT', 'This review is already closed.');
      return { ok: true, ...out };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/access-reviews/:id/export',
      summary: 'The review as a CSV file, as evidence for an audit',
      tag: 'Access reviews',
      permission: 'requests:read',
    },
    async (req, reply) => {
      const a = requirePerm(req, 'policies:write', 'requests:read');
      const review = (await one(a, req.params.id!)) as Record<string, unknown> & { id: string };
      const rows = await db.query<Record<string, unknown>>(
        `SELECT i.app_name, i.user_email, i.user_name, i.via, i.last_used_at, v.email AS reviewer, i.decision, x.email AS decided_by, i.decided_at, i.note, i.outcome FROM access_review_items i LEFT JOIN users v ON v.id = i.reviewer_id LEFT JOIN users x ON x.id = i.decided_by
      WHERE i.tenant_id = $1 AND i.review_id = $2 ORDER BY i.app_name, i.user_email`,
        [a.tenantId, review.id],
      );
      await audit.record({
        ...auditBase(req),
        action: 'access_review.exported',
        result: 'success',
        target: { type: 'access_review', id: review.id, label: String(review.name) },
        details: { rows: rows.length },
      });
      const head = [
        'review',
        'started_utc',
        'due_utc',
        'closed_utc',
        'application',
        'person',
        'name',
        'access_through',
        'last_used_utc',
        'asked',
        'answer',
        'answered_by',
        'answered_utc',
        'note',
        'outcome',
      ];
      const lines = rows.map((r) =>
        [
          review.name,
          review.created_at,
          review.due_at,
          review.closed_at,
          r.app_name,
          r.user_email,
          r.user_name,
          r.via,
          r.last_used_at,
          r.reviewer ?? 'security admins',
          r.decision,
          r.decided_by,
          r.decided_at,
          r.note,
          r.outcome,
        ]
          .map(cell)
          .join(','),
      );
      reply
        .type('text/csv; charset=utf-8')
        .header('content-disposition', `attachment; filename="access-review-${review.id}.csv"`);
      // nosemgrep: direct-response-write -- a CSV file to save, never a page; cell() keeps formulas out
      return reply.send(`${head.join(',')}\r\n${lines.join('\r\n')}\r\n`);
    },
  );

  // ---- What reviews took away ------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/access-removals',
      summary: 'Standing access that was removed in access reviews (the latest 500)',
      tag: 'Access reviews',
      permission: 'policies:write',
      query: z.object({ userId: z.string().max(64).optional(), appId: z.string().max(64).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, ...SEE);
      return {
        items: await db.query(
          `SELECT m.id, m.user_id, u.email AS user_email, m.application_id, p.name AS app_name, m.created_at, b.email AS removed_by, m.review_id FROM access_removals m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL JOIN applications p ON p.id = m.application_id AND p.deleted_at IS NULL LEFT JOIN users b ON b.id = m.removed_by
      WHERE m.tenant_id = $1 AND ($2::text IS NULL OR m.user_id = $2) AND ($3::text IS NULL OR m.application_id = $3) AND ($4::boolean OR p.owner_user_id = $5) ORDER BY m.created_at DESC LIMIT 500`,
          [a.tenantId, query.userId ?? null, query.appId ?? null, seesAll(a), a.userId],
        ),
      };
    },
  );
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/access-removals/:id',
      summary: 'Give removed access back: groups and policies count again',
      tag: 'Access reviews',
      permission: 'policies:write',
    },
    async (req) => {
      const a = requirePerm(req, 'policies:write');
      denyInEmergencySession(a, 'give access back');
      requireRecentStrongAuth(a, 'giving access back');
      const r = await db.tx(async (t) => {
        const back = await t.one<{ user_id: string; application_id: string; email: string; app: string }>(
          `DELETE FROM access_removals m USING users u, applications p WHERE m.tenant_id = $1 AND m.id = $2 AND m.user_id <> $3 AND u.id = m.user_id AND p.id = m.application_id RETURNING m.user_id, m.application_id, u.email, p.name AS app`,
          [a.tenantId, req.params.id, a.userId],
        );
        // An open review that said "remove" would otherwise close with "removed" as its evidence, for somebody who has the access.
        if (back)
          await t.query(
            `UPDATE access_review_items i SET decision = 'keep', decided_by = $4, decided_at = now(), decided_final = true, note = 'Access given back' FROM access_reviews r
              WHERE r.id = i.review_id AND r.status = 'open' AND i.tenant_id = $1 AND i.user_id = $2 AND i.application_id = $3 AND i.decision = 'remove'`,
            [a.tenantId, back.user_id, back.application_id, a.userId],
          );
        return back;
      });
      if (!r) {
        if (await db.one(`SELECT 1 FROM access_removals WHERE tenant_id = $1 AND id = $2`, [a.tenantId, req.params.id]))
          throw new AppError('FORBIDDEN', 'Another administrator has to give you your own access back.');
        throw notFound('Removed access');
      }
      await audit.record({
        ...auditBase(req),
        action: 'access.restored',
        result: 'success',
        target: { type: 'user', id: r.user_id, label: r.email },
        details: { applicationId: r.application_id, application: r.app },
      });
      return { ok: true };
    },
  );
}
