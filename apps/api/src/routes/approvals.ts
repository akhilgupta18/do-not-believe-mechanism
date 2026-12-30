import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, requireAuth, requirePerm, route, safeText } from '../lib/http.ts';
import { approve, mayDecide, type ApprovalRow } from '../services/secondAdmin.ts';

/** Changes that wait for a second administrator (services/secondAdmin.ts). */
export default async function approvalRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;

  route(
    app,
    {
      method: 'GET',
      url: '/api/approvals',
      summary: 'Changes waiting for a second administrator, or decided ones (the latest 200)',
      tag: 'Approvals',
      permission: 'settings:read',
      query: z.object({ status: z.enum(['pending', 'closed']).default('pending') }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'settings:read');
      const rows = await db.query<ApprovalRow & { asked: string; decided: string | null }>(
        `SELECT r.*, u.email AS asked, x.email AS decided FROM admin_approvals r JOIN users u ON u.id = r.requested_by LEFT JOIN users x ON x.id = r.decided_by
        WHERE r.tenant_id = $1 AND (CASE WHEN r.status = 'pending' AND r.expires_at <= now() THEN 'expired' ELSE r.status END = 'pending') = $2 ORDER BY r.created_at DESC LIMIT 201`,
        [a.tenantId, query.status === 'pending'],
      );
      return {
        truncated: rows.length > 200,
        items: rows.slice(0, 200).map((r) => ({
          id: r.id,
          kind: r.kind,
          status: r.status === 'pending' && new Date(r.expires_at) <= new Date() ? 'expired' : r.status,
          summary: r.summary,
          changes: r.changes,
          target: { type: r.target_type, id: r.target_id, label: r.target_label },
          superOnly: r.super_only,
          requestedBy: r.asked,
          sourceIp: r.source_ip,
          createdAt: r.created_at,
          expiresAt: r.expires_at,
          decidedBy: r.decided,
          decidedAt: r.decided_at,
          note: r.note,
          mine: r.requested_by === a.userId,
          canDecide: r.status === 'pending' && mayDecide(a, r),
        })),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/approvals/:id/approve',
      summary: 'Approve a change someone else asked for; it is made at once',
      tag: 'Approvals',
      permission: 'policies:write',
    },
    async (req, reply) => {
      requirePerm(req, 'policies:write');
      return approve(app, req, reply, req.params.id!);
    },
  );

  const close =
    (verdict: 'rejected' | 'cancelled') => async (req: Parameters<typeof auditBase>[0], id: string, note?: string) => {
      const a = requireAuth(req);
      const r = await db.one<ApprovalRow>(
        `SELECT * FROM admin_approvals WHERE tenant_id = $1 AND id = $2 AND requested_by IS NOT NULL`,
        [a.tenantId, id],
      );
      if (!r) throw notFound('Approval');
      if (verdict === 'cancelled' && r.requested_by !== a.userId)
        throw new AppError('FORBIDDEN', 'Only the person who asked can withdraw this.');
      if (verdict === 'rejected' && !mayDecide(a, r))
        throw new AppError(
          'FORBIDDEN',
          r.requested_by === a.userId
            ? 'This is your own request: withdraw it instead.'
            : 'Only another super admin can decide this change.',
        );
      const done = await db.one(
        `UPDATE admin_approvals SET status = $3, decided_by = $4, decided_at = now(), note = $5, request_enc = NULL WHERE tenant_id = $1 AND id = $2 AND status = 'pending' RETURNING id`,
        [a.tenantId, id, verdict, a.userId, note ?? null],
      );
      if (!done) throw new AppError('CONFLICT', 'This request was already decided.');
      await audit.record({
        ...auditBase(req),
        action: `approval.${verdict}`,
        result: verdict === 'rejected' ? 'denied' : 'info',
        target: { type: r.target_type ?? 'approval', id: r.target_id ?? r.id, label: r.target_label ?? r.summary },
        reason: note,
        details: { approvalId: r.id, kind: r.kind, summary: r.summary },
      });
      return { ok: true, status: verdict };
    };
  const reject = close('rejected');
  const cancel = close('cancelled');
  route(
    app,
    {
      method: 'POST',
      url: '/api/approvals/:id/reject',
      summary: 'Refuse a change someone else asked for',
      tag: 'Approvals',
      permission: 'policies:write',
      body: z
        .object({ note: safeText(500).optional() })
        .strict()
        .prefault({}),
    },
    async (req, _r, { body }) => {
      denyInEmergencySession(requirePerm(req, 'policies:write'), 'decide about changes');
      return reject(req, req.params.id!, body.note);
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/approvals/:id/withdraw',
      summary: 'Withdraw a change I asked for',
      tag: 'Approvals',
      permission: 'policies:write',
    },
    async (req) => {
      requirePerm(req, 'policies:write');
      return cancel(req, req.params.id!);
    },
  );
}
