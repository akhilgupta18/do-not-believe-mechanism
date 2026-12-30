import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { canonical } from '../lib/audit.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, can, denyInEmergencySession, handlerOf, type AuthContext } from '../lib/http.ts';
import { requireRecentStrongAuth } from '../routes/passkeys.ts';

/**
 * Four-eyes approval (Settings → "A second administrator approves risky changes"). A handler calls `secondAdmin` once it knows
 * what is about to change. The request is then stored instead of made; when a different administrator approves it, the same
 * handler runs again as the person who asked, with every one of its checks, and only if what it is about hasn't changed.
 *
 * One person with two accounts would defeat it, so whatever makes a second administrator (their role, letting a disabled one
 * back in, whom an identity provider vouches for) needs approval itself, and an emergency account never counts as one.
 */
export const APPROVAL_DAYS = 7;
const MAX_WAITING = 20;
/** Who may approve anything: whoever gets one of these roles can be the second pair of eyes. */
export const APPROVERS = ['super_admin', 'security_admin'];

export interface Ask {
  kind: string;
  summary: string;
  changes?: string[];
  target?: { type: string; id?: string; label?: string };
  /** Only a super admin may approve it. */
  superOnly: boolean;
  /** What the request is about, as it is now. */
  state: unknown;
}

const LONG = 2000;
const shown = (v: unknown): string => {
  const s = v === null || v === undefined || v === '' ? 'none' : typeof v === 'string' ? v : JSON.stringify(v);
  return s.length > LONG ? `${s.slice(0, LONG)}… (and ${s.length - LONG} more characters)` : s;
};
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
/**
 * What the approver reads about one value: nothing if it stays the same. Compared whole, never by a shortened text: of a list, what is
 * added and removed; of an object, the parts that change.
 */
export function changeLines(label: string, was: unknown, now: unknown): string[] {
  const same = (a: unknown, b: unknown) => canonical(a ?? null) === canonical(b ?? null);
  if (now === undefined || same(was, now) || (shown(was) === 'none' && shown(now) === 'none')) return [];
  if (Array.isArray(now) && (Array.isArray(was) || was === null || was === undefined)) {
    const old = (was ?? []) as unknown[];
    const added = now.filter((x) => !old.some((y) => same(x, y)));
    const removed = old.filter((x) => !now.some((y) => same(x, y)));
    if (!old.length || !now.length)
      return [`${label}: ${shown(old.length ? old : null)} → ${shown(now.length ? now : null)}`];
    const parts = [
      ...(added.length ? [`added ${added.map(shown).join(', ')}`] : []),
      ...(removed.length ? [`removed ${removed.map(shown).join(', ')}`] : []),
    ];
    return [`${label}: ${parts.join('; ') || `another order: ${shown(now)}`}`];
  }
  if (isObject(was) && isObject(now))
    return [...new Set([...Object.keys(was), ...Object.keys(now)])].flatMap((k) =>
      changeLines(`${label}.${k}`, was[k], now[k] ?? null),
    );
  return [`${label}: ${shown(was)} → ${shown(now)}`];
}

/** Read from the database, not the cache: another replica may have switched it on this moment. */
export async function fourEyesOn(db: Pick<Db, 'one'>, tenantId: string): Promise<boolean> {
  return (
    (
      await db.one<{ on: boolean }>(
        `SELECT COALESCE((settings->>'fourEyes')::boolean, false) AS on FROM tenants WHERE id = $1`,
        [tenantId],
      )
    )?.on === true
  );
}

/** Returns if the change may be made now. Otherwise it is stored for a second administrator, and this throws APPROVAL_REQUIRED. */
export async function secondAdmin(d: AppDeps, req: FastifyRequest, ask: Ask): Promise<void> {
  const a = req.auth!;
  const state = canonical(ask.state);
  if (a.approval) {
    if (a.approval.state !== state)
      throw new AppError(
        'CONFLICT',
        'This was changed after the request was made, so the request no longer means the same. Ask for it to be made again.',
        { reason: 'CHANGED_SINCE_REQUEST' },
      );
    return;
  }
  if (!(await fourEyesOn(d.db, a.tenantId))) return;
  denyInEmergencySession(a, 'make changes that need a second administrator');
  requireRecentStrongAuth(a, 'asking for this change');
  const id = newId('apr');
  const target = ask.target;
  const request = await d.keys.encrypt(
    a.tenantId,
    'approval.request',
    JSON.stringify({ params: req.params ?? {}, query: req.query ?? {}, body: req.body ?? null }),
  );
  await d.db.tx(async (t) => {
    await t.query(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, [a.userId]); // the limit holds for requests at the same moment
    // Asked again: the newer one counts.
    await t.query(
      `UPDATE admin_approvals SET status = 'cancelled', request_enc = NULL, decided_at = now(), note = 'Replaced by a newer request'
      WHERE tenant_id = $1 AND requested_by = $2 AND kind = $3 AND target_id IS NOT DISTINCT FROM $4 AND status = 'pending'`,
      [a.tenantId, a.userId, ask.kind, target?.id ?? null],
    );
    if (
      (await t.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM admin_approvals WHERE tenant_id = $1 AND requested_by = $2 AND status = 'pending' AND expires_at > now()`,
        [a.tenantId, a.userId],
      ))!.n >= MAX_WAITING
    ) {
      throw new AppError(
        'CONFLICT',
        `${MAX_WAITING} of your changes are waiting for a second administrator already. Withdraw one first (Approvals).`,
      );
    }
    await t.query(
      `INSERT INTO admin_approvals (id, tenant_id, requested_by, kind, summary, changes, target_type, target_id, target_label, super_only, route, request_enc, state, source_ip, expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, now() + make_interval(days => ${APPROVAL_DAYS}))`,
      [
        id,
        a.tenantId,
        a.userId,
        ask.kind,
        ask.summary,
        JSON.stringify(ask.changes ?? []),
        target?.type ?? null,
        target?.id ?? null,
        target?.label ?? null,
        ask.superOnly,
        `${req.method} ${req.routeOptions.url}`,
        request,
        state,
        req.clientIp,
      ],
    );
    await d.audit.record(
      {
        ...auditBase(req),
        action: 'approval.requested',
        result: 'info',
        target: { type: target?.type ?? 'approval', id: target?.id ?? id, label: target?.label ?? ask.summary },
        reason: ask.summary,
        details: { approvalId: id, kind: ask.kind, changes: ask.changes ?? [] },
      },
      t,
    );
  });
  throw new AppError(
    'APPROVAL_REQUIRED',
    `Not changed yet: ${ask.superOnly ? 'another super admin' : 'another administrator'} has to approve this first. The request is under Approvals.`,
    { approvalId: id },
  );
}

export interface ApprovalRow {
  id: string;
  tenant_id: string;
  requested_by: string;
  kind: string;
  summary: string;
  changes: string[];
  target_type: string | null;
  target_id: string | null;
  target_label: string | null;
  super_only: boolean;
  route: string;
  request_enc: string | null;
  state: string;
  source_ip: string | null;
  status: string;
  created_at: Date;
  expires_at: Date;
  decided_by: string | null;
  decided_at: Date | null;
  note: string | null;
}

/** May this person decide it? Not their own, not with an emergency account. */
export const mayDecide = (a: AuthContext, r: Pick<ApprovalRow, 'super_only' | 'requested_by'>) =>
  !a.breakGlass &&
  r.requested_by !== null &&
  r.requested_by !== a.userId &&
  (r.super_only ? a.roles.includes('super_admin') : can(a, 'policies:write'));

const aboutIt = (r: ApprovalRow) => ({
  type: r.target_type ?? 'approval',
  id: r.target_id ?? r.id,
  label: r.target_label ?? r.summary,
});

/** Approve, and make the change as the person who asked. */
export async function approve(
  app: FastifyInstance,
  req: FastifyRequest,
  reply: FastifyReply,
  id: string,
): Promise<unknown> {
  const d = app.deps;
  const a = req.auth!;
  denyInEmergencySession(a, 'approve changes');
  requireRecentStrongAuth(a, 'approving a change');
  const seen = await d.db.one<ApprovalRow>(
    `SELECT * FROM admin_approvals WHERE tenant_id = $1 AND id = $2 AND requested_by IS NOT NULL`,
    [a.tenantId, id],
  );
  if (!seen) throw notFound('Approval');
  if (seen.requested_by === a.userId)
    throw new AppError('FORBIDDEN', 'You asked for this change yourself: a different administrator has to approve it.');
  if (!mayDecide(a, seen)) throw new AppError('FORBIDDEN', 'Only another super admin can approve this change.');
  // Claimed by exactly one approver, before anything happens. The answer to "did it run?" is never lost: 'running' that stays is reported by the sweep.
  const r = await d.db.one<ApprovalRow>(
    `UPDATE admin_approvals SET status = 'running', decided_by = $3, decided_at = now() WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND expires_at > now() RETURNING *`,
    [a.tenantId, id, a.userId],
  );
  if (!r) throw new AppError('CONFLICT', 'This request was already decided, withdrawn, or is too old.');
  await d.audit.record({
    ...auditBase(req),
    action: 'approval.approved',
    result: 'success',
    target: aboutIt(r),
    reason: r.summary,
    details: { approvalId: r.id, kind: r.kind, requestedBy: r.requested_by },
  });
  const finish = (status: 'done' | 'failed', note: string | null) =>
    d.db.query(
      `UPDATE admin_approvals SET status = $3, note = $4, request_enc = NULL WHERE tenant_id = $1 AND id = $2`,
      [a.tenantId, r.id, status, note],
    );
  try {
    const u = await d.db.one<{ email: string; display_name: string }>(
      `SELECT email, display_name FROM users WHERE tenant_id = $1 AND id = $2 AND status = 'active' AND deleted_at IS NULL AND kind = 'person'`,
      [a.tenantId, r.requested_by],
    );
    if (!u) throw new AppError('CONFLICT', 'The administrator who asked for this no longer has an active account.');
    const roles = (
      await d.db.query<{ role_key: string }>(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [
        r.requested_by,
      ])
    ).map((x) => x.role_key);
    const run = handlerOf(app, r.route);
    if (!run || !r.request_enc)
      throw new AppError(
        'CONFLICT',
        'This request can no longer be carried out (it was made with another version). Ask for it to be made again.',
      );
    const sent = JSON.parse(await d.keys.decrypt(a.tenantId, 'approval.request', r.request_enc)) as {
      params: object;
      query: object;
      body: unknown;
    };
    const auth: AuthContext = {
      tenantId: a.tenantId,
      userId: r.requested_by,
      email: u.email,
      displayName: u.display_name,
      roles,
      sessionId: '',
      authStrength: 'mfa',
      sessionCreatedAt: new Date(r.created_at).toISOString(),
      state: 'active',
      approval: { state: r.state },
    };
    const value = (v: unknown) => ({ value: v, writable: true, configurable: true });
    const as = Object.create(req, {
      auth: value(auth),
      params: value(sent.params),
      query: value(sent.query),
      body: value(sent.body ?? undefined),
      clientIp: value(r.source_ip ?? req.clientIp),
    }) as FastifyRequest;
    await run(as, reply);
  } catch (e) {
    const why = e instanceof AppError ? e.message : 'An internal error. See the server log.';
    await finish('failed', why);
    await d.audit.record({
      ...auditBase(req),
      action: 'approval.failed',
      result: 'failure',
      target: aboutIt(r),
      reason: why,
      details: { approvalId: r.id, kind: r.kind },
    });
    // The approver's own sign-in is fine: whatever was refused concerns the request.
    if (e instanceof AppError)
      throw new AppError('CONFLICT', `Approved, but the change could not be made: ${why}`, e.details);
    throw e;
  }
  await finish('done', null);
  return { ok: true, status: 'done' };
}

/** Waiting too long; and one that was approved while this server went away: whether it was made is in the audit log. */
export async function approvalSweep(db: Pick<Db, 'query'>): Promise<void> {
  await db.query(
    `UPDATE admin_approvals SET status = 'expired', request_enc = NULL, decided_at = now() WHERE status = 'pending' AND expires_at <= now()`,
  );
  await db.query(
    `UPDATE admin_approvals SET status = 'failed', request_enc = NULL, note = 'The server stopped while making this change. Check whether it was made (audit log).' WHERE status = 'running' AND decided_at < now() - interval '10 minutes'`,
  );
}
