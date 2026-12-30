import { describeRequirements, standingRules, type AccessContext } from '@dnb/policy';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, can, denyInEmergencySession, requireAuth, route, safeText, type AuthContext } from '../lib/http.ts';
import { mayDecide } from '../services/accessReviews.ts';
import { layout, sendEmail, type Message } from '../services/email.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { writeBindings } from './policies.ts';
import { loadPolicies, loadUserFacts } from '../services/context.ts';

/**
 * Just-in-time access: a person asks for an app, for a reason and a time ("4 h of the production database,
 * incident #123"). The app's owner or a security admin decides; nobody decides their own request. An approved
 * request becomes a policy for exactly that person and app, which ends by itself: the policy engine stops counting it
 * at its end time, and a sweep then removes it and ends the sessions opened with it. The app's own
 * requirements (its standing rules, `standingRules` in @dnb/policy) and the guardrails still apply: a request grants who
 * may open the app, never from what device or with what sign-in.
 */
export const MAX_PENDING_PER_USER = 5;
export const REQUEST_DURATIONS = [15, 30, 60, 120, 240, 480, 1440, 4320, 10080];

interface RequestRow {
  id: string;
  tenant_id: string;
  user_id: string;
  application_id: string;
  reason: string;
  minutes: number;
  read_only: boolean;
  status: string;
  decided_by: string | null;
  decided_at: Date | null;
  decision_note: string | null;
  starts_at: Date | null;
  expires_at: Date | null;
  policy_id: string | null;
  created_at: Date;
}
interface AppRow {
  id: string;
  name: string;
  owner_user_id: string | null;
  requests_enabled: boolean;
  request_max_minutes: number;
  status: string;
  sensitivity: string;
  app_type: string;
}
const APP_ROW = `SELECT id, name, owner_user_id, requests_enabled, request_max_minutes, status, sensitivity, app_type FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`;
/** An owner approves alone (no security admin's second look): for a working day at most, and never on high or critical apps. */
export const OWNER_MAX_MINUTES = 480;
const ADMIN_ONLY = new Set(['high', 'critical']);

const iso = (d: Date | string | null) => (d ? new Date(d).toISOString() : null);
export const durationWords = (m: number) =>
  m % 1440 === 0 ? `${m / 1440} day${m === 1440 ? '' : 's'}` : m % 60 === 0 ? `${m / 60} h` : `${m} min`;

function view(
  r: RequestRow & {
    user_email?: string;
    user_name?: string | null;
    app_name?: string;
    decided_by_email?: string | null;
  },
) {
  return {
    id: r.id,
    status: r.status,
    reason: r.reason,
    minutes: r.minutes,
    readOnly: r.read_only,
    createdAt: iso(r.created_at),
    user: { id: r.user_id, email: r.user_email, displayName: r.user_name ?? null },
    application: { id: r.application_id, name: r.app_name },
    decidedBy: r.decided_by_email ?? null,
    decidedAt: iso(r.decided_at),
    note: r.decision_note,
    startsAt: iso(r.starts_at),
    expiresAt: iso(r.expires_at),
  };
}
const SELECT = `SELECT r.*, u.email AS user_email, u.display_name AS user_name, ap.name AS app_name, ap.sensitivity AS app_sensitivity, ap.app_type, d.email AS decided_by_email
  FROM access_requests r JOIN users u ON u.id = r.user_id JOIN applications ap ON ap.id = r.application_id LEFT JOIN users d ON d.id = r.decided_by`;

/** May this person decide requests for this app? Security admins for every app, owners for their own. */
const decider = (a: AuthContext, ap: Pick<AppRow, 'owner_user_id'>) =>
  can(a, 'policies:write') || (ap.owner_user_id === a.userId && can(a, 'apps:write:owned'));

/** Text a person typed (a reason, a note) is never mailed: mail clients turn its URLs into links, sent from the
 *  organization's own address (a phishing channel). The mail says where to read it. */
async function mail(d: AppDeps, tenantId: string, m: Message) {
  if (!m.to.length) return;
  try {
    await sendEmail(d, tenantId, 'account', m);
  } catch {
    /* best effort: the console shows every request too */
  }
}
async function deciders(db: Db, tenantId: string, ap: AppRow, requester: string): Promise<string[]> {
  if (!ap.owner_user_id || ap.owner_user_id === requester) return []; // security admins are told through Settings → Alerts
  const o = await db.one<{ email: string }>(
    `SELECT email FROM users WHERE tenant_id = $1 AND id = $2 AND status = 'active' AND deleted_at IS NULL AND ${mayDecide('users')}`,
    [tenantId, ap.owner_user_id],
  );
  return o ? [o.email] : [];
}

/** End a temporary grant: the policy goes, and so do the sessions opened with it. */
export async function endGrant(
  t: Db,
  tenantId: string,
  requestId: string,
  status: 'expired' | 'ended',
  by: string | null,
): Promise<RequestRow | null> {
  const r = await t.one<RequestRow>(
    `UPDATE access_requests SET status = $3, ended_by = $4, expires_at = LEAST(expires_at, now())
    WHERE tenant_id = $1 AND id = $2 AND status = 'approved' RETURNING *`,
    [tenantId, requestId, status, by],
  );
  if (!r) return null;
  if (r.policy_id) {
    await t.query(
      `UPDATE policies SET deleted_at = now(), enabled = false, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
      [tenantId, r.policy_id],
    );
    await t.query(`DELETE FROM policy_bindings WHERE policy_id = $1`, [r.policy_id]); // read whenever policies are loaded: they would pile up
    await t.query(
      `UPDATE access_sessions SET terminated_at = now(), termination_reason = $3 WHERE tenant_id = $1 AND policy_id = $2 AND terminated_at IS NULL`,
      [tenantId, r.policy_id, status === 'expired' ? 'Temporary access ended' : 'Temporary access was ended early'],
    );
  }
  return r;
}

/** What the person will still have to meet, for whoever decides: one line for each rule, and meeting one is enough. */
async function requirementsFor(
  db: Db,
  tenantId: string,
  r: RequestRow & { app_sensitivity?: string; app_type?: string },
): Promise<string[]> {
  const user = await loadUserFacts(db, tenantId, r.user_id);
  if (!user) return [];
  const ctx = {
    user,
    application: { id: r.application_id, sensitivity: r.app_sensitivity, type: r.app_type },
  } as unknown as AccessContext;
  const rules = standingRules(await loadPolicies(db, tenantId), ctx, r.read_only).map((p) =>
    describeRequirements(p.conditions ?? {}).join(', '),
  );
  return rules.includes('') ? [] : [...new Set(rules)]; // a rule that asks for nothing: nothing more is needed
}

const PENDING_DAYS = 14;

/** Grants that reached their end (each in its own transaction; the policy engine already stopped counting them). */
export async function accessRequestSweep(d: Pick<AppDeps, 'db' | 'audit'>): Promise<number> {
  const due = await d.db.query<{ id: string; tenant_id: string }>(
    `SELECT id, tenant_id FROM access_requests WHERE status = 'approved' AND expires_at <= now() ORDER BY expires_at LIMIT 200`,
  );
  let n = 0;
  let failed: unknown;
  for (const x of due) {
    // One that can't be ended must not hold up the others.
    await d.db
      .tx(async (t) => {
        const r = await endGrant(t, x.tenant_id, x.id, 'expired', null);
        if (!r) return;
        n++;
        await d.audit.record(
          {
            tenantId: x.tenant_id,
            actor: { type: 'system', label: 'access-requests' },
            action: 'access_request.expired',
            result: 'info',
            target: { type: 'access_request', id: r.id, label: r.id },
            details: { userId: r.user_id, applicationId: r.application_id },
          },
          t,
        );
      })
      .catch((e: unknown) => {
        failed ??= e;
      });
  }
  // A question nobody answered: after two weeks it no longer says what the person needs. Those of people who left go at once.
  await d.db
    .query(`UPDATE access_requests r SET status = 'expired' WHERE status = 'pending' AND (created_at < now() - interval '${PENDING_DAYS} days'
    OR EXISTS (SELECT 1 FROM users u WHERE u.id = r.user_id AND (u.deleted_at IS NOT NULL OR u.status = 'disabled')))`);
  if (failed) throw failed; // said in the log, after everything else is done
  return n;
}

export default async function accessRequestRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config } = d;
  const consoleUrl = config.webOrigin;

  // ---- The person asking -------------------------------------------------------------------------
  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/apps/:id/requests',
      summary: 'Ask for temporary access to an app, with a reason',
      tag: 'Access requests',
      body: z
        .object({
          reason: safeText(500).trim().min(5, 'Say why you need access (at least a few words).'),
          minutes: z
            .number()
            .int()
            .refine((m) => REQUEST_DURATIONS.includes(m), 'Choose one of the offered durations.'),
          readOnly: z.boolean().default(false),
        })
        .strict(),
    },
    async (req, reply, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'asking for access');
      if ((await loadUserFacts(db, a.tenantId, a.userId))?.guest)
        throw new AppError('FORBIDDEN', "Guests can't ask for apps here. Ask the person who invited you.");
      const ap = await db.one<AppRow>(APP_ROW, [a.tenantId, req.params.id]);
      if (!ap || ap.status !== 'published') throw notFound('Application');
      if (!ap.requests_enabled)
        throw new AppError('FORBIDDEN', `${ap.name} doesn't take access requests. Ask its owner or your IT team.`);
      // Read-only can't be kept on SSH or a database connection: it would be approved and then refused at the door.
      if (body.readOnly && ap.app_type !== 'web')
        throw new AppError(
          'VALIDATION_FAILED',
          `Read-only access is not possible for ${ap.name} (SSH, database and other direct connections). Ask for full access.`,
          { fields: [{ path: 'readOnly', message: 'Web apps only' }] },
        );
      if (body.minutes > ap.request_max_minutes)
        throw new AppError(
          'VALIDATION_FAILED',
          `${ap.name} can be requested for at most ${durationWords(ap.request_max_minutes)}.`,
          { fields: [{ path: 'minutes', message: `At most ${durationWords(ap.request_max_minutes)}` }] },
        );
      if (!d.limiter.take(`access-request:${a.tenantId}:${a.userId}`, 20))
        throw new AppError('RATE_LIMITED', 'Too many requests. Wait a minute and try again.');
      const id = newId('areq');
      await db.tx(async (t) => {
        // Serialized per person, so the limit on open requests holds under concurrent asks.
        await t.query(`SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, [a.tenantId, a.userId]);
        const open = await t.one<{ n: number; same: number }>(
          `SELECT count(*)::int AS n, count(*) FILTER (WHERE application_id = $3)::int AS same FROM access_requests WHERE tenant_id = $1 AND user_id = $2 AND status = 'pending'`,
          [a.tenantId, a.userId, ap.id],
        );
        if (open!.same)
          throw new AppError(
            'CONFLICT',
            `You already asked for ${ap.name}. Wait for an answer, or withdraw that request first.`,
          );
        if (open!.n >= MAX_PENDING_PER_USER)
          throw new AppError(
            'CONFLICT',
            `You have ${MAX_PENDING_PER_USER} requests waiting already. Withdraw one first.`,
          );
        await t.query(
          `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes, read_only) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [id, a.tenantId, a.userId, ap.id, body.reason, body.minutes, body.readOnly],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'access_request.created',
            result: 'info',
            target: { type: 'application', id: ap.id, label: ap.name },
            reason: body.reason,
            details: { requestId: id, minutes: body.minutes, readOnly: body.readOnly },
          },
          t,
        );
      });
      await mail(d, a.tenantId, {
        to: await deciders(db, a.tenantId, ap, a.userId),
        subject: `Access request: ${ap.name} for ${durationWords(body.minutes)}`,
        ...layout({
          title: `${a.email} asks for ${ap.name}`,
          intro: [
            `For ${durationWords(body.minutes)}${body.readOnly ? ', read-only' : ''}. Their reason is in the console.`,
          ],
          button: { label: 'Approve or deny', url: `${consoleUrl}/admin/access-requests?id=${encodeURIComponent(id)}` },
          footer: ['You get this because you own this application in Do Not Believe.'],
        }),
      });
      reply.status(201);
      return { id, status: 'pending' };
    },
  );

  route(
    app,
    { method: 'GET', url: '/api/portal/requests', summary: 'My access requests (latest 50)', tag: 'Access requests' },
    async (req) => {
      const a = requireAuth(req);
      const rows = await db.query<RequestRow>(
        `${SELECT} WHERE r.tenant_id = $1 AND r.user_id = $2 ORDER BY r.created_at DESC LIMIT 50`,
        [a.tenantId, a.userId],
      );
      return { items: rows.map(view) };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/requests/:id/withdraw',
      summary: 'Withdraw my request, or end my temporary access early',
      tag: 'Access requests',
    },
    async (req) => {
      const a = requireAuth(req);
      const r = await db.tx(async (t) => {
        const mine = await t.one<RequestRow & { app_name: string }>(
          `SELECT r.*, ap.name AS app_name FROM access_requests r JOIN applications ap ON ap.id = r.application_id WHERE r.tenant_id = $1 AND r.id = $2 AND r.user_id = $3 FOR UPDATE OF r`,
          [a.tenantId, req.params.id, a.userId],
        );
        if (!mine || !['pending', 'approved'].includes(mine.status)) throw notFound('Open request');
        if (mine.status === 'pending')
          await t.query(`UPDATE access_requests SET status = 'cancelled' WHERE id = $1`, [mine.id]);
        else await endGrant(t, a.tenantId, mine.id, 'ended', a.userId);
        await audit.record(
          {
            ...auditBase(req),
            action: mine.status === 'pending' ? 'access_request.cancelled' : 'access_request.ended',
            result: 'success',
            target: { type: 'application', id: mine.application_id, label: mine.app_name },
            details: { requestId: mine.id },
          },
          t,
        );
        return mine;
      });
      return { ok: true, status: r.status === 'pending' ? 'cancelled' : 'ended' };
    },
  );

  // ---- The people deciding -----------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/access-requests',
      summary: 'Access requests to decide or follow (security admins: all apps; owners: their apps)',
      tag: 'Access requests',
      query: z.object({
        status: z.enum(['pending', 'approved', 'closed']).default('pending'),
        id: z.string().max(64).optional(),
      }),
    },
    async (req, _r, { query }) => {
      const a = requireAuth(req);
      const all = can(a, 'policies:write') || can(a, 'requests:read');
      if (!all && !can(a, 'apps:write:owned'))
        throw new AppError('FORBIDDEN', 'Only security admins, auditors and app owners see access requests.');
      const status = query.status === 'closed' ? ['denied', 'cancelled', 'expired', 'ended'] : [query.status];
      // `id`: that one request (from an email), whatever has become of it.
      const rows = await db.query<RequestRow>(
        `${SELECT} WHERE r.tenant_id = $1 AND CASE WHEN $5::text IS NULL THEN r.status = ANY($2::text[]) ELSE r.id = $5 END AND ($3::boolean OR ap.owner_user_id = $4)
      ORDER BY r.created_at DESC LIMIT 201`,
        [a.tenantId, status, all, a.userId, query.id ?? null],
      );
      const items = [];
      for (const r of rows.slice(0, 200))
        items.push({
          ...view(r),
          mine: r.user_id === a.userId,
          ...(r.status === 'pending' ? { requirements: await requirementsFor(db, a.tenantId, r) } : {}),
        });
      return { truncated: rows.length > 200, items };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-requests/:id/approve',
      summary: 'Approve an access request (possibly for less time)',
      tag: 'Access requests',
      body: z
        .object({ minutes: z.number().int().min(15).max(10080).optional(), note: safeText(500).optional() })
        .strict()
        .prefault({}),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'approving access');
      const out = await db.tx(async (t) => {
        const r = await t.one<RequestRow & { user_email: string; user_status: string }>(
          `SELECT r.*, u.email AS user_email, u.status AS user_status FROM access_requests r JOIN users u ON u.id = r.user_id
        WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE OF r`,
          [a.tenantId, req.params.id],
        );
        if (!r) throw notFound('Access request');
        const ap = await t.one<AppRow>(APP_ROW, [a.tenantId, r.application_id]);
        if (!ap) throw notFound('Application');
        if (!decider(a, ap))
          throw new AppError('FORBIDDEN', "Only the app's owner or a security admin can decide this request.");
        if (r.user_id === a.userId)
          throw new AppError('FORBIDDEN', "You can't approve your own request. Another approver has to.");
        requireRecentStrongAuth(a, 'approving access');
        if (r.status !== 'pending')
          throw new AppError(
            'CONFLICT',
            `This request was already ${r.status === 'approved' ? 'approved' : r.status}.`,
          );
        if (r.user_status !== 'active') throw new AppError('CONFLICT', 'The person who asked is no longer active.');
        // Within the app's settings now (they may have changed since the request was made).
        if (!ap.requests_enabled)
          throw new AppError(
            'CONFLICT',
            `${ap.name} no longer takes access requests. Deny this request, or switch requests on again.`,
          );
        if (ap.status !== 'published')
          throw new AppError('CONFLICT', `${ap.name} is not published, so nobody could open it. Deny this request.`);
        const admin = can(a, 'policies:write');
        if (!admin && ADMIN_ONLY.has(ap.sensitivity))
          throw new AppError(
            'FORBIDDEN',
            `${ap.name} is a ${ap.sensitivity}-sensitivity app: only a security admin can approve access to it.`,
          );
        const minutes = Math.min(
          body.minutes ?? r.minutes,
          r.minutes,
          ap.request_max_minutes,
          admin ? Infinity : OWNER_MAX_MINUTES,
        );
        const policyId = newId('pol');
        const ends = await t.one<{ starts: Date; ends: Date }>(
          `SELECT now() AS starts, now() + make_interval(mins => $1::int) AS ends`,
          [minutes],
        );
        await t.query(
          `INSERT INTO policies (id, tenant_id, name, description, enabled, mode, effect, priority, subjects, actions, conditions, obligations, created_by, status, expires_at, access_request_id)
        VALUES ($1,$2,$3,$4,true,'enforce','allow',$10,$5,NULL,'{}'::jsonb,$6,$7,'active',$8,$9)`,
          [
            policyId,
            a.tenantId,
            `Temporary access: ${r.user_email} → ${ap.name}`,
            `Approved by ${a.email}: ${r.reason}`.slice(0, 500),
            JSON.stringify({ users: [r.user_id] }),
            JSON.stringify(r.read_only ? { readOnly: true } : {}),
            a.userId,
            ends!.ends,
            r.id,
            r.read_only ? 10_001 : 0,
          ],
        ); // full access wins over a standing read-only rule; read-only never takes away what a standing rule gives
        await writeBindings(t, a.tenantId, policyId, { applications: [ap.id] });
        await t.query(
          `UPDATE access_requests SET status = 'approved', decided_by = $2, decided_at = now(), decision_note = $3, minutes = $4, starts_at = $5, expires_at = $6, policy_id = $7 WHERE id = $1`,
          [r.id, a.userId, body.note ?? null, minutes, ends!.starts, ends!.ends, policyId],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'access_request.approved',
            result: 'success',
            target: { type: 'application', id: ap.id, label: ap.name },
            reason: body.note,
            details: {
              requestId: r.id,
              userId: r.user_id,
              user: r.user_email,
              minutes,
              requested: r.minutes,
              readOnly: r.read_only,
              expiresAt: ends!.ends.toISOString(),
              policyId,
            },
          },
          t,
        );
        return { r, ap, minutes, ends: ends!.ends };
      });
      await mail(d, a.tenantId, {
        to: [out.r.user_email],
        subject: `Approved: ${out.ap.name} for ${durationWords(out.minutes)}`,
        ...layout({
          title: `You can open ${out.ap.name} now`,
          intro: [
            `${a.email} approved your request for ${durationWords(out.minutes)}. Access ends by itself at ${out.ends.toISOString().slice(0, 16).replace('T', ' ')} UTC.`,
            ...(body.note ? ['They left a note: it is in the portal, under your requests.'] : []),
          ],
          button: { label: 'Open the portal', url: `${consoleUrl}/portal` },
          footer: ['You get this because you asked for access in Do Not Believe.'],
        }),
      });
      return { ok: true, status: 'approved', minutes: out.minutes, expiresAt: out.ends.toISOString() };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-requests/:id/deny',
      summary: 'Deny an access request',
      tag: 'Access requests',
      body: z
        .object({ note: safeText(500).optional() })
        .strict()
        .prefault({}),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      const out = await db.tx(async (t) => {
        const r = await t.one<RequestRow & { user_email: string; app_name: string; owner_user_id: string | null }>(
          `SELECT r.*, u.email AS user_email, ap.name AS app_name, ap.owner_user_id FROM access_requests r JOIN users u ON u.id = r.user_id JOIN applications ap ON ap.id = r.application_id
        WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE OF r`,
          [a.tenantId, req.params.id],
        );
        if (!r) throw notFound('Access request');
        if (!decider(a, r))
          throw new AppError('FORBIDDEN', "Only the app's owner or a security admin can decide this request.");
        if (r.status !== 'pending') throw new AppError('CONFLICT', `This request was already ${r.status}.`);
        await t.query(
          `UPDATE access_requests SET status = 'denied', decided_by = $2, decided_at = now(), decision_note = $3 WHERE id = $1`,
          [r.id, a.userId, body.note ?? null],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'access_request.denied',
            result: 'success',
            target: { type: 'application', id: r.application_id, label: r.app_name },
            reason: body.note,
            details: { requestId: r.id, userId: r.user_id, user: r.user_email },
          },
          t,
        );
        return r;
      });
      await mail(d, a.tenantId, {
        to: [out.user_email],
        subject: `Not approved: ${out.app_name}`,
        ...layout({
          title: `Your request for ${out.app_name} was not approved`,
          intro: [
            `${a.email} denied it.`,
            ...(body.note ? ['They left a note: it is in the portal, under your requests.'] : []),
          ],
          footer: ['You get this because you asked for access in Do Not Believe.'],
        }),
      });
      return { ok: true, status: 'denied' };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/access-requests/:id/end',
      summary: 'End temporary access early',
      tag: 'Access requests',
    },
    async (req) => {
      const a = requireAuth(req);
      await db.tx(async (t) => {
        const r = await t.one<RequestRow & { app_name: string; owner_user_id: string | null; user_email: string }>(
          `SELECT r.*, ap.name AS app_name, ap.owner_user_id, u.email AS user_email FROM access_requests r JOIN applications ap ON ap.id = r.application_id JOIN users u ON u.id = r.user_id
        WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE OF r`,
          [a.tenantId, req.params.id],
        );
        if (!r || r.status !== 'approved') throw notFound('Active temporary access');
        if (!decider(a, r))
          throw new AppError('FORBIDDEN', "Only the app's owner or a security admin can end this access.");
        await endGrant(t, a.tenantId, r.id, 'ended', a.userId);
        await audit.record(
          {
            ...auditBase(req),
            action: 'access_request.ended',
            result: 'success',
            target: { type: 'application', id: r.application_id, label: r.app_name },
            details: { requestId: r.id, userId: r.user_id, user: r.user_email },
          },
          t,
        );
      });
      return { ok: true, status: 'ended' };
    },
  );
}
