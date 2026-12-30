import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { newId, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { endAppSessions } from './directory.ts';
import {
  auditBase,
  denyInEmergencySession,
  requireAuth,
  requirePerm,
  route,
  safeText,
  provedFactor,
} from '../lib/http.ts';
import { SESSION_COOKIE, sessionCookieOpts, setCsrfCookie } from '../app.ts';
import { createUserSession } from './auth.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { APPROVERS, fourEyesOn } from '../services/secondAdmin.ts';
import { forgetBrowsers } from '../services/signInBrowsers.ts';
import {
  CHECK_MINUTES,
  checkOut,
  codeDeliverable,
  demoCode,
  emailIsNew,
  expireChecks,
  inCooloff,
  mfaSessionCount,
  NEW_EMAIL_DAYS,
  newCode,
  resetWaits,
  sendCode,
  sendResetNotice,
  startCooloff,
  tryCode,
  usesDemoMailbox,
  type CheckRow,
} from '../services/identityChecks.ts';

/** Clears the authenticator app (TOTP) and everything about it, exactly like the admin reset. */
/** Everything that lets a phone sign in: the app, a half-finished setup, and any setup link still out there (who has it now?). */
export const RESET_TOTP_SQL = `mfa_secret_enc = NULL, mfa_enrolled = false, mfa_last_step = NULL, mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_failures = 0, mfa_locked_until = NULL, mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL`;

/** Only super admins may act on another super admin (same rule as the rest of the user directory). */
export async function assertCanManage(
  db: FastifyInstance['deps']['db'],
  actor: { roles: string[] },
  targetUserId: string,
) {
  if (actor.roles.includes('super_admin')) return;
  const t = await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [
    targetUserId,
  ]);
  if (t) throw new AppError('FORBIDDEN', 'Only super admins can change or remove another super admin.');
}

/**
 * Use a verified identity check for one reset: bound to the person, the admin who started it and the purpose;
 * single-use and time-limited. Throws IDENTITY_CHECK_REQUIRED otherwise.
 */
export async function consumeCheck(
  db: FastifyInstance['deps']['db'],
  o: {
    checkId?: string;
    tenantId: string;
    userId: string;
    requestedBy: string;
    purpose: 'mfa_reset' | 'mfa_setup' | 'password_reset';
  },
) {
  const c = o.checkId
    ? await db.one<{ method: string }>(
        `UPDATE identity_checks SET status = 'used', used_at = now()
      WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND requested_by = $4 AND purpose = $5 AND status = 'verified' AND expires_at > now()
      RETURNING method`,
        [o.checkId, o.tenantId, o.userId, o.requestedBy, o.purpose],
      )
    : undefined;
  if (!c)
    throw new AppError(
      'FORBIDDEN',
      'First confirm that the caller is really this person (identity check). The check must be verified, not expired, and started by you.',
      { reason: 'IDENTITY_CHECK_REQUIRED' },
    );
  return c.method as 'device' | 'email' | 'second_admin';
}

const NEW_ADDRESS = `This person's email address changed in the last ${NEW_EMAIL_DAYS} days, so a code sent there proves little. Use another check.`;

export default async function recoveryRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const names = async (ids: (string | null)[]) => {
    const list = [...new Set(ids.filter((x): x is string => !!x))];
    if (!list.length) return {};
    const rows = await db.query<{ id: string; display_name: string; email: string }>(
      `SELECT id, display_name, email FROM users WHERE id = ANY($1::text[])`,
      [list],
    );
    return Object.fromEntries(rows.map((r) => [r.id, r.display_name || r.email]));
  };
  const load = async (tenantId: string, id: string) => {
    await expireChecks(db, tenantId);
    const c = await db.one<CheckRow>(`SELECT * FROM identity_checks WHERE tenant_id = $1 AND id = $2`, [tenantId, id]);
    if (!c) throw notFound('Identity check');
    return c;
  };
  const target = async (tenantId: string, userId: string) => {
    const u = await db.one<{
      id: string;
      email: string;
      status: string;
      password_hash: string | null;
      mfa_enrolled: boolean;
    }>(
      `SELECT id, email, status, password_hash, mfa_enrolled FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
      [tenantId, userId],
    );
    if (!u) throw notFound('User');
    return u;
  };
  const isAdmin = async (userId: string) =>
    !!(await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [userId]));
  /** Per account and day: a new password sign-in would otherwise give a fresh count of starts and codes. */
  const HELPDESK_CODES = 10;
  const RECOVERY_STARTS = 5;
  const RECOVERY_WRONG_CODES = 15;
  /** `finishing`: a code is being entered. The start it belongs to was allowed; only wrong codes count then. */
  const recoveryPaused = async (
    a: { tenantId: string; userId: string; email: string },
    req: FastifyRequest,
    finishing = false,
  ) => {
    const r = await db.one<{ starts: number; tries: number }>(
      `SELECT count(*)::int AS starts, COALESCE(sum(code_attempts), 0)::int AS tries FROM identity_checks
       WHERE user_id = $1 AND purpose = 'self_recovery' AND created_at > now() - interval '24 hours'`,
      [a.userId],
    );
    if ((finishing || (r?.starts ?? 0) < RECOVERY_STARTS) && (r?.tries ?? 0) < RECOVERY_WRONG_CODES) return false;
    await db.query(
      `UPDATE identity_checks SET status = 'cancelled' WHERE user_id = $1 AND purpose = 'self_recovery' AND status = 'pending'`,
      [a.userId],
    );
    // One open signal: whoever keeps trying knows the password, but must not raise the person's risk without end.
    const raised = await db.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source)
      SELECT $1,$2,$3,'recovery_attempts','medium',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE tenant_id = $2 AND user_id = $3 AND kind = 'recovery_attempts' AND status = 'open') RETURNING id`,
      [
        newId('risk'),
        a.tenantId,
        a.userId,
        'Many self-service recovery attempts in one day: someone who knows the password may be guessing the emailed code. Recovery is paused for a day.',
      ],
    );
    if (raised.length)
      await audit.record({
        ...auditBase(req),
        action: 'user.recovery_paused',
        result: 'failure',
        target: { type: 'user', id: a.userId, label: a.email },
        reason: `${RECOVERY_STARTS} recovery starts or ${RECOVERY_WRONG_CODES} codes in a day`,
      });
    return true;
  };
  const PAUSED = () =>
    new AppError(
      'CONFLICT',
      'There were too many recovery attempts for this account today. Try again tomorrow, or contact your IT help desk.',
      { reason: 'RECOVERY_PAUSED' },
    );
  const untilText = (d: Date) => `${new Date(d).toISOString().slice(0, 16).replace('T', ' ')} UTC`;

  // ---- Helpdesk: identity checks before a reset -------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/users/:id/identity-check-methods',
      summary: 'Which identity checks are possible for this person right now',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      const u = await target(a.tenantId, req.params.id!);
      const newAddress = await emailIsNew(db, u.id);
      const guarded =
        (await fourEyesOn(db, a.tenantId)) &&
        !!(await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = ANY($2)`, [u.id, APPROVERS]));
      const mail = !newAddress && !guarded && (await codeDeliverable(app.deps, a.tenantId, u.email));
      const demo =
        usesDemoMailbox(app.deps, u.email) &&
        !(await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId]));
      const until = await inCooloff(db, u.id);
      return {
        device: {
          available: (await mfaSessionCount(db, u.id, config.sessionIdleMinutes)) > 0,
          note: 'The person approves in the portal, on a browser where they are still signed in with MFA.',
        },
        email: {
          available: mail,
          note: newAddress
            ? NEW_ADDRESS
            : guarded
              ? 'Not for administrators here: a second administrator approves risky changes.'
              : demo
                ? `Demo: no email is sent; the code for ${u.email} is under "Fetch demo code".`
                : mail
                  ? `A code goes to ${u.email}; the caller reads it back to you.`
                  : 'No mail server is set up (Settings → Email).',
        },
        second_admin: {
          available: true,
          note: 'You write how you checked (for example ID in person); a different administrator approves.',
        },
        recoveryUntil: until?.toISOString() ?? null,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/identity-checks',
      summary: "Start an identity check before resetting someone's sign-in",
      tag: 'Users',
      permission: 'users:write',
      rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
      body: z.object({
        purpose: z.enum(['mfa_reset', 'mfa_setup', 'password_reset']),
        method: z.enum(['device', 'email', 'second_admin']),
        justification: safeText(500).optional(),
      }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'start identity checks');
      requireRecentStrongAuth(a, 'starting an identity check');
      if (a.userId === req.params.id)
        throw new AppError('FORBIDDEN', "Ask another administrator: someone else must confirm it's really you.");
      await assertCanManage(db, a, req.params.id!);
      const u = await target(a.tenantId, req.params.id!);
      // A disabled account can be given a new sign-in before it is let in again (docs/outage.md, stolen account).
      if (u.status !== 'active' && !(u.status === 'disabled' && body.purpose !== 'mfa_setup'))
        throw new AppError('CONFLICT', 'This account is not active.');
      // Refused now, not after the caller has read out a code: these need an account that signs in with a password.
      if (
        body.purpose === 'password_reset' &&
        !(await db.one(`SELECT 1 FROM users WHERE id = $1 AND password_hash IS NOT NULL`, [u.id]))
      )
        throw new AppError('CONFLICT', 'This person signs in with single sign-on and has no password here.');
      // A setup link doesn't reset anything (and doesn't shorten the waiting period): it stays possible, or
      // someone whose link expired would be locked out until the waiting period ends.
      const until = body.purpose !== 'mfa_setup' ? await resetWaits(db, a.tenantId, u.id, body.purpose) : null;
      if (until)
        throw new AppError(
          'CONFLICT',
          `This person's sign-in was reset recently; another reset can start after ${untilText(until)}, or end the waiting period first.`,
          { reason: 'RECOVERY_COOLOFF' },
        );
      if (body.method === 'device' && (await mfaSessionCount(db, u.id, config.sessionIdleMinutes)) === 0) {
        throw new AppError(
          'CONFLICT',
          `${u.email} is not signed in anywhere with MFA. Use the email code or a second administrator.`,
        );
      }
      if (body.method === 'second_admin' && (body.justification ?? '').trim().length < 15) {
        throw new AppError(
          'VALIDATION_FAILED',
          'Write how you checked that it is really this person (at least 15 characters).',
          { fields: [{ path: 'justification', message: 'Required' }] },
        );
      }
      // The organization's mail goes through a server that an administrator chooses: with a code alone, one of them could take over another.
      if (
        body.method === 'email' &&
        (await fourEyesOn(db, a.tenantId)) &&
        (await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = ANY($2)`, [u.id, APPROVERS]))
      ) {
        throw new AppError(
          'CONFLICT',
          "This person is an administrator who approves other administrators' changes, so an emailed code is not enough. They confirm on their own device, or another administrator does.",
          { reason: 'SECOND_ADMIN_NEEDED' },
        );
      }
      if (body.method === 'email' && (await emailIsNew(db, u.id)))
        throw new AppError('CONFLICT', NEW_ADDRESS, { reason: 'EMAIL_CHANGED_RECENTLY' });
      // An administrator who keeps starting checks to guess the emailed code gets no further than a day's worth.
      if (
        body.method === 'email' &&
        (await db.one<{ n: number }>(
          `SELECT count(*)::int AS n FROM identity_checks WHERE user_id = $1 AND method = 'email' AND purpose <> 'self_recovery' AND created_at > now() - interval '24 hours'`,
          [u.id],
        ))!.n >= HELPDESK_CODES
      ) {
        await audit.record({
          ...auditBase(req),
          action: 'identity_check.started',
          result: 'denied',
          target: { type: 'user', id: u.id, label: u.email },
          reason: `${HELPDESK_CODES} emailed codes in a day`,
        });
        throw new AppError(
          'CONFLICT',
          `${HELPDESK_CODES} codes were already emailed to this person in the last 24 hours. Use another way to check.`,
          { reason: 'TOO_MANY_CODES' },
        );
      }
      const id = newId('idc');
      const code = body.method === 'email' ? newCode() : null;
      // One open check per person: an older one can't be used by mistake.
      await db.query(
        `UPDATE identity_checks SET status = 'cancelled' WHERE tenant_id = $1 AND user_id = $2 AND status IN ('pending', 'verified') AND purpose <> 'self_recovery'`,
        [a.tenantId, u.id],
      );
      await db.query(
        `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, code_hash, justification, expires_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + make_interval(mins => $9::int))`,
        [
          id,
          a.tenantId,
          u.id,
          a.userId,
          body.purpose,
          body.method,
          code ? sha256(code) : null,
          body.justification?.trim() || null,
          CHECK_MINUTES[body.method],
        ],
      );
      if (code) {
        const r = await sendCode(app.deps, a.tenantId, u.email, code, {
          selfService: false,
          requester: a.email,
          minutes: CHECK_MINUTES.email,
        });
        if (!r?.ok) {
          await db.query(`UPDATE identity_checks SET status = 'cancelled' WHERE id = $1`, [id]);
          throw new AppError(
            'CONFLICT',
            r
              ? `The email could not be sent: ${r.error}`
              : 'No mail server is set up (Settings → Email). Use another check.',
          );
        }
      }
      await audit.record({
        ...auditBase(req),
        action: 'identity_check.started',
        result: 'info',
        target: { type: 'user', id: u.id, label: u.email },
        details: { checkId: id, purpose: body.purpose, method: body.method, justification: body.justification },
      });
      reply.status(201);
      return checkOut(await load(a.tenantId, id), await names([a.userId]));
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/identity-checks',
      summary:
        'Open identity checks (those waiting for a second administrator first); with userId, yours for that person, verified ones included',
      tag: 'Users',
      permission: 'users:write',
      query: z.object({ userId: z.string().max(64).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'users:write');
      await expireChecks(db, a.tenantId);
      const rows = await db.query<CheckRow & { email: string }>(
        query.userId
          ? `SELECT c.*, u.email FROM identity_checks c JOIN users u ON u.id = c.user_id
          WHERE c.tenant_id = $1 AND c.user_id = $2 AND c.requested_by = $3 AND c.status IN ('pending', 'verified') AND c.purpose <> 'self_recovery' ORDER BY c.created_at DESC LIMIT 20`
          : `SELECT c.*, u.email FROM identity_checks c JOIN users u ON u.id = c.user_id
          WHERE c.tenant_id = $1 AND c.status = 'pending' AND c.purpose <> 'self_recovery' ORDER BY (c.method = 'second_admin') DESC, c.created_at DESC LIMIT 100`,
        query.userId ? [a.tenantId, query.userId, a.userId] : [a.tenantId],
      );
      const n = await names(rows.flatMap((r) => [r.requested_by]));
      return {
        items: rows.map((r) => ({
          ...checkOut(r, n),
          userEmail: r.email,
          canApprove: r.method === 'second_admin' && r.requested_by !== a.userId && r.user_id !== a.userId,
        })),
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/identity-checks/:id',
      summary: 'An identity check and its status',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      const c = await load(a.tenantId, req.params.id!);
      if (c.purpose === 'self_recovery') throw notFound('Identity check');
      return checkOut(c, await names([c.requested_by, c.decided_by]));
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-checks/:id/code',
      summary: 'Enter the code the caller read back (email check)',
      tag: 'Users',
      permission: 'users:write',
      rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
      body: z.object({ code: z.string().regex(/^\s*\d{6}\s*$/, 'Enter the 6-digit code') }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'confirm identity checks');
      const c = await load(a.tenantId, req.params.id!);
      if (c.requested_by !== a.userId || c.method !== 'email')
        throw new AppError('FORBIDDEN', 'Only the administrator who started this email check can enter its code.');
      if (c.status !== 'pending') throw new AppError('CONFLICT', `This check is ${c.status}. Start a new one.`);
      const r = await tryCode(db, c.id, body.code);
      const u = await target(a.tenantId, c.user_id);
      if (r !== 'ok') {
        await audit.record({
          ...auditBase(req),
          action: 'identity_check.code_wrong',
          result: 'failure',
          target: { type: 'user', id: u.id, label: u.email },
          details: { checkId: c.id, locked: r === 'locked' },
        });
        throw new AppError(
          'VALIDATION_FAILED',
          r === 'locked'
            ? "Too many wrong codes: this check has ended. If the caller can't read the right code, they may not be who they say."
            : 'That code is not right.',
          { fields: [{ path: 'code', message: 'Wrong code' }] },
        );
      }
      await db.query(
        `UPDATE identity_checks SET status = 'verified', decided_at = now() WHERE id = $1 AND status = 'pending'`,
        [c.id],
      );
      await audit.record({
        ...auditBase(req),
        action: 'identity_check.verified',
        result: 'success',
        target: { type: 'user', id: u.id, label: u.email },
        details: { checkId: c.id, method: 'email' },
      });
      return checkOut(await load(a.tenantId, c.id), await names([c.requested_by]));
    },
  );

  const decideSecond = (approve: boolean) => async (req: FastifyRequest) => {
    const a = requirePerm(req, 'users:write');
    // An emergency account is a different user, but often the same person: it can't be the second administrator.
    denyInEmergencySession(a, 'decide identity checks');
    if (approve) requireRecentStrongAuth(a, 'approving an identity check');
    const c = await load(a.tenantId, (req.params as { id: string }).id);
    if (c.method !== 'second_admin' || c.purpose === 'self_recovery')
      throw new AppError('CONFLICT', 'This check is not waiting for a second administrator.');
    if (c.requested_by === a.userId)
      throw new AppError('FORBIDDEN', 'A different administrator must approve this: you started it.');
    if (c.user_id === a.userId) throw new AppError('FORBIDDEN', 'You cannot approve a check about yourself.');
    await assertCanManage(db, a, c.user_id);
    const r = await db.one(
      `UPDATE identity_checks SET status = $2, decided_by = $3, decided_at = now() WHERE id = $1 AND status = 'pending' AND expires_at > now() RETURNING id`,
      [c.id, approve ? 'verified' : 'denied', a.userId],
    );
    if (!r) throw new AppError('CONFLICT', `This check is ${c.status}.`);
    const u = await target(a.tenantId, c.user_id);
    await audit.record({
      ...auditBase(req),
      action: approve ? 'identity_check.verified' : 'identity_check.denied',
      result: approve ? 'success' : 'denied',
      target: { type: 'user', id: u.id, label: u.email },
      details: { checkId: c.id, method: 'second_admin', requestedBy: c.requested_by },
    });
    return checkOut(await load(a.tenantId, c.id), await names([c.requested_by, a.userId]));
  };
  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-checks/:id/approve',
      summary: 'Second administrator: confirm the identity check',
      tag: 'Users',
      permission: 'users:write',
    },
    decideSecond(true),
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-checks/:id/reject',
      summary: 'Second administrator: refuse the identity check',
      tag: 'Users',
      permission: 'users:write',
    },
    decideSecond(false),
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-checks/:id/cancel',
      summary: 'Cancel an identity check you started',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      const c = await load(a.tenantId, req.params.id!);
      if (c.requested_by !== a.userId)
        throw new AppError('FORBIDDEN', 'Only the administrator who started this check can cancel it.');
      const done = await db.query(
        `UPDATE identity_checks SET status = 'cancelled' WHERE id = $1 AND status IN ('pending', 'verified') RETURNING id`,
        [c.id],
      );
      if (done.length)
        await audit.record({
          ...auditBase(req),
          action: 'identity_check.cancelled',
          result: 'info',
          target: { type: 'user', id: c.user_id },
          details: { checkId: c.id, purpose: c.purpose, method: c.method },
        });
      return checkOut(await load(a.tenantId, c.id), await names([c.requested_by]));
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/end-recovery',
      summary: 'End the waiting period after a reset early (high and critical apps open again)',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'end waiting periods');
      requireRecentStrongAuth(a, 'ending a waiting period');
      if (a.userId === req.params.id)
        throw new AppError('FORBIDDEN', 'Ask another administrator to end your waiting period.');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string }>(
        `UPDATE users SET recovery_until = NULL WHERE tenant_id = $1 AND id = $2 AND recovery_until > now() RETURNING email`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw new AppError('CONFLICT', 'This person is not in a waiting period.');
      await audit.record({
        ...auditBase(req),
        action: 'user.recovery_ended',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
      });
      return { ok: true };
    },
  );

  // ---- The person: approve or refuse in the portal ----------------------------------------------------
  const waitingForMe = `c.user_id = $1 AND c.status = 'pending' AND c.expires_at > now() AND (c.method = 'device' OR (c.purpose = 'self_recovery' AND c.needs_device AND NOT c.device_ok))`;
  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/identity-checks',
      summary: 'Requests to confirm it is really you (a help-desk reset or a recovery)',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      const rows = await db.query<CheckRow>(
        `SELECT c.* FROM identity_checks c WHERE ${waitingForMe} AND c.session_id IS DISTINCT FROM $2 ORDER BY c.created_at DESC`,
        [a.userId, a.sessionId],
      );
      const n = await names(rows.map((r) => r.requested_by));
      const strong = provedFactor(a);
      return {
        items: rows.map((r) => ({ ...checkOut(r, n), selfService: r.purpose === 'self_recovery', canDecide: strong })),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/identity-checks/:id/decision',
      summary: 'Confirm or refuse a reset of your sign-in',
      tag: 'Portal',
      body: z.object({ approve: z.boolean() }),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      // Only a sign-in that used a factor proves the person still holds one (a password alone doesn't).
      if (!provedFactor(a))
        throw new AppError(
          'FORBIDDEN',
          'Confirm from a browser where you signed in with your authenticator app or passkey.',
          { reason: 'MFA_SESSION_REQUIRED' },
        );
      const c = await db.one<CheckRow>(
        `SELECT c.* FROM identity_checks c WHERE c.id = $3 AND ${waitingForMe} AND c.session_id IS DISTINCT FROM $2`,
        [a.userId, a.sessionId, req.params.id],
      );
      if (!c)
        throw new AppError(
          'CONFLICT',
          'This request is no longer waiting for you (it was used, refused, cancelled or it expired).',
        );
      const self = c.purpose === 'self_recovery';
      if (body.approve) {
        await db.query(
          self
            ? `UPDATE identity_checks SET device_ok = true WHERE id = $1 AND status = 'pending'`
            : `UPDATE identity_checks SET status = 'verified', decided_by = $2, decided_at = now() WHERE id = $1 AND status = 'pending'`,
          self ? [c.id] : [c.id, a.userId],
        );
      } else {
        await db.query(
          `UPDATE identity_checks SET status = 'denied', decided_by = $2, decided_at = now() WHERE id = $1 AND status = 'pending'`,
          [c.id, a.userId],
        );
        // Whoever started a refused recovery knows the password: end that sign-in, and flag the account (once: more signals
        // of the same kind would let the thief shut the person out of their apps).
        if (self && c.session_id)
          await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE id = $1`, [c.session_id]);
        await db.query(
          `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) SELECT $1,$2,$3,'identity_check_refused','high',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE user_id = $3 AND kind = 'identity_check_refused' AND status = 'open')`,
          [
            newId('risk'),
            a.tenantId,
            a.userId,
            self
              ? 'The person refused a sign-in recovery they did not start: someone else knows their password. Change it.'
              : 'The person refused a help-desk reset of their sign-in: possible social engineering.',
          ],
        );
      }
      await audit.record({
        ...auditBase(req),
        action: body.approve ? 'identity_check.approved_by_user' : 'identity_check.denied',
        result: body.approve ? 'success' : 'denied',
        target: { type: 'user', id: a.userId, label: a.email },
        reason: body.approve
          ? undefined
          : self
            ? 'The person refused a recovery they did not start.'
            : 'The person refused a help-desk reset.',
        details: { checkId: c.id, purpose: c.purpose, requestedBy: c.requested_by },
      });
      return { ok: true };
    },
  );

  // ---- Self-service recovery (lost authenticator app or passkey) ----------------------------------------
  /** The sign-in that is recovering: after the password, at the authenticator step, or a password-only session. */
  const recovering = (req: FastifyRequest) => {
    const a = req.auth;
    if (!a) throw new AppError('UNAUTHENTICATED', 'Sign in with your password first.');
    if (a.mfaVouched)
      throw new AppError(
        'CONFLICT',
        'Recovering needs your DNB password: sign out, sign in with your email address and password, and start again from there. If you have no password, ask your IT team for a setup link.',
        { reason: 'PASSWORD_SIGN_IN_NEEDED' },
      );
    if (a.state === 'active' && a.authStrength !== 'password')
      throw new AppError(
        'CONFLICT',
        'You are signed in with MFA: add a new passkey or authenticator app under Security instead.',
      );
    if (a.breakGlass) throw new AppError('FORBIDDEN', 'Emergency accounts cannot recover sign-in factors.');
    return a;
  };
  const currentRecovery = (a: { userId: string; sessionId: string }) =>
    db.one<CheckRow>(
      `SELECT * FROM identity_checks WHERE user_id = $1 AND session_id = $2 AND purpose = 'self_recovery' AND status = 'pending' AND expires_at > now() ORDER BY created_at DESC LIMIT 1`,
      [a.userId, a.sessionId],
    );
  const recoveryOut = (c: CheckRow | undefined) =>
    c
      ? {
          active: true,
          emailOk: c.email_ok,
          needsDevice: c.needs_device,
          deviceOk: c.device_ok,
          ready: c.email_ok && (!c.needs_device || c.device_ok),
          expiresAt: new Date(c.expires_at).toISOString(),
        }
      : { active: false };
  const perSession = (req: FastifyRequest) => `recovery:${sha256(req.cookies?.[SESSION_COOKIE] ?? req.ip)}`;

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/recovery/start',
      summary: 'Lost your authenticator app or passkey: email a code to start recovering',
      tag: 'Auth',
      rateLimit: { max: config.env === 'test' ? 1000 : 5, timeWindow: '10 minutes', keyGenerator: perSession },
    },
    async (req, reply) => {
      const a = recovering(req);
      // The mailbox and a company sign-in are often the same thing to whoever has taken them: the DNB password is the other half.
      if (!(await db.one(`SELECT 1 FROM user_sessions WHERE id = $1 AND by_password`, [a.sessionId])))
        throw new AppError(
          'CONFLICT',
          'Recovering needs your DNB password: sign out, sign in with your email address and password, and start again from there. If you have no password, ask your IT team for a setup link.',
          { reason: 'PASSWORD_SIGN_IN_NEEDED' },
        );
      const u = await db.one<{ email: string; password_hash: string | null; mfa_enrolled: boolean; passkeys: number }>(
        `SELECT email, password_hash, mfa_enrolled, (SELECT count(*)::int FROM webauthn_credentials w WHERE w.user_id = users.id) AS passkeys FROM users WHERE id = $1 AND status = 'active' AND deleted_at IS NULL AND kind = 'person'`,
        [a.userId],
      );
      if (!u?.password_hash)
        throw new AppError('CONFLICT', 'Your organization manages your sign-in: contact your IT team.');
      if (!u.mfa_enrolled && u.passkeys === 0)
        throw new AppError(
          'CONFLICT',
          'You have no authenticator app or passkey to recover. Ask your IT team for a setup link.',
        );
      // An administrator's password and mailbox must not be enough to take over the console: another
      // administrator checks it's really them (help-desk identity check) instead.
      if (await isAdmin(a.userId))
        throw new AppError(
          'CONFLICT',
          "Administrators recover their sign-in through another administrator, who first checks it's really you.",
          { reason: 'ADMIN_RECOVERY_BY_HELPDESK' },
        );
      const until = await inCooloff(db, a.userId);
      if (until)
        throw new AppError(
          'CONFLICT',
          `Your sign-in was reset recently. You can recover again after ${untilText(until)}, or contact your IT team.`,
          { reason: 'RECOVERY_COOLOFF' },
        );
      if (await recoveryPaused({ ...a, email: u.email }, req)) throw PAUSED();
      if ((await emailIsNew(db, a.userId)) || !(await codeDeliverable(app.deps, a.tenantId, u.email)))
        throw new AppError(
          'CONFLICT',
          'Recovery by email is not available in your organization. Contact your IT help desk.',
          { reason: 'NO_MAIL' },
        );
      const needsDevice = (await mfaSessionCount(db, a.userId, config.sessionIdleMinutes, a.sessionId)) > 0;
      const id = newId('idc');
      const code = newCode();
      await db.query(
        `UPDATE identity_checks SET status = 'cancelled' WHERE user_id = $1 AND purpose = 'self_recovery' AND status = 'pending'`,
        [a.userId],
      );
      await db.query(
        `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, code_hash, needs_device, session_id, expires_at)
                    VALUES ($1,$2,$3,NULL,'self_recovery','email',$4,$5,$6, now() + make_interval(mins => $7::int))`,
        [id, a.tenantId, a.userId, sha256(code), needsDevice, a.sessionId, CHECK_MINUTES.email],
      );
      const r = await sendCode(app.deps, a.tenantId, u.email, code, {
        selfService: true,
        minutes: CHECK_MINUTES.email,
      });
      if (!r?.ok) {
        await db.query(`UPDATE identity_checks SET status = 'cancelled' WHERE id = $1`, [id]);
        throw new AppError('CONFLICT', 'We could not send the email. Try again later or contact your IT help desk.', {
          reason: 'NO_MAIL',
        });
      }
      await audit.record({
        ...auditBase(req),
        action: 'user.recovery_started',
        result: 'info',
        target: { type: 'user', id: a.userId, label: u.email },
        details: { checkId: id, needsDevice },
      });
      // A sign-in waiting for its code lasts 10 minutes; recovery (email, maybe approval elsewhere) gets as long as the check.
      if (a.state === 'mfa_pending') {
        await db.query(
          `UPDATE user_sessions SET expires_at = GREATEST(expires_at, now() + make_interval(mins => $2::int)) WHERE id = $1 AND state = 'mfa_pending'`,
          [a.sessionId, CHECK_MINUTES.email + 1],
        );
        const token = req.cookies?.[SESSION_COOKIE];
        if (token) reply.setCookie(SESSION_COOKIE, token, sessionCookieOpts(config, (CHECK_MINUTES.email + 1) * 60));
      }
      reply.status(201);
      return recoveryOut(await currentRecovery(a));
    },
  );

  route(
    app,
    { method: 'GET', url: '/api/auth/recovery', summary: 'Where my recovery stands', tag: 'Auth' },
    async (req) => recoveryOut(await currentRecovery(recovering(req))),
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/recovery/code',
      summary: 'Enter the code from the recovery email',
      tag: 'Auth',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute', keyGenerator: perSession },
      body: z.object({ code: z.string().regex(/^\s*\d{6}\s*$/, 'Enter the 6-digit code') }),
    },
    async (req, _r, { body }) => {
      const a = recovering(req);
      const c = await currentRecovery(a);
      if (!c) throw new AppError('CONFLICT', 'No recovery is in progress (or it expired). Start again.');
      if (!c.email_ok) {
        if (await recoveryPaused(a, req, true)) throw PAUSED();
        const r = await tryCode(db, c.id, body.code);
        if (r !== 'ok') {
          await audit.record({
            ...auditBase(req),
            action: 'identity_check.code_wrong',
            result: 'failure',
            target: { type: 'user', id: a.userId, label: a.email },
            details: { checkId: c.id, locked: r === 'locked', selfService: true },
          });
          throw new AppError(
            'VALIDATION_FAILED',
            r === 'locked' ? 'Too many wrong codes. Start the recovery again.' : 'That code is not right.',
            { fields: [{ path: 'code', message: 'Wrong code' }] },
          );
        }
        await db.query(`UPDATE identity_checks SET email_ok = true WHERE id = $1`, [c.id]);
      }
      return recoveryOut(await currentRecovery(a));
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/recovery/complete',
      summary: 'Finish recovery: clears your lost factors and lets this browser set up a new authenticator app',
      tag: 'Auth',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute', keyGenerator: perSession },
    },
    async (req, reply) => {
      const a = recovering(req);
      // Refusals first, so they never use up the check.
      if (await isAdmin(a.userId))
        throw new AppError('CONFLICT', 'Administrators recover their sign-in through another administrator.', {
          reason: 'ADMIN_RECOVERY_BY_HELPDESK',
        });
      const cool = await inCooloff(db, a.userId);
      if (cool)
        throw new AppError(
          'CONFLICT',
          `Your sign-in was reset recently. You can recover again after ${untilText(cool)}, or contact your IT team.`,
          { reason: 'RECOVERY_COOLOFF' },
        );
      // All of it or nothing: stopping half way would leave the person without MFA and without the waiting period.
      const done = await db.tx(async (t) => {
        const c = await t.one<CheckRow>(
          `UPDATE identity_checks SET status = 'used', used_at = now()
          WHERE user_id = $1 AND session_id = $2 AND purpose = 'self_recovery' AND status = 'pending' AND expires_at > now() AND email_ok AND (NOT needs_device OR device_ok)
          RETURNING *`,
          [a.userId, a.sessionId],
        );
        if (!c)
          throw new AppError(
            'CONFLICT',
            'Recovery is not ready: enter the emailed code first, and approve on a browser where you are still signed in if we asked you to.',
            { reason: 'RECOVERY_NOT_READY' },
          );
        const u = (await t.one<{ email: string }>(
          `UPDATE users SET ${RESET_TOTP_SQL}, updated_at = now() WHERE id = $1 RETURNING email`,
          [a.userId],
        ))!;
        const passkeys = await t.query(`DELETE FROM webauthn_credentials WHERE user_id = $1 RETURNING id`, [a.userId]);
        const s = await t.query(
          `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
          [a.userId],
        );
        await endAppSessions(t, a.userId, a.userId, 'sign-in was recovered');
        await forgetBrowsers(t, a.userId);
        const until = await startCooloff(t, a.tenantId, a.userId);
        await t.query(
          `UPDATE identity_checks SET status = 'cancelled' WHERE user_id = $1 AND status IN ('pending', 'verified') AND purpose = 'mfa_reset'`,
          [a.userId],
        );
        // A fresh sign-in (password strength) that may set up the first authenticator app for 10 minutes.
        const fresh = await createUserSession(t, {
          tenantId: a.tenantId,
          userId: a.userId,
          authStrength: 'password',
          byPassword: true,
          state: 'active',
          ip: req.clientIp,
          ua: req.headers['user-agent'],
          ttlMinutes: config.sessionTtlMinutes,
        });
        await t.query(`UPDATE user_sessions SET mfa_setup_until = now() + interval '10 minutes' WHERE id = $1`, [
          fresh.id,
        ]);
        await audit.record(
          {
            ...auditBase(req),
            action: 'user.recovered',
            result: 'success',
            target: { type: 'user', id: a.userId, label: u.email },
            details: {
              checkId: c.id,
              withDeviceApproval: c.needs_device,
              passkeysRemoved: passkeys.length,
              sessionsRevoked: s.length,
              recoveryUntil: until?.toISOString() ?? null,
            },
          },
          t,
        );
        return { u, until, fresh };
      });
      const { u, until, fresh } = done;
      reply.setCookie(SESSION_COOKIE, fresh.token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
      setCsrfCookie(reply, config);
      await sendResetNotice(app.deps, a.tenantId, u.email, {
        what: 'Your authenticator app and passkeys were removed',
        by: 'through self-service recovery',
        until,
      });
      return { ok: true, recoveryUntil: until?.toISOString() ?? null, next: '/portal/security' };
    },
  );

  // ---- Demo helper (never registered in production) ---------------------------------------------------
  if (config.demoMode) {
    route(
      app,
      {
        method: 'GET',
        url: '/api/dev/identity-code',
        summary: 'DEMO ONLY: the last verification code "emailed" to a demo user',
        tag: 'Demo',
        auth: 'none',
        query: z.object({ email: z.string().email() }),
      },
      async (_req, _reply, { query }) => {
        if (!usesDemoMailbox(app.deps, query.email))
          throw new AppError('NOT_FOUND', 'Only seeded *@demo.dnb.local users have a demo mailbox.');
        const code = demoCode(query.email);
        if (!code)
          throw new AppError('NOT_FOUND', 'No recent code for this person. Start the check or the recovery first.');
        return {
          code,
          note: 'Demo-only helper: in a real installation the code arrives by email. Disabled when DNB_DEMO_MODE=false or NODE_ENV=production.',
        };
      },
    );
  }
}
