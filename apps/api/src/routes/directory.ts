import { forgetBrowsers } from '../services/signInBrowsers.ts';
import type { Db } from '../db/index.ts';
import type { FastifyInstance } from 'fastify';
import { assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { ROLE_PERMISSIONS, type RoleKey } from '@dnb/shared';
import { hashPassword, newId, newToken, sha256 } from '../lib/crypto.ts';
import { passwordGate } from '../lib/passwordGate.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { inviteUrl, passwordResetUrl } from '../config.ts';
import { inviteMessage, sendEmail } from '../services/email.ts';
import { consumeCheck, RESET_TOTP_SQL } from './recovery.ts';
import { resetWaits, sendResetNotice, startCooloff } from '../services/identityChecks.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { APPROVERS, fourEyesOn, secondAdmin } from '../services/secondAdmin.ts';
import { keepOneSuperAdmin } from '../services/superAdmins.ts';
import {
  auditBase,
  can,
  patchSchema,
  requirePerm,
  route,
  likeParam,
  safeName,
  safeText,
  isReservedEmail,
  denyInEmergencySession,
} from '../lib/http.ts';

const ROLE_KEYS = Object.keys(ROLE_PERMISSIONS) as [RoleKey, ...RoleKey[]];
const listQuery = z.object({
  q: z.string().max(100).optional(),
  status: z.enum(['invited', 'active', 'disabled']).optional(),
  groupId: z.string().max(64).optional(),
  /** Comma-separated user ids: names for people already chosen somewhere (pickers load only the first matches). */
  ids: z.string().max(13_000).optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
  offset: z.coerce.number().int().min(0).default(0),
});

/** Only super admins may disable, delete or sign out another super admin. */
async function assertCanManage(db: FastifyInstance['deps']['db'], actor: { roles: string[] }, targetUserId: string) {
  if (actor.roles.includes('super_admin')) return;
  const t = await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [
    targetUserId,
  ]);
  if (t) throw new AppError('FORBIDDEN', 'Only super admins can change or remove another super admin.');
}

/** With the sign-ins gone these are dead anyway: the lists must say so, too. */
export const endAppSessions = (t: Pick<Db, 'query'>, userId: string, by: string, reason: string) =>
  t.query(
    `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = $3 WHERE user_id = $1 AND terminated_at IS NULL`,
    [userId, by, reason],
  );

/** App sessions of sign-ins that were just ended: the lists must say so, too. */
export const endAppsOf = (t: Pick<Db, 'query'>, sessions: { id: string }[], by: string, reason: string) =>
  sessions.length
    ? t.query(
        `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = $3 WHERE user_session_id = ANY($1::text[]) AND terminated_at IS NULL`,
        [sessions.map((s) => s.id), by, reason],
      )
    : Promise.resolve([]);

/**
 * Someone loses their account or their link: every sign-in and app session ends, browsers become strangers, and a password
 * or authenticator link that is still out there stops working (it must not come back when the account is enabled again).
 */
async function cutOff(
  t: Pick<Db, 'query'>,
  userId: string,
  by: string,
  reason: string,
  keepSession?: string,
): Promise<number> {
  const s = await t.query(
    `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2 RETURNING id`,
    [userId, keepSession ?? null],
  );
  await t.query(
    `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = $3 WHERE user_id = $1 AND terminated_at IS NULL AND user_session_id IS DISTINCT FROM $4`,
    [userId, by, reason, keepSession ?? null],
  );
  await t.query(
    `UPDATE users SET password_reset_token_hash = NULL, password_reset_expires_at = NULL, mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL WHERE id = $1`,
    [userId],
  );
  await forgetBrowsers(t, userId);
  return s.length;
}

/**
 * Someone left: their computers' credentials and what they lent to agents end. Apps and agents they own go on working for
 * others, so they are named: somebody has to take them over (or switch them off; the person may know an agent's secret).
 */
export async function takeAwayBelongings(
  t: Pick<Db, 'query'>,
  userId: string,
): Promise<{ devicesRemoved: number; delegationsRevoked: number; stillOwns: { agents: string[]; apps: string[] } }> {
  const devices = await t.query(
    `UPDATE devices SET deleted_at = now(), token_hash = NULL, browser_token_hashes = '{}' WHERE user_id = $1 AND deleted_at IS NULL RETURNING id`,
    [userId],
  );
  const lent = await t.query(
    `UPDATE agent_delegations SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
    [userId],
  );
  const names = async (sql: string) => (await t.query<{ name: string }>(sql, [userId])).map((x) => x.name);
  return {
    devicesRemoved: devices.length,
    delegationsRevoked: lent.length,
    stillOwns: {
      agents: await names(
        `SELECT name FROM agents WHERE owner_user_id = $1 AND deleted_at IS NULL AND status = 'active' ORDER BY name LIMIT 50`,
      ),
      apps: await names(
        `SELECT name FROM applications WHERE owner_user_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned' ORDER BY name LIMIT 50`,
      ),
    },
  };
}

/** Has an invitation nobody has used: whoever holds the link can still make the account theirs. */
const NEVER_SIGNED_IN = `(invite_token_hash IS NOT NULL AND password_hash IS NULL AND external_id IS NULL)`;
/** Links with which somebody else could have got into an account. */
const RESETS: Record<string, string> = {
  'user.mfa_reset': 'reset the authenticator',
  'user.mfa_setup_link_issued': 'made a setup link for a new second factor',
  'user.password_reset_link_issued': 'made a password link',
};

export default async function directoryRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;

  /** One-time MFA setup link (hashed, 24 h, bound to the user). Never for yourself: another admin must vouch. */
  const issueSetupLink = async (
    req: Parameters<typeof auditBase>[0],
    a: { userId: string },
    userId: string,
    email: string,
  ) => {
    if (a.userId === userId)
      throw new AppError(
        'FORBIDDEN',
        "Ask another administrator for your setup link: someone else must confirm it's really you.",
      );
    const token = newToken('dnbms');
    await db.query(
      `UPDATE users SET mfa_setup_token_hash = $2, mfa_setup_expires_at = now() + interval '24 hours' WHERE id = $1`,
      [userId, sha256(token)],
    );
    await audit.record({
      ...auditBase(req),
      action: 'user.mfa_setup_link_issued',
      result: 'success',
      target: { type: 'user', id: userId, label: email },
    });
    // The token travels in the URL fragment: browsers never send it to servers, proxies or logs.
    return { setupUrl: `${config.webOrigin}/portal/security#mfa-setup=${token}`, setupExpiresInHours: 24 };
  };

  const INVITE_DAYS = 7;
  /** Could this person approve other administrators' changes, if their account worked? */
  const approver = async (userId: string) =>
    !!(await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = ANY($2)`, [userId, APPROVERS]));
  /** Email the invitation if the organization has a mail server. The link is always returned too: email can fail or land in spam. */
  const deliverInvite = async (
    req: Parameters<typeof auditBase>[0],
    a: { tenantId: string; email: string },
    id: string,
    email: string,
    token: string,
    wanted: boolean,
  ) => {
    const url = inviteUrl(config, token);
    const link = { id, inviteUrl: url, expiresInDays: INVITE_DAYS };
    const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
    const r = wanted
      ? await sendEmail(
          app.deps,
          a.tenantId,
          'invite',
          inviteMessage({ to: email, organization: org?.name ?? '', inviter: a.email, url, days: INVITE_DAYS }),
        )
      : null;
    if (!r)
      return { ...link, emailed: false, note: 'This link is shown once. Send it to the user over a trusted channel.' };
    await audit.record({
      ...auditBase(req),
      action: 'user.invite_emailed',
      result: r.ok ? 'success' : 'failure',
      reason: r.ok ? undefined : r.error,
      target: { type: 'user', id, label: email },
    });
    return r.ok
      ? {
          ...link,
          emailed: true,
          note: 'The invitation was emailed. If it does not arrive, send this link over a trusted channel. It is shown once.',
        }
      : {
          ...link,
          emailed: false,
          emailError: r.error,
          note: 'The invitation could not be emailed. Send this link over a trusted channel. It is shown once.',
        };
  };

  // ---- Users ------------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/users',
      summary: 'List users',
      tag: 'Users',
      view: 'people',
      permission: 'users:read',
      query: listQuery,
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'users:read');
      const like = likeParam(query.q);
      // The same filter for the page and for the total (pagination and "N of M" must agree).
      const where = `u.tenant_id = $1 AND u.deleted_at IS NULL AND u.kind = 'person'
          AND ($2::text IS NULL OR lower(u.email) LIKE $2 OR lower(u.display_name) LIKE $2)
          AND ($3::text IS NULL OR u.status = $3)
          AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM group_memberships m WHERE m.user_id = u.id AND m.group_id = $4))
          AND ($5::text[] IS NULL OR u.id = ANY($5))`;
      const filter = [
        a.tenantId,
        like,
        query.status ?? null,
        query.groupId ?? null,
        query.ids ? query.ids.split(',').slice(0, 200) : null,
      ];
      const rows = await db.query(
        `SELECT u.id, u.email, u.display_name, u.status, u.guest, u.mfa_enrolled, (SELECT count(*)::int FROM webauthn_credentials w WHERE w.user_id = u.id) AS passkeys, u.last_login_at, u.created_at, u.idp_id,
              COALESCE((SELECT json_agg(json_build_object('id', g.id, 'name', g.name)) FROM group_memberships m JOIN groups g ON g.id = m.group_id AND g.deleted_at IS NULL WHERE m.user_id = u.id), '[]') AS groups,
              COALESCE((SELECT json_agg(r.role_key) FROM role_assignments r WHERE r.user_id = u.id), '[]') AS roles,
              (SELECT count(*)::int FROM devices d WHERE d.user_id = u.id AND d.deleted_at IS NULL) AS device_count
         FROM users u WHERE ${where}
        ORDER BY u.display_name, u.id LIMIT $6 OFFSET $7`,
        [...filter, query.limit, query.offset],
      );
      const total = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM users u WHERE ${where}`, filter);
      return { items: rows, total: total?.n ?? 0 };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/users/:id',
      summary: 'User detail with groups, roles, devices and sessions',
      tag: 'Users',
      view: 'person',
      permission: 'users:read',
    },
    async (req) => {
      const a = requirePerm(req, 'users:read');
      const u = await db.one(
        `SELECT id, email, display_name, status, guest, guest_expires_at, mfa_enrolled, last_login_at, created_at, idp_id, failed_logins, locked_until, CASE WHEN recovery_until > now() THEN recovery_until END AS recovery_until, password_hash IS NOT NULL AS local_password FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('User');
      // users:read alone (app owners pick people for their apps) shows who someone is and their groups. Devices, app
      // sessions, risk, sign-in protection and passkeys need the permissions that cover them (docs/roles.md).
      const none = Promise.resolve([] as never[]);
      const [groups, roles, devices, sessions, risk, passkeys] = await Promise.all([
        db.query(
          `SELECT g.id, g.name, m.source FROM group_memberships m JOIN groups g ON g.id = m.group_id WHERE m.user_id = $1 AND g.deleted_at IS NULL ORDER BY g.name`,
          [req.params.id],
        ),
        db.query(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [req.params.id]),
        can(a, 'devices:read')
          ? db.query(
              `SELECT id, name, os_type, os_version, managed, posture_status, last_checkin_at, lost_at FROM devices WHERE user_id = $1 AND deleted_at IS NULL`,
              [req.params.id],
            )
          : none,
        can(a, 'sessions:read')
          ? db.query(
              `SELECT s.id, s.outcome, s.created_at, s.expires_at, s.terminated_at, a.name AS app_name FROM access_sessions s JOIN applications a ON a.id = s.application_id WHERE s.user_id = $1 ORDER BY s.created_at DESC LIMIT 20`,
              [req.params.id],
            )
          : none,
        can(a, 'risk:read')
          ? db.query(
              `SELECT id, kind, severity, description, created_at FROM risk_signals WHERE user_id = $1 AND status = 'open'`,
              [req.params.id],
            )
          : none,
        can(a, 'users:write') || can(a, 'audit:read')
          ? db.query(
              `SELECT id, name, device_type, backed_up, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at`,
              [req.params.id],
            )
          : none,
      ]);
      const protection =
        can(a, 'users:write') || can(a, 'audit:read')
          ? {}
          : { failed_logins: 0, locked_until: null, recovery_until: null };
      return {
        ...u,
        ...protection,
        groups,
        roles: roles.map((r: any) => r.role_key),
        devices,
        sessions,
        risk,
        passkeys,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/invite',
      summary: 'Invite a user (emailed if a mail server is set up; also returns the one-time link)',
      tag: 'Users',
      permission: 'users:write',
      body: z.object({
        email: z.string().email().max(254),
        displayName: safeName(120),
        groupIds: z.array(z.string().max(64)).max(50).default([]),
        roles: z.array(z.enum(ROLE_KEYS)).max(5).default(['user']),
        sendEmail: z.boolean().default(true),
      }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'users:write');
      // Someone invited now is lasting access (the link is in the answer): a stolen session must not be enough for it.
      if (body.roles.some((r) => r !== 'user')) denyInEmergencySession(a, 'invite administrators');
      requireRecentStrongAuth(a, 'inviting someone');
      if (body.roles.includes('super_admin') && !a.roles.includes('super_admin'))
        throw new AppError('FORBIDDEN', 'Only super admins can grant the super admin role.');
      if (isReservedEmail(body.email))
        throw new AppError('VALIDATION_FAILED', 'That email domain is reserved for emergency accounts.', {
          fields: [{ path: 'email', message: 'Reserved domain' }],
        });
      // Whoever invites also gets the link: with it they could be their own second administrator.
      if (body.roles.some((r) => APPROVERS.includes(r)) && (await fourEyesOn(db, a.tenantId)))
        throw new AppError(
          'CONFLICT',
          'A second administrator approves risky changes here, so invite this person as a user first. Give them the administrator role once they have signed in.',
          {
            reason: 'GRANT_AFTER_SIGN_IN',
            fields: [{ path: 'roles', message: 'Give this role after they signed in' }],
          },
        );
      const exists = await db.one(
        `SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL`,
        [a.tenantId, body.email],
      );
      if (exists) throw new AppError('CONFLICT', 'A user with this email already exists.');
      const id = newId('usr');
      const token = newToken('inv');
      await db.tx(async (t) => {
        await assertQuota(t, a.tenantId, 'users');
        await t.query(
          `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$4,'invited',$5, now() + interval '7 days')`,
          [id, a.tenantId, body.email.toLowerCase(), body.displayName, sha256(token)],
        );
        for (const r of new Set<RoleKey>(['user', ...body.roles]))
          await t.query(
            `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`,
            [a.tenantId, id, r, a.userId],
          );
        for (const g of new Set(body.groupIds)) {
          // a group named twice is one membership, not a "name in use" error
          const ok = await t.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [
            a.tenantId,
            g,
          ]);
          if (!ok) throw new AppError('VALIDATION_FAILED', 'One of the selected groups does not exist.');
          await t.query(`INSERT INTO group_memberships (tenant_id, group_id, user_id) VALUES ($1,$2,$3)`, [
            a.tenantId,
            g,
            id,
          ]);
        }
        await audit.record(
          {
            ...auditBase(req),
            action: 'user.invited',
            result: 'success',
            target: { type: 'user', id, label: body.email },
            details: { roles: body.roles, groupIds: body.groupIds },
          },
          t,
        );
      });
      reply.status(201);
      return deliverInvite(req, a, id, body.email.toLowerCase(), token, body.sendEmail);
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/resend-invite',
      summary: 'New invitation link for someone who has not accepted yet (the previous link stops working)',
      tag: 'Users',
      permission: 'users:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
      body: z.object({ sendEmail: z.boolean().default(true) }).prefault({}),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      await assertCanManage(db, a, req.params.id!);
      // A fresh link is the same as inviting them.
      requireRecentStrongAuth(a, 'renewing an invitation');
      if (await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [req.params.id])) {
        denyInEmergencySession(a, "renew an administrator's invitation");
      }
      if ((await approver(req.params.id!)) && (await fourEyesOn(db, a.tenantId)))
        throw new AppError(
          'CONFLICT',
          'A second administrator approves risky changes here. Take the administrator role away first, renew the invitation, and give the role back once they have signed in.',
          { reason: 'GRANT_AFTER_SIGN_IN' },
        );
      const token = newToken('inv');
      const u = await db.one<{ id: string; email: string }>(
        `UPDATE users SET invite_token_hash = $3, invite_expires_at = now() + make_interval(days => $4), updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND status = 'invited' AND NOT guest AND deleted_at IS NULL AND kind = 'person' RETURNING id, email`,
        [a.tenantId, req.params.id, sha256(token), INVITE_DAYS],
      );
      if (!u) {
        const there = await db.one<{ guest: boolean }>(
          `SELECT guest FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
          [a.tenantId, req.params.id],
        );
        if (there)
          throw new AppError(
            'CONFLICT',
            there.guest
              ? 'This is a guest: make them a new link under Guests.'
              : 'This user has already accepted the invitation.',
          );
        throw notFound('User');
      }
      await audit.record({
        ...auditBase(req),
        action: 'user.invite_renewed',
        result: 'success',
        target: { type: 'user', id: u.id, label: u.email },
      });
      return deliverInvite(req, a, u.id, u.email, token, body.sendEmail);
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/users/:id',
      summary: 'Update a user (name, status)',
      tag: 'Users',
      permission: 'users:write',
      body: z.object({ displayName: safeName(120).optional(), status: z.enum(['active', 'disabled']).optional() }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      if (body.status === 'disabled' && req.params.id === a.userId)
        throw new AppError('VALIDATION_FAILED', 'You cannot disable your own account.');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string; status: string; over: boolean; never: boolean }>(
        `SELECT email, status, ${NEVER_SIGNED_IN} AS never, guest AND guest_expires_at <= now() AS over FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('User');
      if (body.status === 'active' && u.over)
        throw new AppError('CONFLICT', "This guest's time is over. Extend their access under Guests.");
      // Someone's old password, second factor and roles come back with the account: for an administrator that is as much as granting the role.
      if (
        body.status === 'active' &&
        u.status !== 'active' &&
        (await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [req.params.id]))
      ) {
        denyInEmergencySession(a, "enable an administrator's account");
        requireRecentStrongAuth(a, "enabling an administrator's account");
      }
      if (body.status === 'active' && u.status === 'invited')
        throw new AppError('VALIDATION_FAILED', 'Invited users become active when they accept their invitation.');
      if (body.status === 'active' && u.status === 'disabled' && (await approver(req.params.id!)))
        await secondAdmin(app.deps, req, {
          kind: 'user.enable_admin',
          summary: `Enable the account of the administrator ${u.email} again`,
          target: { type: 'user', id: req.params.id, label: u.email },
          superOnly: true,
          changes: u.never
            ? [
                'Note: this person has never signed in. Whoever has the link of their invitation can use it once this is approved',
              ]
            : [],
          state: { status: u.status, never: u.never },
        });
      // Enabling someone who never accepted their invitation (no password, no single sign-on yet) gives back the invitation,
      // not an active account nobody can sign in to (and that a new invitation would then refuse).
      // Only an invitation that was never used (its token is cleared on first use): someone who has signed in before must never
      // become "invited" again, or a new link would hand their account to whoever holds it.
      const change = async (t: Pick<Db, 'query'>) => {
        await t.query(
          `UPDATE users SET display_name = COALESCE($3, display_name),
                      status = CASE WHEN $4::text = 'active' AND status = 'disabled' AND invite_token_hash IS NOT NULL AND password_hash IS NULL AND external_id IS NULL AND provisioned_by IS DISTINCT FROM 'scim' THEN 'invited' ELSE COALESCE($4, status) END,
                      disabled_by = CASE WHEN $4::text = 'disabled' THEN 'admin' WHEN $4::text = 'active' THEN NULL ELSE disabled_by END, updated_at = now()
                    WHERE tenant_id = $1 AND id = $2 AND kind = 'person'`,
          [a.tenantId, req.params.id, body.displayName ?? null, body.status ?? null],
        );
        if (body.status === 'disabled') await cutOff(t, req.params.id!, a.userId, 'user disabled');
      };
      if (body.status === 'disabled') await keepOneSuperAdmin(db, a.tenantId, change);
      else await change(db);
      await audit.record({
        ...auditBase(req),
        action: body.status === 'disabled' ? 'user.disabled' : 'user.updated',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
        details: body,
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/users/:id/roles',
      summary: "Replace a user's roles",
      tag: 'Users',
      permission: 'users:write',
      body: z.object({
        roles: z.array(z.enum(ROLE_KEYS)).max(5),
        /** The roles the page showed: refused if they are no longer the ones. */ was: z
          .array(z.string().max(40))
          .max(10)
          .optional(),
      }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'change admin roles');
      await assertCanManage(db, a, req.params.id!); // only super admins act on super admins (as for disable, delete…)
      const target = await db.one<{ email: string; guest: boolean; status: string; never: boolean }>(
        `SELECT email, guest, status, ${NEVER_SIGNED_IN} AS never FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!target) throw notFound('User');
      if (target.guest && body.roles.some((r) => r !== 'user'))
        throw new AppError('VALIDATION_FAILED', "Guests can't have administrator roles.");
      const current = (
        await db.query<{ role_key: string }>(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [
          req.params.id,
        ])
      ).map((r) => r.role_key);
      const key = (rs: string[]) => [...new Set(['user', ...rs])].sort((a, b) => a.localeCompare(b)).join();
      if (body.was && key(body.was) !== key(current))
        throw new AppError(
          'CONFLICT',
          "Someone changed this person's roles meanwhile. Reload the page and look again.",
          { reason: 'ROLES_CHANGED' },
        );
      const touchesSuper = current.includes('super_admin') !== body.roles.includes('super_admin');
      const adminRoles = (rs: string[]) =>
        [...new Set(rs.filter((r) => r !== 'user'))].sort((a, b) => a.localeCompare(b)).join();
      if (adminRoles(current) !== adminRoles(body.roles)) requireRecentStrongAuth(a, 'changing administrator roles');
      if (touchesSuper && !a.roles.includes('super_admin'))
        throw new AppError('FORBIDDEN', 'Only super admins can grant or remove the super admin role.');
      if (req.params.id === a.userId && current.includes('super_admin') && !body.roles.includes('super_admin'))
        throw new AppError('VALIDATION_FAILED', 'You cannot remove your own super admin role.');
      const roles = new Set<RoleKey>(['user', ...body.roles]);
      const granted = body.roles.filter((r) => APPROVERS.includes(r) && !current.includes(r));
      // Whoever invited them has the link: the role would be theirs to take. Asked again when the approval is carried out.
      // By the unused invitation, not only by the status: a disabled account gets its invitation back when it is enabled.
      if (granted.length && (target.status === 'invited' || target.never) && (await fourEyesOn(db, a.tenantId)))
        throw new AppError(
          'CONFLICT',
          'A second administrator approves risky changes here, and this person has not accepted their invitation yet. Give them the administrator role once they have signed in.',
          { reason: 'GRANT_AFTER_SIGN_IN' },
        );
      if (granted.length) {
        // Whoever made a link for this person may have used it: the approver has to know, and a link still out there ends below.
        const resets = await db.query<{ id: string; action: string; actor_label: string; created_at: Date }>(
          `SELECT id, action, actor_label, occurred_at AS created_at FROM audit_events WHERE tenant_id = $1 AND target_type = 'user' AND target_id = $2 AND action = ANY($3) AND result = 'success' AND occurred_at > now() - interval '30 days' ORDER BY occurred_at DESC LIMIT 10`,
          [a.tenantId, req.params.id, Object.keys(RESETS)],
        );
        const words = (rs: string[]) =>
          [...new Set(rs)]
            .filter((r) => r !== 'user')
            .sort((x, y) => x.localeCompare(y))
            .join(', ')
            .replaceAll('_', ' ') || 'none';
        await secondAdmin(app.deps, req, {
          kind: 'user.grant_admin',
          summary: `Make ${target.email} ${granted.join(' and ').replaceAll('_', ' ')}`,
          changes: [
            `Administrator roles: ${words(current)} → ${words(body.roles)}`,
            ...resets.map(
              (x) =>
                `Note: ${x.actor_label} ${RESETS[x.action]} for this person on ${new Date(x.created_at).toISOString().slice(0, 16).replace('T', ' ')} UTC. Ask them whether it was really them who signed in since`,
            ),
          ],
          target: { type: 'user', id: req.params.id, label: target.email },
          superOnly: true,
          state: { roles: key(current), resets: resets.map((x) => x.id) },
        });
      }
      await keepOneSuperAdmin(db, a.tenantId, async (t) => {
        // Checked again under the lock: someone may have changed the roles since they were read above.
        const now = (
          (await t.query<{ role_key: string }>(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [
            req.params.id,
          ])) as { role_key: string }[]
        ).map((r) => r.role_key);
        if (key(now) !== key(current))
          throw new AppError(
            'CONFLICT',
            "Someone changed this person's roles meanwhile. Reload the page and look again.",
            { reason: 'ROLES_CHANGED' },
          );
        if (granted.length)
          await t.query(
            `UPDATE users SET password_reset_token_hash = NULL, password_reset_expires_at = NULL, mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL WHERE id = $1`,
            [req.params.id],
          );
        await t.query(`DELETE FROM role_assignments WHERE user_id = $1`, [req.params.id]);
        for (const r of roles)
          await t.query(
            `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`,
            [a.tenantId, req.params.id, r, a.userId],
          );
        await audit.record(
          {
            ...auditBase(req),
            action: 'user.roles_changed',
            result: 'success',
            target: { type: 'user', id: req.params.id, label: target.email },
            details: { from: current, to: [...roles] },
          },
          t,
        );
      });
      return { roles: [...roles] };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/revoke-sessions',
      summary: 'Sign the user out everywhere and end app sessions',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write', 'sessions:write');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string }>(
        `SELECT email FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('User');
      const s = await db.query(
        `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
        [req.params.id],
      );
      await forgetBrowsers(db, req.params.id!);
      const as = await db.query(
        `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'revoked by admin' WHERE user_id = $1 AND terminated_at IS NULL RETURNING id`,
        [req.params.id, a.userId],
      );
      await audit.record({
        ...auditBase(req),
        action: 'user.sessions_revoked',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
        details: { userSessions: s.length, accessSessions: as.length },
      });
      return { userSessions: s.length, accessSessions: as.length };
    },
  );

  // After a provider was replaced (or a wrong account was linked): the next single sign-on links the person afresh,
  // under the usual rules (a confirmed email, never an administrator automatically).
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/users/:id/sso-link',
      summary: 'Remove the link between a person and their single sign-on identity',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'change sign-in links');
      requireRecentStrongAuth(a, 'removing a single sign-on link');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string; idp: string | null }>(
        `SELECT u.email, i.name AS idp FROM users u LEFT JOIN identity_providers i ON i.id = u.idp_id
                                                                    WHERE u.tenant_id = $1 AND u.id = $2 AND u.deleted_at IS NULL AND u.kind = 'person' AND u.external_id IS NOT NULL`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('Single sign-on link');
      // A wrong account was linked: whoever signed in through it must not stay signed in.
      const sessionsRevoked = await keepOneSuperAdmin(db, a.tenantId, async (t) => {
        await t.query(`UPDATE users SET idp_id = NULL, external_id = NULL, updated_at = now() WHERE id = $1`, [
          req.params.id,
        ]);
        await t.query(`DELETE FROM group_memberships WHERE user_id = $1 AND source = 'idp'`, [req.params.id]);
        return cutOff(
          t,
          req.params.id!,
          a.userId,
          'single sign-on link removed',
          req.params.id === a.userId ? a.sessionId : undefined,
        );
      });
      await audit.record({
        ...auditBase(req),
        action: 'user.idp_unlinked',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
        details: { idp: u.idp, sessionsRevoked },
      });
      return { ok: true, sessionsRevoked };
    },
  );

  // Both need a verified identity check first (helpdesk social engineering): see routes/recovery.ts.
  const checked = z.object({ identityCheckId: z.string().min(1).max(64).optional() }).prefault({});
  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/reset-mfa',
      summary:
        "Reset a user's authenticator app (lost phone) and sign them out everywhere; needs a verified identity check",
      tag: 'Users',
      permission: 'users:write',
      body: checked,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'reset authenticator apps');
      requireRecentStrongAuth(a, "resetting someone's authenticator app");
      if (a.userId === req.params.id)
        throw new AppError('FORBIDDEN', 'Ask another administrator to reset your authenticator app.');
      await assertCanManage(db, a, req.params.id!);
      if (
        !(await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
          [a.tenantId, req.params.id],
        ))
      )
        throw notFound('User');
      // The waiting period may have started after the check did (for example a self-service recovery meanwhile).
      const cool = await resetWaits(db, a.tenantId, req.params.id!, 'mfa_reset');
      if (cool)
        throw new AppError(
          'CONFLICT',
          `This person's sign-in was reset recently; another reset can happen after ${cool.toISOString().slice(0, 16).replace('T', ' ')} UTC, or end the waiting period first.`,
          { reason: 'RECOVERY_COOLOFF' },
        );
      // One transaction: half a reset would leave the person without MFA and without the waiting period. A lost phone
      // takes its passkeys with it, so they go too (as in self-service recovery).
      const { u, s, passkeys, until } = await db.tx(async (t) => {
        const method = await consumeCheck(t, {
          checkId: body.identityCheckId,
          tenantId: a.tenantId,
          userId: req.params.id!,
          requestedBy: a.userId,
          purpose: 'mfa_reset',
        });
        const u = await t.one<{ email: string }>(
          `UPDATE users SET ${RESET_TOTP_SQL}, updated_at = now()
                                                WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person' RETURNING email`,
          [a.tenantId, req.params.id],
        );
        if (!u) throw notFound('User');
        const passkeys = await t.query(`DELETE FROM webauthn_credentials WHERE user_id = $1 RETURNING id`, [
          req.params.id,
        ]);
        const s = await t.query(
          `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
          [req.params.id],
        );
        await endAppSessions(t, req.params.id!, a.userId, 'authenticator reset');
        await forgetBrowsers(t, req.params.id!);
        const until = await startCooloff(t, a.tenantId, req.params.id!);
        await audit.record(
          {
            ...auditBase(req),
            action: 'user.mfa_reset',
            result: 'success',
            target: { type: 'user', id: req.params.id, label: u.email },
            details: {
              sessionsRevoked: s.length,
              passkeysRemoved: passkeys.length,
              identityCheck: { id: body.identityCheckId, method },
              recoveryUntil: until?.toISOString() ?? null,
            },
          },
          t,
        );
        return { u, s, passkeys, until };
      });
      await sendResetNotice(app.deps, a.tenantId, u.email, {
        what: passkeys.length ? 'Your authenticator app and passkeys were reset' : 'Your authenticator app was reset',
        by: `by ${a.email}`,
        until,
      });
      // After a reset the user needs a setup link to enroll again (a password alone is not enough, R16).
      const link = await issueSetupLink(req, a, req.params.id!, u.email);
      return { ok: true, sessionsRevoked: s.length, recoveryUntil: until?.toISOString() ?? null, ...link };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/mfa-setup-link',
      summary:
        'Issue a one-time link that lets the user set up their first authenticator app, or their first passkey without a DNB password (24 h); needs a verified identity check',
      tag: 'Users',
      permission: 'users:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
      body: checked,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'issue setup links');
      requireRecentStrongAuth(a, 'issuing a setup link');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string; status: string; password_hash: string | null }>(
        `SELECT email, status, password_hash FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('User');
      if (u.status !== 'active') throw new AppError('CONFLICT', 'Setup links are for active accounts.');
      if (a.userId === req.params.id)
        throw new AppError(
          'FORBIDDEN',
          "Ask another administrator for your setup link: someone else must confirm it's really you.",
        );
      await consumeCheck(db, {
        checkId: body.identityCheckId,
        tenantId: a.tenantId,
        userId: req.params.id!,
        requestedBy: a.userId,
        purpose: 'mfa_setup',
      });
      return issueSetupLink(req, a, req.params.id!, u.email);
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/users/:id/password-reset-link',
      summary: 'One-time link (24 h) for the person to choose a new password; needs a verified identity check',
      tag: 'Users',
      permission: 'users:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
      body: checked,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'reset passwords');
      requireRecentStrongAuth(a, "resetting someone's password");
      if (a.userId === req.params.id) throw new AppError('FORBIDDEN', 'Change your own password under Security.');
      await assertCanManage(db, a, req.params.id!);
      const u = await db.one<{ email: string; status: string; password_hash: string | null }>(
        `SELECT email, status, password_hash FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw notFound('User');
      if (!u.password_hash || !['active', 'disabled'].includes(u.status))
        throw new AppError(
          'CONFLICT',
          'Password resets are for accounts that sign in with a password (single sign-on users change it at their identity provider).',
        );
      const cool = await resetWaits(db, a.tenantId, req.params.id!, 'password_reset');
      if (cool)
        throw new AppError(
          'CONFLICT',
          `This person's sign-in was reset recently; another reset can happen after ${cool.toISOString().slice(0, 16).replace('T', ' ')} UTC, or end the waiting period first.`,
          { reason: 'RECOVERY_COOLOFF' },
        );
      const method = await consumeCheck(db, {
        checkId: body.identityCheckId,
        tenantId: a.tenantId,
        userId: req.params.id!,
        requestedBy: a.userId,
        purpose: 'password_reset',
      });
      const token = newToken('dnbpw');
      // The old password ends now, not when the link is used: whoever stole it must not get in meanwhile. (A random one takes its place:
      // to everybody signing in the account looks as before.)
      await db.query(
        `UPDATE users SET password_reset_token_hash = $2, password_reset_expires_at = now() + interval '24 hours', password_hash = $3, updated_at = now() WHERE id = $1`,
        [req.params.id, sha256(token), await passwordGate.run(true, () => hashPassword(newToken('none')))],
      );
      await audit.record({
        ...auditBase(req),
        action: 'user.password_reset_link_issued',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
        details: { identityCheck: { id: body.identityCheckId, method } },
      });
      return { resetUrl: passwordResetUrl(config, token), expiresInHours: 24 };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/users/:id',
      summary: 'Delete (deprovision) a user',
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      if (req.params.id === a.userId) throw new AppError('VALIDATION_FAILED', 'You cannot delete your own account.');
      await assertCanManage(db, a, req.params.id!);
      const u = await keepOneSuperAdmin(db, a.tenantId, async (t) => {
        const u = await t.one<{ email: string }>(
          `UPDATE users SET deleted_at = now(), status = 'disabled' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person' RETURNING email`,
          [a.tenantId, req.params.id],
        );
        if (!u) throw notFound('User');
        await cutOff(t, req.params.id!, a.userId, 'user deleted');
        return { ...u, left: await takeAwayBelongings(t, req.params.id!) };
      });
      await audit.record({
        ...auditBase(req),
        action: 'user.deleted',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: u.email },
        details: { ...u.left },
      });
      return { ok: true, ...u.left };
    },
  );

  // ---- Groups -----------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/groups',
      summary: 'List groups',
      tag: 'Groups',
      permission: 'groups:read',
      query: z.object({ q: z.string().max(100).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'groups:read');
      return {
        items: await db.query(
          `SELECT g.id, g.name, g.description, g.source, g.created_at,
                (SELECT count(*)::int FROM group_memberships m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL WHERE m.group_id = g.id) AS member_count
           FROM groups g WHERE g.tenant_id = $1 AND g.deleted_at IS NULL AND ($2::text IS NULL OR lower(g.name) LIKE $2) ORDER BY g.name`,
          [a.tenantId, likeParam(query.q)],
        ),
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/groups/:id',
      summary: 'Group detail with members',
      tag: 'Groups',
      view: 'group members',
      permission: 'groups:read',
    },
    async (req) => {
      const a = requirePerm(req, 'groups:read');
      const g = await db.one(
        `SELECT id, name, description, source, created_at FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!g) throw notFound('Group');
      const members = await db.query(
        `SELECT u.id, u.email, u.display_name, u.status, m.source FROM group_memberships m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL WHERE m.group_id = $1 ORDER BY u.display_name`,
        [req.params.id],
      );
      return { ...g, members };
    },
  );

  const groupBody = z.object({ name: safeName(80), description: safeText(500).default('') });
  route(
    app,
    {
      method: 'POST',
      url: '/api/groups',
      summary: 'Create a group',
      tag: 'Groups',
      permission: 'groups:write',
      body: groupBody,
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'groups:write');
      if (
        await db.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`, [
          a.tenantId,
          body.name,
        ])
      )
        throw new AppError('CONFLICT', 'A group with this name already exists.');
      const id = newId('grp');
      await db.query(`INSERT INTO groups (id, tenant_id, name, description) VALUES ($1,$2,$3,$4)`, [
        id,
        a.tenantId,
        body.name,
        body.description,
      ]);
      await audit.record({
        ...auditBase(req),
        action: 'group.created',
        result: 'success',
        target: { type: 'group', id, label: body.name },
      });
      reply.status(201);
      return { id };
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/groups/:id',
      summary: 'Rename or describe a group',
      tag: 'Groups',
      permission: 'groups:write',
      body: patchSchema(groupBody),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'groups:write');
      if (
        body.name &&
        (await db.one(
          `SELECT 1 FROM groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND id <> $3 AND deleted_at IS NULL`,
          [a.tenantId, body.name, req.params.id],
        ))
      )
        throw new AppError('CONFLICT', 'A group with this name already exists.');
      const g = await db.one(
        `UPDATE groups SET name = COALESCE($3, name), description = COALESCE($4, description), updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id, body.name ?? null, body.description ?? null],
      );
      if (!g) throw notFound('Group');
      await audit.record({
        ...auditBase(req),
        action: 'group.updated',
        result: 'success',
        target: { type: 'group', id: req.params.id, label: String(g.name) },
        details: body,
      });
      return { ok: true };
    },
  );

  route(
    app,
    { method: 'DELETE', url: '/api/groups/:id', summary: 'Delete a group', tag: 'Groups', permission: 'groups:write' },
    async (req) => {
      const a = requirePerm(req, 'groups:write');
      const blocking = await denyPoliciesNaming(db, a.tenantId, req.params.id!);
      if (blocking.length)
        throw new AppError(
          'CONFLICT',
          `Deny policies name this group: ${blocking.join(', ')}. A deleted group matches nobody, so they would stop blocking anyone. Change or delete them first.`,
          { reason: 'GROUP_IN_DENY_POLICY' },
        );
      const g = await db.one<{ name: string }>(
        `UPDATE groups SET deleted_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      if (!g) throw notFound('Group');
      await db.query(`DELETE FROM group_memberships WHERE group_id = $1`, [req.params.id]);
      await audit.record({
        ...auditBase(req),
        action: 'group.deleted',
        result: 'success',
        target: { type: 'group', id: req.params.id, label: g.name },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/groups/:id/members',
      summary: 'Add members to a group',
      tag: 'Groups',
      permission: 'groups:write',
      body: z.object({ userIds: z.array(z.string().max(64)).min(1).max(500) }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'groups:write');
      const g = await db.one<{ name: string }>(
        `SELECT name FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!g) throw notFound('Group');
      let added = 0;
      for (const uid of body.userIds) {
        const u = await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`,
          [a.tenantId, uid],
        );
        if (!u) continue;
        const r = await db.query(
          `INSERT INTO group_memberships (tenant_id, group_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING user_id`,
          [a.tenantId, req.params.id, uid],
        );
        added += r.length;
      }
      await audit.record({
        ...auditBase(req),
        action: 'group.members_added',
        result: 'success',
        target: { type: 'group', id: req.params.id, label: g.name },
        details: { userIds: body.userIds },
      });
      return { added };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/groups/:id/members/:userId',
      summary: 'Remove a member from a group',
      tag: 'Groups',
      permission: 'groups:write',
    },
    async (req) => {
      const a = requirePerm(req, 'groups:write');
      const g = await db.one<{ name: string }>(
        `SELECT name FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!g) throw notFound('Group');
      // A rule that keeps this group out stops applying to them: as much as deleting the rule for this person.
      const blocking = await denyPoliciesNaming(db, a.tenantId, req.params.id!);
      if (blocking.length) {
        const who = await db.one<{ email: string }>(
          `SELECT u.email FROM users u JOIN group_memberships m ON m.user_id = u.id WHERE m.tenant_id = $1 AND m.group_id = $2 AND u.id = $3`,
          [a.tenantId, req.params.id, req.params.userId],
        );
        if (!who) throw notFound('Member');
        requireRecentStrongAuth(a, 'taking someone out of a group that a deny policy names');
        await secondAdmin(app.deps, req, {
          kind: 'group.leave_blocked',
          summary: `Take ${who.email} out of the group ${g.name}, which deny policies keep out`,
          changes: [`No longer applies to them: ${blocking.join(', ')}`],
          target: { type: 'user', id: req.params.userId, label: who.email },
          superOnly: false,
          state: { group: req.params.id, blocking },
        });
      }
      if (
        !(
          await db.query(`DELETE FROM group_memberships WHERE group_id = $1 AND user_id = $2 RETURNING user_id`, [
            req.params.id,
            req.params.userId,
          ])
        ).length
      )
        throw notFound('Member');
      await audit.record({
        ...auditBase(req),
        action: 'group.member_removed',
        result: 'success',
        target: { type: 'group', id: req.params.id, label: g.name },
        details: { userId: req.params.userId },
      });
      return { ok: true };
    },
  );

  // ---- Roles ------------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/roles',
      summary: 'Built-in roles and their permissions',
      tag: 'Roles',
      permission: 'roles:read',
    },
    async (req) => {
      const a = requirePerm(req, 'roles:read', 'users:write');
      const rows = await db.query(
        `SELECT r.key, r.name, r.description, r.permissions, (SELECT count(*)::int FROM role_assignments ra JOIN users u ON u.id = ra.user_id AND u.deleted_at IS NULL WHERE ra.role_key = r.key AND ra.tenant_id = $1) AS user_count FROM roles r ORDER BY r.key`,
        [a.tenantId],
      );
      return { items: rows };
    },
  );
}

/** Enabled deny policies that name a group: deleting the group would switch them off without anyone noticing. */
export async function denyPoliciesNaming(db: Pick<Db, 'query'>, tenantId: string, groupId: string): Promise<string[]> {
  return (
    await db.query<{ name: string }>(
      `SELECT name FROM policies WHERE tenant_id = $1 AND effect = 'deny' AND enabled AND deleted_at IS NULL AND subjects->'groups' ? $2 ORDER BY name`,
      [tenantId, groupId],
    )
  ).map((p) => p.name);
}
