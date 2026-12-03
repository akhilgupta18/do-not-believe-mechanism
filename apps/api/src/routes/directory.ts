import { forgetBrowsers } from '../services/signInBrowsers.ts';
import type { FastifyInstance } from 'fastify';
import { assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { ROLE_PERMISSIONS, type RoleKey } from '@dnb/shared';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { inviteUrl } from '../config.ts';
import { inviteMessage, sendEmail } from '../services/email.ts';
import { auditBase, patchSchema, requirePerm, route, likeParam, safeName, safeText, isReservedEmail } from '../lib/http.ts';

const ROLE_KEYS = Object.keys(ROLE_PERMISSIONS) as [RoleKey, ...RoleKey[]];
const listQuery = z.object({ q: z.string().max(100).optional(), status: z.enum(['invited', 'active', 'disabled']).optional(), groupId: z.string().max(64).optional(), limit: z.coerce.number().int().min(1).max(500).default(100), offset: z.coerce.number().int().min(0).default(0) });


/** Only super admins may disable, delete or sign out another super admin. */
async function assertCanManage(db: FastifyInstance['deps']['db'], actor: { roles: string[] }, targetUserId: string) {
  if (actor.roles.includes('super_admin')) return;
  const t = await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [targetUserId]);
  if (t) throw new AppError('FORBIDDEN', 'Only super admins can change or remove another super admin.');
}

export default async function directoryRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;

  /** One-time MFA setup link (hashed, 24 h, bound to the user). Never for yourself: another admin must vouch. */
  const issueSetupLink = async (req: Parameters<typeof auditBase>[0], a: { userId: string }, userId: string, email: string) => {
    if (a.userId === userId) throw new AppError('FORBIDDEN', 'Ask another administrator for your setup link: someone else must confirm it\'s really you.');
    const token = newToken('dnbms');
    await db.query(`UPDATE users SET mfa_setup_token_hash = $2, mfa_setup_expires_at = now() + interval '24 hours' WHERE id = $1`, [userId, sha256(token)]);
    await audit.record({ ...auditBase(req), action: 'user.mfa_setup_link_issued', result: 'success', target: { type: 'user', id: userId, label: email } });
    // The token travels in the URL fragment: browsers never send it to servers, proxies or logs.
    return { setupUrl: `${config.webOrigin}/portal/security#mfa-setup=${token}`, setupExpiresInHours: 24 };
  };

  const INVITE_DAYS = 7;
  /** Email the invitation if the organization has a mail server. The link is always returned too: email can fail or land in spam. */
  const deliverInvite = async (req: Parameters<typeof auditBase>[0], a: { tenantId: string; email: string }, id: string, email: string, token: string, wanted: boolean) => {
    const url = inviteUrl(config, token);
    const link = { id, inviteUrl: url, expiresInDays: INVITE_DAYS };
    const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
    const r = wanted ? await sendEmail(app.deps, a.tenantId, 'invite', inviteMessage({ to: email, organization: org?.name ?? '', inviter: a.email, url, days: INVITE_DAYS })) : null;
    if (!r) return { ...link, emailed: false, note: 'This link is shown once. Send it to the user over a trusted channel.' };
    await audit.record({ ...auditBase(req), action: 'user.invite_emailed', result: r.ok ? 'success' : 'failure', reason: r.ok ? undefined : r.error, target: { type: 'user', id, label: email } });
    return r.ok
      ? { ...link, emailed: true, note: 'The invitation was emailed. If it does not arrive, send this link over a trusted channel. It is shown once.' }
      : { ...link, emailed: false, emailError: r.error, note: 'The invitation could not be emailed. Send this link over a trusted channel. It is shown once.' };
  };

  // ---- Users ------------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/users', summary: 'List users', tag: 'Users', permission: 'users:read', query: listQuery }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'users:read');
    const like = likeParam(query.q);
    // The same filter for the page and for the total (pagination and "N of M" must agree).
    const where = `u.tenant_id = $1 AND u.deleted_at IS NULL AND u.kind = 'person'
          AND ($2::text IS NULL OR lower(u.email) LIKE $2 OR lower(u.display_name) LIKE $2)
          AND ($3::text IS NULL OR u.status = $3)
          AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM group_memberships m WHERE m.user_id = u.id AND m.group_id = $4))`;
    const filter = [a.tenantId, like, query.status ?? null, query.groupId ?? null];
    const rows = await db.query(
      `SELECT u.id, u.email, u.display_name, u.status, u.mfa_enrolled, u.last_login_at, u.created_at, u.idp_id,
              COALESCE((SELECT json_agg(json_build_object('id', g.id, 'name', g.name)) FROM group_memberships m JOIN groups g ON g.id = m.group_id AND g.deleted_at IS NULL WHERE m.user_id = u.id), '[]') AS groups,
              COALESCE((SELECT json_agg(r.role_key) FROM role_assignments r WHERE r.user_id = u.id), '[]') AS roles,
              (SELECT count(*)::int FROM devices d WHERE d.user_id = u.id AND d.deleted_at IS NULL) AS device_count
         FROM users u WHERE ${where}
        ORDER BY u.display_name, u.id LIMIT $5 OFFSET $6`, [...filter, query.limit, query.offset]);
    const total = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM users u WHERE ${where}`, filter);
    return { items: rows, total: total?.n ?? 0 };
  });

  route(app, { method: 'GET', url: '/api/users/:id', summary: 'User detail with groups, roles, devices and sessions', tag: 'Users', permission: 'users:read' }, async (req) => {
    const a = requirePerm(req, 'users:read');
    const u = await db.one(`SELECT id, email, display_name, status, mfa_enrolled, last_login_at, created_at, idp_id, failed_logins, locked_until FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    const [groups, roles, devices, sessions, risk] = await Promise.all([
      db.query(`SELECT g.id, g.name, m.source FROM group_memberships m JOIN groups g ON g.id = m.group_id WHERE m.user_id = $1 AND g.deleted_at IS NULL ORDER BY g.name`, [req.params.id]),
      db.query(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [req.params.id]),
      db.query(`SELECT id, name, os_type, os_version, managed, posture_status, last_checkin_at FROM devices WHERE user_id = $1 AND deleted_at IS NULL`, [req.params.id]),
      db.query(`SELECT s.id, s.outcome, s.created_at, s.terminated_at, a.name AS app_name FROM access_sessions s JOIN applications a ON a.id = s.application_id WHERE s.user_id = $1 ORDER BY s.created_at DESC LIMIT 20`, [req.params.id]),
      db.query(`SELECT id, kind, severity, description, created_at FROM risk_signals WHERE user_id = $1 AND status = 'open'`, [req.params.id]),
    ]);
    const passkeys = await db.query(`SELECT id, name, device_type, backed_up, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at`, [req.params.id]);
    return { ...u, groups, roles: roles.map((r: any) => r.role_key), devices, sessions, risk, passkeys };
  });

  route(app, {
    method: 'POST', url: '/api/users/invite', summary: 'Invite a user (emailed if a mail server is set up; also returns the one-time link)', tag: 'Users', permission: 'users:write',
    body: z.object({ email: z.string().email().max(254), displayName: safeName(120), groupIds: z.array(z.string().max(64)).max(50).default([]), roles: z.array(z.enum(ROLE_KEYS)).max(5).default(['user']), sendEmail: z.boolean().default(true) }),
  }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'users:write');
    if (body.roles.includes('super_admin') && !a.roles.includes('super_admin')) throw new AppError('FORBIDDEN', 'Only super admins can grant the super admin role.');
    if (isReservedEmail(body.email)) throw new AppError('VALIDATION_FAILED', 'That email domain is reserved for emergency accounts.', { fields: [{ path: 'email', message: 'Reserved domain' }] });
    const exists = await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL`, [a.tenantId, body.email]);
    if (!exists) await assertQuota(db, a.tenantId, 'users');
    if (exists) throw new AppError('CONFLICT', 'A user with this email already exists.');
    const id = newId('usr');
    const token = newToken('inv');
    await db.tx(async (t) => {
      await t.query(`INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$4,'invited',$5, now() + interval '7 days')`, [id, a.tenantId, body.email.toLowerCase(), body.displayName, sha256(token)]);
      for (const r of new Set<RoleKey>(['user', ...body.roles])) await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`, [a.tenantId, id, r, a.userId]);
      for (const g of body.groupIds) {
        const ok = await t.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, g]);
        if (!ok) throw new AppError('VALIDATION_FAILED', 'One of the selected groups does not exist.');
        await t.query(`INSERT INTO group_memberships (tenant_id, group_id, user_id) VALUES ($1,$2,$3)`, [a.tenantId, g, id]);
      }
      await audit.record({ ...auditBase(req), action: 'user.invited', result: 'success', target: { type: 'user', id, label: body.email }, details: { roles: body.roles, groupIds: body.groupIds } }, t);
    });
    reply.status(201);
    return deliverInvite(req, a, id, body.email.toLowerCase(), token, body.sendEmail);
  });

  route(app, {
    method: 'POST', url: '/api/users/:id/resend-invite', summary: 'New invitation link for someone who has not accepted yet (the previous link stops working)', tag: 'Users', permission: 'users:write',
    rateLimit: { max: 20, timeWindow: '1 minute' }, body: z.object({ sendEmail: z.boolean().default(true) }).prefault({}),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'users:write');
    await assertCanManage(db, a, req.params.id!);
    const token = newToken('inv');
    const u = await db.one<{ id: string; email: string }>(`UPDATE users SET invite_token_hash = $3, invite_expires_at = now() + make_interval(days => $4), updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND status = 'invited' AND deleted_at IS NULL AND kind = 'person' RETURNING id, email`, [a.tenantId, req.params.id, sha256(token), INVITE_DAYS]);
    if (!u) {
      if (await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, req.params.id])) throw new AppError('CONFLICT', 'This user has already accepted the invitation.');
      throw notFound('User');
    }
    await audit.record({ ...auditBase(req), action: 'user.invite_renewed', result: 'success', target: { type: 'user', id: u.id, label: u.email } });
    return deliverInvite(req, a, u.id, u.email, token, body.sendEmail);
  });

  route(app, {
    method: 'PATCH', url: '/api/users/:id', summary: 'Update a user (name, status)', tag: 'Users', permission: 'users:write',
    body: z.object({ displayName: safeName(120).optional(), status: z.enum(['active', 'disabled']).optional() }),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'users:write');
    if (body.status === 'disabled' && req.params.id === a.userId) throw new AppError('VALIDATION_FAILED', 'You cannot disable your own account.');
    await assertCanManage(db, a, req.params.id!);
    const u = await db.one<{ email: string; status: string }>(`SELECT email, status FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    if (body.status === 'active' && u.status === 'invited') throw new AppError('VALIDATION_FAILED', 'Invited users become active when they accept their invitation.');
    await db.query(`UPDATE users SET display_name = COALESCE($3, display_name), status = COALESCE($4, status), updated_at = now() WHERE tenant_id = $1 AND id = $2 AND kind = 'person'`, [a.tenantId, req.params.id, body.displayName ?? null, body.status ?? null]);
    if (body.status === 'disabled') {
      await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [req.params.id]);
      await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'user disabled' WHERE user_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    }
    await audit.record({ ...auditBase(req), action: body.status === 'disabled' ? 'user.disabled' : 'user.updated', result: 'success', target: { type: 'user', id: req.params.id, label: u.email }, details: body });
    return { ok: true };
  });

  route(app, {
    method: 'PUT', url: '/api/users/:id/roles', summary: 'Replace a user\'s roles', tag: 'Users', permission: 'users:write',
    body: z.object({ roles: z.array(z.enum(ROLE_KEYS)).max(5) }),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'users:write');
    const target = await db.one<{ email: string }>(`SELECT email FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, req.params.id]);
    if (!target) throw notFound('User');
    const current = (await db.query<{ role_key: string }>(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [req.params.id])).map((r) => r.role_key);
    const touchesSuper = current.includes('super_admin') !== body.roles.includes('super_admin');
    if (touchesSuper && !a.roles.includes('super_admin')) throw new AppError('FORBIDDEN', 'Only super admins can grant or remove the super admin role.');
    if (req.params.id === a.userId && current.includes('super_admin') && !body.roles.includes('super_admin')) throw new AppError('VALIDATION_FAILED', 'You cannot remove your own super admin role.');
    const roles = new Set<RoleKey>(['user', ...body.roles]);
    await db.tx(async (t) => {
      await t.query(`DELETE FROM role_assignments WHERE user_id = $1`, [req.params.id]);
      for (const r of roles) await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`, [a.tenantId, req.params.id, r, a.userId]);
      await audit.record({ ...auditBase(req), action: 'user.roles_changed', result: 'success', target: { type: 'user', id: req.params.id, label: target.email }, details: { from: current, to: [...roles] } }, t);
    });
    return { roles: [...roles] };
  });

  route(app, { method: 'POST', url: '/api/users/:id/revoke-sessions', summary: 'Sign the user out everywhere and end app sessions', tag: 'Users', permission: 'users:write' }, async (req) => {
    const a = requirePerm(req, 'users:write', 'sessions:write');
    await assertCanManage(db, a, req.params.id!);
    const u = await db.one<{ email: string }>(`SELECT email FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person'`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    const s = await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`, [req.params.id]);
    await forgetBrowsers(db, req.params.id!);
    const as = await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'revoked by admin' WHERE user_id = $1 AND terminated_at IS NULL RETURNING id`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'user.sessions_revoked', result: 'success', target: { type: 'user', id: req.params.id, label: u.email }, details: { userSessions: s.length, accessSessions: as.length } });
    return { userSessions: s.length, accessSessions: as.length };
  });

  route(app, { method: 'POST', url: '/api/users/:id/reset-mfa', summary: 'Reset a user\'s authenticator app (lost phone) and sign them out everywhere', tag: 'Users', permission: 'users:write' }, async (req) => {
    const a = requirePerm(req, 'users:write');
    if (a.userId === req.params.id) throw new AppError('FORBIDDEN', 'Ask another administrator to reset your authenticator app.');
    await assertCanManage(db, a, req.params.id!);
    const u = await db.one<{ email: string }>(`UPDATE users SET mfa_secret_enc = NULL, mfa_enrolled = false, mfa_last_step = NULL, mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_failures = 0, mfa_locked_until = NULL, updated_at = now()
                                               WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person' RETURNING email`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    const s = await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`, [req.params.id]);
    await forgetBrowsers(db, req.params.id!);
    await audit.record({ ...auditBase(req), action: 'user.mfa_reset', result: 'success', target: { type: 'user', id: req.params.id, label: u.email }, details: { sessionsRevoked: s.length } });
    // After a reset the user needs a setup link to enroll again (a password alone is not enough, R16).
    const link = await issueSetupLink(req, a, req.params.id!, u.email);
    return { ok: true, sessionsRevoked: s.length, ...link };
  });

  route(app, { method: 'POST', url: '/api/users/:id/mfa-setup-link', summary: 'Issue a one-time link that lets the user set up their first authenticator app (24 h)', tag: 'Users', permission: 'users:write',
    rateLimit: { max: 20, timeWindow: '1 minute' } }, async (req) => {
    const a = requirePerm(req, 'users:write');
    await assertCanManage(db, a, req.params.id!);
    const u = await db.one<{ email: string; status: string; password_hash: string | null }>(`SELECT email, status, password_hash FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    if (!u.password_hash || u.status !== 'active') throw new AppError('CONFLICT', 'Setup links are for active accounts that sign in with a password (single sign-on users get MFA from their identity provider).');
    return issueSetupLink(req, a, req.params.id!, u.email);
  });

  route(app, { method: 'DELETE', url: '/api/users/:id', summary: 'Delete (deprovision) a user', tag: 'Users', permission: 'users:write' }, async (req) => {
    const a = requirePerm(req, 'users:write');
    if (req.params.id === a.userId) throw new AppError('VALIDATION_FAILED', 'You cannot delete your own account.');
    await assertCanManage(db, a, req.params.id!);
    const u = await db.one<{ email: string }>(`UPDATE users SET deleted_at = now(), status = 'disabled' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person' RETURNING email`, [a.tenantId, req.params.id]);
    if (!u) throw notFound('User');
    await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [req.params.id]);
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'user deleted' WHERE user_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'user.deleted', result: 'success', target: { type: 'user', id: req.params.id, label: u.email } });
    return { ok: true };
  });

  // ---- Groups -----------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/groups', summary: 'List groups', tag: 'Groups', permission: 'groups:read', query: z.object({ q: z.string().max(100).optional() }) }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'groups:read');
    return {
      items: await db.query(
        `SELECT g.id, g.name, g.description, g.source, g.created_at,
                (SELECT count(*)::int FROM group_memberships m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL WHERE m.group_id = g.id) AS member_count
           FROM groups g WHERE g.tenant_id = $1 AND g.deleted_at IS NULL AND ($2::text IS NULL OR lower(g.name) LIKE $2) ORDER BY g.name`,
        [a.tenantId, likeParam(query.q)]),
    };
  });

  route(app, { method: 'GET', url: '/api/groups/:id', summary: 'Group detail with members', tag: 'Groups', permission: 'groups:read' }, async (req) => {
    const a = requirePerm(req, 'groups:read');
    const g = await db.one(`SELECT id, name, description, source, created_at FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!g) throw notFound('Group');
    const members = await db.query(`SELECT u.id, u.email, u.display_name, u.status, m.source FROM group_memberships m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL WHERE m.group_id = $1 ORDER BY u.display_name`, [req.params.id]);
    return { ...g, members };
  });

  const groupBody = z.object({ name: safeName(80), description: safeText(500).default('') });
  route(app, { method: 'POST', url: '/api/groups', summary: 'Create a group', tag: 'Groups', permission: 'groups:write', body: groupBody }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'groups:write');
    if (await db.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`, [a.tenantId, body.name])) throw new AppError('CONFLICT', 'A group with this name already exists.');
    const id = newId('grp');
    await db.query(`INSERT INTO groups (id, tenant_id, name, description) VALUES ($1,$2,$3,$4)`, [id, a.tenantId, body.name, body.description]);
    await audit.record({ ...auditBase(req), action: 'group.created', result: 'success', target: { type: 'group', id, label: body.name } });
    reply.status(201);
    return { id };
  });

  route(app, { method: 'PATCH', url: '/api/groups/:id', summary: 'Rename or describe a group', tag: 'Groups', permission: 'groups:write', body: patchSchema(groupBody) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'groups:write');
    if (body.name && await db.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND id <> $3 AND deleted_at IS NULL`, [a.tenantId, body.name, req.params.id])) throw new AppError('CONFLICT', 'A group with this name already exists.');
    const g = await db.one(`UPDATE groups SET name = COALESCE($3, name), description = COALESCE($4, description), updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id, body.name ?? null, body.description ?? null]);
    if (!g) throw notFound('Group');
    await audit.record({ ...auditBase(req), action: 'group.updated', result: 'success', target: { type: 'group', id: req.params.id, label: String(g.name) }, details: body });
    return { ok: true };
  });

  route(app, { method: 'DELETE', url: '/api/groups/:id', summary: 'Delete a group', tag: 'Groups', permission: 'groups:write' }, async (req) => {
    const a = requirePerm(req, 'groups:write');
    const g = await db.one<{ name: string }>(`UPDATE groups SET deleted_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!g) throw notFound('Group');
    await db.query(`DELETE FROM group_memberships WHERE group_id = $1`, [req.params.id]);
    await audit.record({ ...auditBase(req), action: 'group.deleted', result: 'success', target: { type: 'group', id: req.params.id, label: g.name } });
    return { ok: true };
  });

  route(app, { method: 'PUT', url: '/api/groups/:id/members', summary: 'Add members to a group', tag: 'Groups', permission: 'groups:write', body: z.object({ userIds: z.array(z.string().max(64)).min(1).max(500) }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'groups:write');
    const g = await db.one<{ name: string }>(`SELECT name FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!g) throw notFound('Group');
    let added = 0;
    for (const uid of body.userIds) {
      const u = await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person'`, [a.tenantId, uid]);
      if (!u) continue;
      const r = await db.query(`INSERT INTO group_memberships (tenant_id, group_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING user_id`, [a.tenantId, req.params.id, uid]);
      added += r.length;
    }
    await audit.record({ ...auditBase(req), action: 'group.members_added', result: 'success', target: { type: 'group', id: req.params.id, label: g.name }, details: { userIds: body.userIds } });
    return { added };
  });

  route(app, { method: 'DELETE', url: '/api/groups/:id/members/:userId', summary: 'Remove a member from a group', tag: 'Groups', permission: 'groups:write' }, async (req) => {
    const a = requirePerm(req, 'groups:write');
    const g = await db.one<{ name: string }>(`SELECT name FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!g) throw notFound('Group');
    await db.query(`DELETE FROM group_memberships WHERE group_id = $1 AND user_id = $2`, [req.params.id, req.params.userId]);
    await audit.record({ ...auditBase(req), action: 'group.member_removed', result: 'success', target: { type: 'group', id: req.params.id, label: g.name }, details: { userId: req.params.userId } });
    return { ok: true };
  });

  // ---- Roles ------------------------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/roles', summary: 'Built-in roles and their permissions', tag: 'Roles', permission: 'roles:read' }, async (req) => {
    const a = requirePerm(req, 'roles:read', 'users:write');
    const rows = await db.query(`SELECT r.key, r.name, r.description, r.permissions, (SELECT count(*)::int FROM role_assignments ra JOIN users u ON u.id = ra.user_id AND u.deleted_at IS NULL WHERE ra.role_key = r.key AND ra.tenant_id = $1) AS user_count FROM roles r ORDER BY r.key`, [a.tenantId]);
    return { items: rows };
  });
}
