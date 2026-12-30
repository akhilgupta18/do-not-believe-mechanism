import type { FastifyInstance } from 'fastify';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { SESSION_COOKIE, sessionCookieOpts, setCsrfCookie } from '../app.ts';
import { base32Encode, hashPassword, newId, newTotpSecret, sha256, verifyPassword, verifyTotp } from '../lib/crypto.ts';
import { passwordGate } from '../lib/passwordGate.ts';
import { rateKey } from '../lib/ssrf.ts';
import { AppError } from '../lib/errors.ts';
import {
  auditBase,
  BREAK_GLASS_DOMAIN,
  requireAuth,
  requirePerm,
  route,
  safeName,
  type AuthContext,
  can,
} from '../lib/http.ts';
import { resolveLoginTenant } from '../services/tenant.ts';
import { endPreviousSession, createUserSession } from './auth.ts';
import { activeEmergencyApps } from '../services/emergencyMode.ts';
import { requireRecentStrongAuth } from './passkeys.ts';

/**
 * Break-glass access: sealed emergency admin accounts for when the identity provider (or SSO in general) is
 * down. Each account has a generated password and authenticator secret, shown ONCE to print and seal. They
 * sign in only through POST /api/auth/emergency (never the normal sign-in, passkeys or SSO: app.ts refuses
 * any other session for them), work even when password sign-in is disabled, and every use is loud: a
 * critical audit event (streamed to the SIEM), a critical risk signal, a metric/alert and a console banner.
 */
export const MAX_ACCOUNTS = 2;
export const SESSION_MINUTES = 60;
const MAX_FAILED = 5;
const LOCK_MINUTES = 15;
const ACCOUNT_RE = /^bg-[a-z2-7]{8}$/;

const newPassword = () => base32Encode(randomBytes(20)).slice(0, 25).match(/.{5}/g)!.join('-'); // ~125 bits, easy to type from paper
const newAccountId = () => `bg-${base32Encode(randomBytes(5)).toLowerCase().slice(0, 8)}`;
const accountOf = (email: string) => email.split('@')[0]!;

export default async function emergencyRoutes(app: FastifyInstance) {
  const { db, config, audit, metrics, keys } = app.deps;

  /** Managing break-glass accounts: a super admin, freshly MFA-authenticated, and never from a break-glass session. */
  const requireManager = (a: AuthContext) => {
    if (!a.roles.includes('super_admin'))
      throw new AppError('FORBIDDEN', 'Only super admins can manage emergency access.');
    if (a.breakGlass)
      throw new AppError(
        'FORBIDDEN',
        'Emergency accounts cannot be managed from an emergency session. Sign in normally once your identity provider is back.',
      );
    requireRecentStrongAuth(a, 'managing emergency access');
  };

  /** End every session of an emergency account: console sessions and the app sessions opened from them. */
  const endSessions = async (userId: string, by: string, reason: string) => {
    await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [userId]);
    await db.query(
      `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = $3 WHERE user_id = $1 AND terminated_at IS NULL`,
      [userId, by, reason],
    );
  };

  const credentials = async (tenantId: string, email: string) => {
    const password = newPassword();
    const totpSecret = newTotpSecret();
    const t = await db.one<{ name: string; slug: string }>('SELECT name, slug FROM tenants WHERE id = $1', [tenantId]);
    const issuer = `Do Not Believe (${t?.name ?? 'Access'}) emergency`;
    return {
      password,
      totpSecret,
      organization: t?.slug ?? '',
      account: accountOf(email),
      otpauthUri: `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(accountOf(email))}?secret=${totpSecret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`,
      stored: {
        hash: await hashPassword(password),
        secretEnc: await keys.encrypt(tenantId, 'user.mfa_secret', totpSecret),
      },
    };
  };

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/emergency',
      summary: 'Emergency (break-glass) sign-in: works when SSO is down; every use raises alerts',
      tag: 'Auth',
      auth: 'none',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
      body: z.object({
        organization: z.string().min(1).max(40),
        account: z.string().max(20),
        password: z.string().min(1).max(64),
        code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit code'),
      }),
    },
    async (req, reply, { body }) => {
      const account = body.account.trim().toLowerCase();
      if (
        !app.deps.limiter.take(
          `emergency:${rateKey(req.clientIp)}:${sha256(account)}`,
          config.env === 'test' ? 1000 : 5,
        )
      ) {
        throw new AppError('RATE_LIMITED', 'Too many attempts. Wait a minute and try again.');
      }
      const tenant = await resolveLoginTenant(db, { slug: body.organization });
      const u =
        tenant && ACCOUNT_RE.test(account)
          ? await db.one<{
              id: string;
              email: string;
              password_hash: string | null;
              mfa_secret_enc: string | null;
              mfa_last_step: string | null;
              locked: boolean;
              label: string | null;
            }>(
              `SELECT id, email, password_hash, mfa_secret_enc, mfa_last_step, COALESCE(locked_until > now(), false) AS locked, break_glass_label AS label
         FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND email = $2 AND status = 'active' AND deleted_at IS NULL`,
              [tenant.id, `${account}@${BREAK_GLASS_DOMAIN}`],
            )
          : undefined;
      const fail = async (reason: string) => {
        metrics.breakGlassSignIns.inc({ result: 'failure' });
        if (tenant)
          await audit.record({
            ...auditBase(req),
            tenantId: tenant.id,
            actor: { type: 'user', id: u?.id ?? null, label: account },
            action: 'auth.break_glass',
            result: 'failure',
            reason,
            target: { type: 'user', id: u?.id ?? null, label: account },
          });
        throw new AppError(
          'INVALID_CREDENTIALS',
          'Those emergency credentials are not valid. After several wrong codes the account pauses for 15 minutes.',
        );
      };
      if (!tenant || tenant.status !== 'active') return fail('unknown organization');
      const pwOk = await passwordGate.run(!!u, () => verifyPassword(body.password, u?.password_hash)); // always run: same timing for unknown accounts
      if (!u) return fail('unknown account');
      if (u.locked) return fail('locked');
      const secret = u.mfa_secret_enc ? await keys.decrypt(tenant.id, 'user.mfa_secret', u.mfa_secret_enc) : null;
      const step = pwOk && secret ? verifyTotp(secret, body.code) : null;
      const claimed =
        step === null
          ? []
          : await db.query(
              `UPDATE users SET mfa_last_step = $2 WHERE id = $1 AND (mfa_last_step IS NULL OR mfa_last_step < $2) RETURNING id`,
              [u.id, step],
            );
      if (!pwOk || step === null || claimed.length === 0) {
        // Only wrong codes AFTER the right password lock the account. The password is random (125 bits): guessing it is
        // hopeless, and if wrong passwords locked the account, anyone who knows its name could keep it locked in an outage.
        if (!pwOk) return fail('bad password');
        const r = await db.one<{ n: number }>(
          `UPDATE users SET failed_logins = failed_logins + 1,
          locked_until = CASE WHEN failed_logins + 1 >= $2::int THEN now() + make_interval(mins => $3::int) ELSE locked_until END
        WHERE id = $1 RETURNING failed_logins AS n`,
          [u.id, MAX_FAILED, LOCK_MINUTES],
        );
        if ((r?.n ?? 0) >= MAX_FAILED) {
          await db.query(`UPDATE users SET failed_logins = 0 WHERE id = $1`, [u.id]);
          await db.query(
            `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ($1,$2,$3,'break_glass_attempts','high',$4,'platform')`,
            [
              newId('risk'),
              tenant.id,
              u.id,
              `${MAX_FAILED} wrong codes after the right password of emergency account ${account}: someone has its sealed password. Locked for ${LOCK_MINUTES} minutes; reseal it if the envelope was opened.`,
            ],
          );
          await audit.record({
            ...auditBase(req),
            tenantId: tenant.id,
            actor: { type: 'system', label: 'sign-in protection' },
            action: 'user.locked',
            result: 'failure',
            reason: `${MAX_FAILED} wrong codes after the right password of this emergency account: someone has its sealed password. Locked for ${LOCK_MINUTES} minutes.`,
            target: { type: 'user', id: u.id, label: account },
          });
        }
        return fail(step === null ? 'bad code' : 'code reuse');
      }
      // Only if still open: wrong codes sent at the same time may have locked it meanwhile.
      // And only with the credentials that were checked: a reseal that finished meanwhile has replaced them (one that comes later ends this session).
      const s = await db.tx(async (t) => {
        if (
          !(await t.one(
            `UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now(), break_glass_used_at = now()
                         WHERE id = $1 AND password_hash = $2 AND status = 'active' AND deleted_at IS NULL AND NOT COALESCE(locked_until > now(), false) RETURNING id`,
            [u.id, u.password_hash],
          ))
        )
          return null;
        await endPreviousSession(t, req);
        return createUserSession(t, {
          tenantId: tenant.id,
          userId: u.id,
          authStrength: 'mfa',
          state: 'active',
          ip: req.clientIp,
          ua: req.headers['user-agent'],
          ttlMinutes: SESSION_MINUTES,
          breakGlass: true,
        });
      });
      if (!s) return fail('locked or resealed');
      reply.setCookie(SESSION_COOKIE, s.token, sessionCookieOpts(config, SESSION_MINUTES * 60));
      setCsrfCookie(reply, config);
      const who = u.label ? `${account} (${u.label})` : account;
      await db.query(
        `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ($1,$2,$3,'break_glass_used','critical',$4,'platform')`,
        [
          newId('risk'),
          tenant.id,
          u.id,
          `Emergency account ${who} signed in from ${req.clientIp}. Confirm this was a real emergency, then reseal the account (new credentials).`,
        ],
      );
      await audit.record({
        ...auditBase(req),
        tenantId: tenant.id,
        actor: { type: 'user', id: u.id, label: account },
        action: 'auth.break_glass',
        result: 'success',
        reason: 'Emergency sign-in (break glass)',
        target: { type: 'user', id: u.id, label: account },
        details: { account, label: u.label, sessionMinutes: SESSION_MINUTES },
      });
      metrics.breakGlassSignIns.inc({ result: 'success' });
      req.log.warn({ tenantId: tenant.id, account }, 'BREAK-GLASS emergency sign-in');
      return { ok: true, expiresInMinutes: SESSION_MINUTES };
    },
  );

  type Row = {
    id: string;
    email: string;
    label: string | null;
    created_at: Date;
    sealed_at: Date | null;
    used_at: Date | null;
    locked: boolean;
  };
  const accounts = (tenantId: string) =>
    db.query<Row>(
      `SELECT id, email, break_glass_label AS label, created_at, break_glass_sealed_at AS sealed_at, break_glass_used_at AS used_at, COALESCE(locked_until > now(), false) AS locked
       FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND deleted_at IS NULL ORDER BY created_at`,
      [tenantId],
    );
  const activeSessions = (tenantId: string) =>
    db.query<{
      id: string;
      user_id: string;
      email: string;
      label: string | null;
      created_at: Date;
      expires_at: Date;
      ip: string | null;
    }>(
      `SELECT s.id, s.user_id, u.email, u.break_glass_label AS label, s.created_at, s.expires_at, s.ip FROM user_sessions s JOIN users u ON u.id = s.user_id
      WHERE s.tenant_id = $1 AND s.break_glass AND s.revoked_at IS NULL AND s.expires_at > now() ORDER BY s.created_at DESC`,
      [tenantId],
    );
  const view = (r: Row) => ({
    id: r.id,
    account: accountOf(r.email),
    label: r.label,
    createdAt: r.created_at,
    sealedAt: r.sealed_at,
    lastUsedAt: r.used_at,
    locked: r.locked,
    // Used since its credentials were generated: the envelope was opened, so new credentials are needed.
    resealRequired: !!r.used_at && (!r.sealed_at || new Date(r.used_at) > new Date(r.sealed_at)),
  });
  const sessionView = (s: Awaited<ReturnType<typeof activeSessions>>[number]) => ({
    id: s.id,
    accountId: s.user_id,
    account: accountOf(s.email),
    label: s.label,
    startedAt: s.created_at,
    expiresAt: s.expires_at,
    ip: s.ip,
  });

  route(
    app,
    {
      method: 'GET',
      url: '/api/emergency-access',
      summary: 'Break-glass accounts and active emergency sessions',
      tag: 'Emergency access',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      return {
        accounts: (await accounts(a.tenantId)).map(view),
        activeSessions: (await activeSessions(a.tenantId)).map(sessionView),
        maxAccounts: MAX_ACCOUNTS,
        sessionMinutes: SESSION_MINUTES,
      };
    },
  );

  // For the banner every admin sees: is someone signed in with an emergency account right now, or does one need resealing?
  route(
    app,
    {
      method: 'GET',
      url: '/api/emergency-access/status',
      summary: 'Emergency access banner: active break-glass sessions, accounts to reseal, apps in emergency mode',
      tag: 'Emergency access',
      permission: 'apps:read',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:read');
      // Everyone with the banner learns that emergency access is in use; the account names and addresses only those who
      // manage emergency access (an app owner who knew an account name would be one guess closer to it).
      const full = can(a, 'settings:read');
      const sessions = (await activeSessions(a.tenantId))
        .map(sessionView)
        .map((s) => (full ? s : { id: s.id, startedAt: s.startedAt, expiresAt: s.expiresAt }));
      return {
        activeSessions: sessions,
        resealRequired: (await accounts(a.tenantId))
          .map(view)
          .filter((x) => x.resealRequired)
          .map((x) =>
            full
              ? { id: x.id, account: x.account, label: x.label, lastUsedAt: x.lastUsedAt }
              : { id: x.id, lastUsedAt: x.lastUsedAt },
          ),
        currentSessionIsEmergency: !!a.breakGlass,
        emergencyApps: await activeEmergencyApps(
          db,
          a.tenantId,
          can(a, 'apps:write') || a.roles.includes('auditor') ? undefined : a.userId,
        ),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/emergency-access',
      summary: 'Create a break-glass account (credentials are returned once)',
      tag: 'Emergency access',
      body: z.object({ label: safeName(60).optional() }),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      requireManager(a);
      const n = (await accounts(a.tenantId)).length;
      if (n >= MAX_ACCOUNTS)
        throw new AppError('CONFLICT', `At most ${MAX_ACCOUNTS} emergency accounts. Delete or reseal an existing one.`);
      const id = newId('usr');
      const email = `${newAccountId()}@${BREAK_GLASS_DOMAIN}`;
      const c = await credentials(a.tenantId, email);
      const label = body.label?.trim() || `Emergency admin ${n + 1}`;
      await db.tx(async (t) => {
        // Count again under a lock on the organization: two requests at once (a double click) can't both pass the limit.
        await t.query(`SELECT 1 FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, [a.tenantId]);
        const now = await t.one<{ n: number }>(
          `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND deleted_at IS NULL`,
          [a.tenantId],
        );
        if ((now?.n ?? 0) >= MAX_ACCOUNTS)
          throw new AppError(
            'CONFLICT',
            `At most ${MAX_ACCOUNTS} emergency accounts. Delete or reseal an existing one.`,
          );
        await t.query(
          `INSERT INTO users (id, tenant_id, email, display_name, status, password_hash, mfa_secret_enc, mfa_enrolled, kind, break_glass_label, break_glass_sealed_at)
                     VALUES ($1,$2,$3,$4,'active',$5,$6,true,'break_glass',$7,now())`,
          [id, a.tenantId, email, `Emergency: ${label}`, c.stored.hash, c.stored.secretEnc, label],
        );
        for (const r of ['user', 'super_admin'])
          await t.query(
            `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`,
            [a.tenantId, id, r, a.userId],
          );
      });
      await audit.record({
        ...auditBase(req),
        action: 'break_glass.created',
        result: 'success',
        target: { type: 'user', id, label: c.account },
        details: { label },
      });
      return {
        id,
        label,
        organization: c.organization,
        account: c.account,
        password: c.password,
        totpSecret: c.totpSecret,
        otpauthUri: c.otpauthUri,
        sessionMinutes: SESSION_MINUTES,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/emergency-access/:id/reseal',
      summary: 'Reseal a break-glass account: new credentials (returned once); its sessions end',
      tag: 'Emergency access',
    },
    async (req) => {
      const a = requireAuth(req);
      requireManager(a);
      const u = await db.one<{ id: string; email: string; label: string | null }>(
        `SELECT id, email, break_glass_label AS label FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'break_glass' AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw new AppError('NOT_FOUND', 'Emergency account not found.');
      const c = await credentials(a.tenantId, u.email);
      await db.query(
        `UPDATE users SET password_hash = $2, mfa_secret_enc = $3, mfa_last_step = NULL, failed_logins = 0, locked_until = NULL, break_glass_sealed_at = now(), updated_at = now() WHERE id = $1`,
        [u.id, c.stored.hash, c.stored.secretEnc],
      );
      await endSessions(u.id, a.userId, 'emergency_account_resealed');
      await audit.record({
        ...auditBase(req),
        action: 'break_glass.resealed',
        result: 'success',
        target: { type: 'user', id: u.id, label: c.account },
      });
      return {
        id: u.id,
        label: u.label,
        organization: c.organization,
        account: c.account,
        password: c.password,
        totpSecret: c.totpSecret,
        otpauthUri: c.otpauthUri,
        sessionMinutes: SESSION_MINUTES,
      };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/emergency-access/:id',
      summary: 'Delete a break-glass account; its sessions end',
      tag: 'Emergency access',
    },
    async (req) => {
      const a = requireAuth(req);
      requireManager(a);
      const u = await db.one<{ id: string; email: string }>(
        `UPDATE users SET deleted_at = now(), status = 'disabled' WHERE tenant_id = $1 AND id = $2 AND kind = 'break_glass' AND deleted_at IS NULL RETURNING id, email`,
        [a.tenantId, req.params.id],
      );
      if (!u) throw new AppError('NOT_FOUND', 'Emergency account not found.');
      await endSessions(u.id, a.userId, 'emergency_account_deleted');
      await db.query(`DELETE FROM role_assignments WHERE user_id = $1`, [u.id]);
      await audit.record({
        ...auditBase(req),
        action: 'break_glass.deleted',
        result: 'success',
        target: { type: 'user', id: u.id, label: accountOf(u.email) },
      });
      return { ok: true };
    },
  );

  // Any super admin can end an emergency session at once (e.g. it was not a real emergency).
  route(
    app,
    {
      method: 'POST',
      url: '/api/emergency-access/sessions/:id/end',
      summary: 'End an active emergency session now',
      tag: 'Emergency access',
    },
    async (req) => {
      const a = requireAuth(req);
      if (!a.roles.includes('super_admin'))
        throw new AppError('FORBIDDEN', 'Only super admins can end emergency sessions.');
      const s = await db.one<{ id: string; user_id: string }>(
        `UPDATE user_sessions SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND break_glass AND revoked_at IS NULL RETURNING id, user_id`,
        [a.tenantId, req.params.id],
      );
      if (!s) throw new AppError('NOT_FOUND', 'No such active emergency session.');
      await db.query(
        `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'emergency_session_ended' WHERE user_session_id = $1 AND terminated_at IS NULL`,
        [s.id, a.userId],
      );
      await audit.record({
        ...auditBase(req),
        action: 'break_glass.session_ended',
        result: 'success',
        target: { type: 'user', id: s.user_id, label: null },
      });
      return { ok: true };
    },
  );
}
