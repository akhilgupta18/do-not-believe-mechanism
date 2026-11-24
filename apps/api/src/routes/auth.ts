import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import { createHash, randomBytes } from 'node:crypto';
import { hasPermission, ROLE_PERMISSIONS, type AuthStrength, type RoleKey } from '@zt/shared';
import { CSRF_COOKIE, SESSION_COOKIE, sessionCookieOpts, setCsrfCookie, type Req } from '../app.ts';
import type { Db } from '../db/index.ts';
import { decrypt, hashPassword, newId, newToken, sha256, totp, verifyPassword, verifyTotp } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import { auditBase, requireAuth, route } from '../lib/http.ts';
import { defaultTenantId, getSettings } from '../services/tenant.ts';
import { oidcCallback, oidcStart } from '../services/oidc.ts';

const MAX_FAILED = 5;
const LOCK_MINUTES = 15;

export async function createUserSession(db: Db, p: { tenantId: string; userId: string; authStrength: AuthStrength; state: 'active' | 'mfa_pending'; ip: string; ua?: string; ttlMinutes: number }) {
  const token = newToken('zts');
  const id = newId('ses');
  await db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, state, ip, user_agent, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + make_interval(mins => $9))`,
    [id, p.tenantId, p.userId, sha256(token), p.authStrength, p.state, p.ip, (p.ua ?? '').slice(0, 300), p.state === 'mfa_pending' ? 10 : p.ttlMinutes]);
  return { id, token };
}

export default async function authRoutes(app: FastifyInstance) {
  const { db, config, audit, metrics } = app.deps;

  const issue = async (reply: FastifyReply, s: { token: string }, state: 'active' | 'mfa_pending') => {
    reply.setCookie(SESSION_COOKIE, s.token, sessionCookieOpts(config, state === 'mfa_pending' ? 600 : config.sessionTtlMinutes * 60));
    setCsrfCookie(reply, config);
  };

  route(app, { method: 'GET', url: '/api/auth/session', summary: 'Current session, user, permissions and CSRF token', tag: 'Auth' }, async (req, reply) => {
    const csrf = req.cookies[CSRF_COOKIE] ?? setCsrfCookie(reply, config);
    const tenantId = req.auth?.tenantId ?? await defaultTenantId(db);
    const tenant = tenantId ? await db.one<{ id: string; name: string; slug: string }>('SELECT id, name, slug FROM tenants WHERE id = $1', [tenantId]) : undefined;
    const a = req.auth;
    const perms = a ? [...new Set(a.roles.flatMap((r) => ROLE_PERMISSIONS[r as RoleKey] ?? []))] : [];
    return {
      csrfToken: csrf,
      demoMode: config.demoMode,
      tenant: tenant ?? null,
      user: a ? { id: a.userId, email: a.email, displayName: a.displayName, roles: a.roles, permissions: perms, authStrength: a.authStrength, sessionStartedAt: a.sessionCreatedAt } : null,
      mfaPending: a?.state === 'mfa_pending',
      isAdmin: a ? ['users:read', 'audit:read', 'apps:read'].some((p) => hasPermission(a.roles, p)) : false,
    };
  });

  route(app, { method: 'GET', url: '/api/auth/providers', summary: 'Sign-in options for the login page', tag: 'Auth', auth: 'none' }, async () => {
    const tenantId = await defaultTenantId(db);
    if (!tenantId) return { local: true, providers: [] };
    const settings = await getSettings(db, tenantId);
    const rows = await db.query<{ id: string; name: string; kind: string }>(
      `SELECT id, name, kind FROM identity_providers WHERE tenant_id = $1 AND enabled AND kind = 'oidc' AND deleted_at IS NULL ORDER BY name`, [tenantId]);
    return { local: settings.localLoginEnabled, providers: rows.map((r) => ({ ...r, startUrl: `/api/auth/oidc/${r.id}/start` })) };
  });

  // Login is additionally rate-limited per IP (stricter than the global limit).
  {
    route(app, {
      method: 'POST', url: '/api/auth/login', summary: 'Sign in with the local identity provider', tag: 'Auth', auth: 'none',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
      body: z.object({ email: z.string().email().max(254), password: z.string().min(1).max(256) }),
    }, async (req, reply, { body }) => {
      const tenantId = await defaultTenantId(db);
      if (!tenantId) throw new AppError('INVALID_CREDENTIALS', 'Email or password is incorrect.');
      const settings = await getSettings(db, tenantId);
      const u = await db.one<{ id: string; email: string; status: string; password_hash: string | null; mfa_enrolled: boolean; failed_logins: number; locked_until: Date | null }>(
        `SELECT id, email, status, password_hash, mfa_enrolled, failed_logins, locked_until FROM users
          WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL`, [tenantId, body.email]);
      const fail = async (reason: string, msg = 'Email or password is incorrect.') => {
        metrics.failedLogins.inc({ reason });
        await audit.record({ ...auditBase(req), tenantId, actor: { type: 'user', id: u?.id ?? null, label: body.email }, action: 'auth.login', result: 'failure', reason, target: { type: 'user', id: u?.id ?? null, label: body.email } });
        throw new AppError('INVALID_CREDENTIALS', msg);
      };
      if (!settings.localLoginEnabled) await fail('local_login_disabled', 'Password sign-in is disabled. Use your organization\'s single sign-on.');
      const ok = await verifyPassword(body.password, u?.password_hash);
      if (!u) return fail('unknown_user');
      if (u.locked_until && new Date(u.locked_until) > new Date()) return fail('locked', 'Too many failed attempts. Your account is temporarily locked; try again in 15 minutes.');
      if (u.status !== 'active') return fail('user_not_active');
      if (!ok) {
        const n = u.failed_logins + 1;
        await db.query(`UPDATE users SET failed_logins = $2::int, locked_until = CASE WHEN $2::int >= $3::int THEN now() + make_interval(mins => $4::int) ELSE locked_until END WHERE id = $1`, [u.id, n, MAX_FAILED, LOCK_MINUTES]);
        if (n === MAX_FAILED) {
          await db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ($1,$2,$3,'failed_logins','medium',$4,'platform')`,
            [newId('risk'), tenantId, u.id, `${MAX_FAILED} consecutive failed sign-in attempts; account locked for ${LOCK_MINUTES} minutes.`]);
        }
        return fail('bad_password');
      }
      await db.query('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1', [u.id]);
      const state = u.mfa_enrolled ? 'mfa_pending' : 'active';
      const s = await createUserSession(db, { tenantId, userId: u.id, authStrength: 'password', state, ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
      await issue(reply, s, state);
      if (state === 'active') {
        await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [u.id]);
        metrics.logins.inc({ method: 'password' });
        await audit.record({ ...auditBase(req), tenantId, actor: { type: 'user', id: u.id, label: u.email }, action: 'auth.login', result: 'success', target: { type: 'user', id: u.id, label: u.email }, details: { method: 'password', authStrength: 'password' } });
      } else {
        await audit.record({ ...auditBase(req), tenantId, actor: { type: 'user', id: u.id, label: u.email }, action: 'auth.mfa_challenge', result: 'info', target: { type: 'user', id: u.id, label: u.email }, reason: 'Password verified; TOTP challenge issued' });
      }
      return { mfaRequired: state === 'mfa_pending' };
    });
  }

  route(app, {
    method: 'POST', url: '/api/auth/mfa', summary: 'Complete the MFA challenge (TOTP)', tag: 'Auth',
    body: z.object({ code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit code from your authenticator app') }),
  }, async (req, reply, { body }) => {
    const a = req.auth;
    if (!a) throw new AppError('UNAUTHENTICATED', 'Your sign-in expired. Please start again.');
    const u = await db.one<{ id: string; email: string; mfa_secret_enc: string | null }>('SELECT id, email, mfa_secret_enc FROM users WHERE id = $1', [a.userId]);
    const secret = u?.mfa_secret_enc ? decrypt(u.mfa_secret_enc, config.encryptionKey) : null;
    if (!secret || !verifyTotp(secret, body.code)) {
      metrics.failedLogins.inc({ reason: 'bad_mfa' });
      await audit.record({ ...auditBase(req), action: 'auth.mfa_challenge', result: 'failure', reason: 'Invalid TOTP code', target: { type: 'user', id: a.userId, label: a.email } });
      throw new AppError('INVALID_CREDENTIALS', 'That code is not valid. Codes change every 30 seconds — try the current one.');
    }
    // Rotate the session token on privilege change (session fixation defence).
    await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
    const s = await createUserSession(db, { tenantId: a.tenantId, userId: a.userId, authStrength: 'mfa', state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
    await issue(reply, s, 'active');
    await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [a.userId]);
    metrics.logins.inc({ method: 'password+totp' });
    await audit.record({ ...auditBase(req), action: 'auth.mfa_challenge', result: 'success', target: { type: 'user', id: a.userId, label: a.email } });
    await audit.record({ ...auditBase(req), action: 'auth.login', result: 'success', target: { type: 'user', id: a.userId, label: a.email }, details: { method: 'password+totp', authStrength: 'mfa' } });
    return { ok: true };
  });

  route(app, {
    method: 'POST', url: '/api/auth/step-up', summary: 'Step up to phishing-resistant authentication (DEMO STUB: simulated security key)', tag: 'Auth',
    body: z.object({ method: z.literal('security_key') }),
  }, async (req, reply) => {
    const a = requireAuth(req);
    if (!config.demoMode) throw new AppError('FORBIDDEN', 'Security-key step-up requires WebAuthn, which is not configured. Use your identity provider\'s phishing-resistant MFA.');
    if (a.authStrength !== 'mfa' && a.authStrength !== 'phishing_resistant') throw new AppError('MFA_REQUIRED', 'Complete MFA before stepping up.');
    await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
    const s = await createUserSession(db, { tenantId: a.tenantId, userId: a.userId, authStrength: 'phishing_resistant', state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
    await issue(reply, s, 'active');
    await audit.record({ ...auditBase(req), action: 'auth.step_up', result: 'success', target: { type: 'user', id: a.userId, label: a.email }, details: { method: 'security_key (simulated)' } });
    return { ok: true, authStrength: 'phishing_resistant' };
  });

  route(app, { method: 'POST', url: '/api/auth/logout', summary: 'Sign out and revoke the session', tag: 'Auth' }, async (req, reply) => {
    if (req.auth) {
      await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [req.auth.sessionId]);
      await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'logout' WHERE user_session_id = $1 AND terminated_at IS NULL`, [req.auth.sessionId, req.auth.userId]);
      await audit.record({ ...auditBase(req), action: 'auth.logout', result: 'success', target: { type: 'user', id: req.auth.userId, label: req.auth.email } });
    }
    reply.clearCookie(SESSION_COOKIE, { path: '/' });
    return { ok: true };
  });

  route(app, {
    method: 'POST', url: '/api/auth/accept-invite', summary: 'Accept an invitation and set a password (local IdP)', tag: 'Auth', auth: 'none',
    body: z.object({ token: z.string().min(20).max(200), password: z.string().min(12, 'Use at least 12 characters').max(256), displayName: z.string().min(1).max(120).optional() }),
  }, async (req, reply, { body }) => {
    const u = await db.one<{ id: string; tenant_id: string; email: string }>(
      `SELECT id, tenant_id, email FROM users WHERE invite_token_hash = $1 AND invite_expires_at > now() AND status = 'invited' AND deleted_at IS NULL`, [sha256(body.token)]);
    if (!u) throw new AppError('NOT_FOUND', 'This invitation link is invalid or has expired. Ask your administrator for a new one.');
    if (body.password.toLowerCase().includes(u.email.split('@')[0]!.toLowerCase())) {
      throw new AppError('VALIDATION_FAILED', 'Your password must not contain your email name.', { fields: [{ path: 'password', message: 'Must not contain your email name' }] });
    }
    await db.query(`UPDATE users SET password_hash = $2, status = 'active', invite_token_hash = NULL, invite_expires_at = NULL, display_name = COALESCE($3, display_name), updated_at = now() WHERE id = $1`,
      [u.id, await hashPassword(body.password), body.displayName ?? null]);
    await audit.record({ tenantId: u.tenant_id, actor: { type: 'user', id: u.id, label: u.email }, action: 'user.invite_accepted', result: 'success', sourceIp: req.clientIp, requestId: req.id, target: { type: 'user', id: u.id, label: u.email } });
    const s = await createUserSession(db, { tenantId: u.tenant_id, userId: u.id, authStrength: 'password', state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
    await issue(reply, s, 'active');
    return { ok: true };
  });

  // ---- OIDC (authorization code + PKCE) -------------------------------------------------------
  route(app, { method: 'GET', url: '/api/auth/oidc/:id/start', summary: 'Begin OIDC sign-in (redirects to the IdP)', tag: 'Auth', auth: 'none' }, async (req, reply) => {
    const url = await oidcStart(app.deps, req as Req, reply, req.params.id!);
    return reply.redirect(url);
  });
  route(app, { method: 'GET', url: '/api/auth/oidc/callback', summary: 'OIDC redirect URI', tag: 'Auth', auth: 'none' }, async (req, reply) => {
    const result = await oidcCallback(app.deps, req as Req, reply);
    if (result.token) {
      reply.setCookie(SESSION_COOKIE, result.token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
      setCsrfCookie(reply, config);
    }
    return reply.redirect(result.redirect);
  });

  // ---- Demo helpers (never registered in production) -------------------------------------------
  if (config.demoMode) {
    route(app, {
      method: 'GET', url: '/api/dev/mfa-code', summary: 'DEMO ONLY: current TOTP code for a demo user', tag: 'Demo', auth: 'none',
      query: z.object({ email: z.string().email() }),
    }, async (_req, _reply, { query }) => {
      const u = await db.one<{ mfa_secret_enc: string | null }>(`SELECT mfa_secret_enc FROM users WHERE lower(email) = lower($1) AND email LIKE '%@demo.zt.local'`, [query.email]);
      if (!u?.mfa_secret_enc) throw new AppError('NOT_FOUND', 'Only seeded *@demo.zt.local users expose demo MFA codes.');
      return { code: totp(decrypt(u.mfa_secret_enc, config.encryptionKey)), note: 'Demo-only helper. Disabled when ZT_DEMO_MODE=false or NODE_ENV=production.' };
    });
  }
}

export const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};
