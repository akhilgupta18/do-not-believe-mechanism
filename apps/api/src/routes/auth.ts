import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { createHash, randomBytes } from 'node:crypto';
import { hasPermission, ROLE_PERMISSIONS, type AuthStrength, type RoleKey } from '@dnb/shared';
import { appOrigin } from '../config.ts';
import { browserCookie, CSRF_COOKIE, SESSION_COOKIE, sessionCookieOpts, setCsrfCookie, type Req, clearOpts } from '../app.ts';
import type { Db } from '../db/index.ts';
import { hashPassword, newId, newToken, sha256, totp, verifyPassword, verifyTotp } from '../lib/crypto.ts';
import { passwordGate } from '../lib/passwordGate.ts';
import { rateKey } from '../lib/ssrf.ts';
import { BROWSER_DAYS, browserFailed, knownBrowser, rememberBrowser } from '../services/signInBrowsers.ts';
import { AppError } from '../lib/errors.ts';
import { auditBase, requireAuth, route, safeName, denyInEmergencySession } from '../lib/http.ts';
import { getSettings, resolveLoginTenant } from '../services/tenant.ts';
import { oidcCallback, oidcStart } from '../services/oidc.ts';
import { toConsole } from './saml.ts';

const MAX_FAILED = 5;
const LOCK_MINUTES = 15;
const MAX_MFA_FAILURES = 5;
const MAX_ACCOUNT_MFA_FAILURES = 10;

export async function createUserSession(db: Db, p: { tenantId: string; userId: string; authStrength: AuthStrength; state: 'active' | 'mfa_pending'; ip: string; ua?: string; ttlMinutes: number; breakGlass?: boolean }) {
  const token = newToken('dnbs');
  const id = newId('ses');
  await db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, state, ip, user_agent, expires_at, break_glass)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + make_interval(mins => $9), $10)`,
    [id, p.tenantId, p.userId, sha256(token), p.authStrength, p.state, p.ip, (p.ua ?? '').slice(0, 300), p.state === 'mfa_pending' ? 10 : p.ttlMinutes, p.breakGlass ?? false]);
  return { id, token };
}

export default async function authRoutes(app: FastifyInstance) {
  const { db, config, audit, metrics } = app.deps;

  const issue = async (reply: FastifyReply, s: { token: string }, state: 'active' | 'mfa_pending') => {
    reply.setCookie(SESSION_COOKIE, s.token, sessionCookieOpts(config, state === 'mfa_pending' ? 600 : config.sessionTtlMinutes * 60));
    setCsrfCookie(reply, config);
  };

  const BROWSER = browserCookie(config);
  const remember = async (req: FastifyRequest, reply: FastifyReply, u: { tenantId: string; userId: string }) => {
    const token = await rememberBrowser(db, req.cookies[BROWSER], u);
    reply.setCookie(BROWSER, token, sessionCookieOpts(config, BROWSER_DAYS * 86_400));   // never `return reply`: awaiting a reply waits for the response
  };

  route(app, { method: 'GET', url: '/api/auth/session', summary: 'Current session, user, permissions and CSRF token', tag: 'Auth', auth: 'none', query: z.object({ org: z.string().max(40).optional() }) }, async (req, reply, { query }) => {
    // Naming organizations here is the same discovery as /api/auth/providers: same per-IP budget.
    if (query.org && !req.auth && !app.deps.limiter.take(`disc:${rateKey(req.clientIp)}`, config.signInIpPerMinute)) throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
    const csrf = req.cookies[CSRF_COOKIE] ?? setCsrfCookie(reply, config);
    const tenant = req.auth
      ? await db.one<{ id: string; name: string; slug: string }>('SELECT id, name, slug FROM tenants WHERE id = $1', [req.auth.tenantId])
      : await resolveLoginTenant(db, { slug: query.org }).then((t) => (t ? { id: t.id, name: t.name, slug: t.slug } : undefined));
    const a = req.auth;
    // Before MFA is completed, a session (only the password is proven) learns nothing about the account's
    // privileges: no roles, permissions or admin flag.
    const full = !!a && a.state === 'active';
    const perms = full ? [...new Set(a.roles.flatMap((r) => ROLE_PERMISSIONS[r as RoleKey] ?? []))] : [];
    return {
      csrfToken: csrf,
      demoMode: config.demoMode,
      appUrlTemplate: `${appOrigin(config, '{alias}')}/`,
      tenant: tenant ?? null,
      user: a ? { id: a.userId, email: a.email, displayName: full ? a.displayName : a.email, roles: full ? a.roles : [], permissions: perms, authStrength: a.authStrength, sessionStartedAt: a.sessionCreatedAt, breakGlass: !!a.breakGlass } : null,
      mfaPending: a?.state === 'mfa_pending',
      isAdmin: full ? ['users:read', 'audit:read', 'apps:read'].some((p) => hasPermission(a.roles, p)) : false,
    };
  });

  // Sign-in discovery: by organization (?org=slug) or by the email's verified domain. When neither
  // identifies a tenant (multi-tenant deployment), the page asks for the organization.
  route(app, {
    method: 'GET', url: '/api/auth/providers', summary: 'Sign-in options for the login page (by organization or email domain)', tag: 'Auth', auth: 'none',
    // Discovery reveals which organization owns an email domain: slow down bulk enumeration.
    rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
    query: z.object({ org: z.string().max(40).optional(), email: z.string().max(254).optional() }),
  }, async (req, _r, { query }) => {
    const t = await resolveLoginTenant(db, { slug: query.org, email: query.email });
    // Enumeration (which organization owns which domain or slug) is mostly MISSES; an office signing in
    // through one NAT address looks up the same, existing organization (hits). So misses get a tight
    // per-IP budget and hits only the office-sized per-route limit.
    if (!t && (query.org || query.email) && !app.deps.limiter.take(`disc-miss:${rateKey(req.clientIp)}`, config.signInDiscoveryMissesPerMinute)) {
      throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
    }
    if (!t) return { local: false, providers: [], organizationRequired: true, ...(query.org ? { organizationNotFound: true } : {}) };
    if (t.status !== 'active') return { local: false, providers: [], organization: { name: t.name, slug: t.slug }, suspended: true };
    const tenantId = t.id;
    const settings = await getSettings(db, tenantId);
    const rows = await db.query<{ id: string; name: string; kind: string }>(
      `SELECT id, name, kind FROM identity_providers WHERE tenant_id = $1 AND enabled AND kind IN ('oidc', 'saml') AND deleted_at IS NULL ORDER BY name`, [tenantId]);
    return { local: settings.localLoginEnabled, organization: { name: t.name, slug: t.slug }, providers: rows.map((r) => ({ ...r, startUrl: `/api/auth/${r.kind}/${r.id}/start` })) };
  });

  // Login is additionally rate-limited per IP (stricter than the global limit).
  {
    route(app, {
      method: 'POST', url: '/api/auth/login', summary: 'Sign in with the local identity provider', tag: 'Auth', auth: 'none',
      // Per source IP: generous (a whole office or VPN signs in through one address at 9 am). The
      // brute-force budget is per (IP, account), below; account lockout still applies on top.
      rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
      body: z.object({ email: z.string().email().max(254), password: z.string().min(1).max(256), organization: z.string().max(40).optional() }),
    }, async (req, reply, { body }) => {
      if (!req.cookies[BROWSER]) passwordGate.refuseIfFull();
      if (!app.deps.limiter.take(`login:${rateKey(req.clientIp)}:${sha256(body.email.toLowerCase())}`, config.signInAccountPerMinute)) {
        throw new AppError('RATE_LIMITED', 'Too many sign-in attempts for this account. Wait a minute and try again.');
      }
      const tenant = await resolveLoginTenant(db, { slug: body.organization, email: body.email });
      if (!tenant) {
        // Same answer for "unknown organization" and "unclaimed domain": no tenant enumeration beyond slugs.
        throw new AppError('ORGANIZATION_REQUIRED', body.organization ? 'We could not find that organization. Check the sign-in link from your IT team.' : 'Enter your organization to continue.', { fields: [{ path: 'organization', message: 'Required' }] });
      }
      if (tenant.status !== 'active') throw new AppError('TENANT_SUSPENDED', 'Your organization\'s access to this service is suspended. Contact your IT team.');
      const tenantId = tenant.id;
      const settings = await getSettings(db, tenantId);
      // Emergency (break-glass) accounts never sign in here: only through /api/auth/emergency, which raises the alarms.
      const u = await db.one<{ id: string; email: string; status: string; password_hash: string | null; mfa_enrolled: boolean; failed_logins: number; locked_until: Date | null; mfa_locked_until: Date | null }>(
        `SELECT id, email, status, password_hash, mfa_enrolled, failed_logins, locked_until, mfa_locked_until FROM users
          WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL AND kind = 'person'`, [tenantId, body.email]);
      const fail = async (reason: string, msg = 'Email or password is incorrect. After several failed attempts, password sign-in pauses for 15 minutes (passkeys keep working).') => {
        metrics.failedLogins.inc({ reason });
        await audit.record({ ...auditBase(req), tenantId, actor: { type: 'user', id: u?.id ?? null, label: body.email }, action: 'auth.login', result: 'failure', reason, target: { type: 'user', id: u?.id ?? null, label: body.email } });
        throw new AppError('INVALID_CREDENTIALS', msg);
      };
      if (!settings.localLoginEnabled) await fail('local_login_disabled', 'Password sign-in is disabled. Use your organization\'s single sign-on.');
      const browser = u ? await knownBrowser(db, req.cookies[BROWSER], u.id) : undefined;
      const ok = await passwordGate.run(!!browser, () => verifyPassword(body.password, u?.password_hash));
      if (!u) return fail('unknown_user');
      // Same answer as a wrong password: a distinct "locked" message would reveal which accounts exist.
      // Wrong guesses elsewhere don't lock a browser this person has used before (it has its own count). Wrong codes after the
      // right password lock every browser: then someone else knows the password.
      const until = browser ? u.mfa_locked_until : u.locked_until;
      if (browser?.locked || (until && new Date(until) > new Date())) return fail('locked');
      if (u.status !== 'active') return fail('user_not_active');
      if (!ok && browser) { await browserFailed(db, browser.hash, u.id, MAX_FAILED, LOCK_MINUTES); return fail('bad_password'); }
      if (!ok) {
        // A lock that has expired starts a fresh count (otherwise one typo re-locks the account).
        // ONE atomic statement: concurrent wrong guesses can't all read the same count and stay under the limit.
        const r = await db.one<{ n: number }>(`UPDATE users SET
            failed_logins = CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_logins + 1 END,
            locked_until = CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_logins + 1 END) >= $2::int
                                THEN COALESCE(CASE WHEN locked_until > now() THEN locked_until END, now() + make_interval(mins => $3::int)) ELSE NULL END
          WHERE id = $1 RETURNING failed_logins AS n`, [u.id, MAX_FAILED, LOCK_MINUTES]);
        const n = r?.n ?? 0;
        if (n === MAX_FAILED) {
          // At most one open signal: anyone can type wrong passwords, and adding one per lockout would raise the
          // victim's risk score until every app is blocked for them.
          await db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source)
                          SELECT $1,$2,$3,'failed_logins','medium',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE tenant_id = $2 AND user_id = $3 AND kind = 'failed_logins' AND status = 'open')`,
            [newId('risk'), tenantId, u.id, `${MAX_FAILED} consecutive failed sign-in attempts; account locked for ${LOCK_MINUTES} minutes.`]);
          await audit.record({ ...auditBase(req), tenantId, actor: { type: 'system', label: 'sign-in protection' }, action: 'user.locked', result: 'failure', reason: `${MAX_FAILED} wrong passwords in a row; password sign-in is paused for ${LOCK_MINUTES} minutes.`, target: { type: 'user', id: u.id, label: u.email } });
        }
        return fail('bad_password');
      }
      // From a known browser the strangers' count stays: otherwise each sign-in would give them five more guesses.
      if (!browser) await db.query('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1', [u.id]);
      const state = u.mfa_enrolled ? 'mfa_pending' : 'active';
      const s = await createUserSession(db, { tenantId, userId: u.id, authStrength: 'password', state, ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
      await issue(reply, s, state);
      if (state === 'active') {
        await remember(req, reply, { tenantId, userId: u.id });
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
    // Per half-signed-in session (not per IP); the account-wide failure counter bounds guessing.
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute', keyGenerator: (req) => `mfa:${sha256(req.cookies?.[SESSION_COOKIE] ?? rateKey(req.ip))}` },
    body: z.object({ code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit code from your authenticator app') }),
  }, async (req, reply, { body }) => {
    const a = req.auth;
    if (!a || a.state !== 'mfa_pending') throw new AppError('UNAUTHENTICATED', 'Your sign-in expired. Please start again.');
    const u = await db.one<{ id: string; email: string; mfa_secret_enc: string | null; mfa_last_step: string | null; locked: boolean; mfa_locked: boolean }>('SELECT id, email, mfa_secret_enc, mfa_last_step, COALESCE(locked_until > now(), false) AS locked, COALESCE(mfa_locked_until > now(), false) AS mfa_locked FROM users WHERE id = $1', [a.userId]);
    if (u?.mfa_locked || (u?.locked && !await knownBrowser(db, req.cookies[BROWSER], a.userId))) {
      // A locked account can't finish sign-ins started before the lock (pending sessions opened in advance).
      await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
      reply.clearCookie(SESSION_COOKIE, clearOpts(config));
      throw new AppError('UNAUTHENTICATED', 'Too many incorrect codes. Your account is temporarily locked; contact IT if this was not you.');
    }
    const secret = u?.mfa_secret_enc ? await app.deps.keys.decrypt(a.tenantId, 'user.mfa_secret', u.mfa_secret_enc) : null;
    const step = secret ? verifyTotp(secret, body.code) : null;
    // Each code is single-use. Claim the step atomically (compare-and-set) so two concurrent requests
    // with the same code cannot both succeed.
    const claimed = step === null ? [] : await db.query(`UPDATE users SET mfa_last_step = $2 WHERE id = $1 AND (mfa_last_step IS NULL OR mfa_last_step < $2) RETURNING id`, [a.userId, step]);
    const replay = step !== null && claimed.length === 0;
    if (step === null || replay) {
      metrics.failedLogins.inc({ reason: replay ? 'mfa_replay' : 'bad_mfa' });
      const r = await db.one<{ mfa_failures: number }>(`UPDATE user_sessions SET mfa_failures = mfa_failures + 1 WHERE id = $1 RETURNING mfa_failures`, [a.sessionId]);
      // Per-ACCOUNT counter: a fresh password login does not reset the budget for guessing codes.
      const acct = await db.one<{ mfa_failures: number }>(`UPDATE users SET mfa_failures = mfa_failures + 1 WHERE id = $1 RETURNING mfa_failures`, [a.userId]);
      const accountLocked = (acct?.mfa_failures ?? 0) >= MAX_ACCOUNT_MFA_FAILURES;
      const exhausted = accountLocked || (r?.mfa_failures ?? MAX_MFA_FAILURES) >= MAX_MFA_FAILURES;
      if (exhausted) {
        await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
        reply.clearCookie(SESSION_COOKIE, clearOpts(config));
      }
      if (accountLocked) {
        await db.query(`UPDATE users SET locked_until = now() + make_interval(mins => $2::int), mfa_locked_until = now() + make_interval(mins => $2::int), mfa_failures = 0 WHERE id = $1`, [a.userId, LOCK_MINUTES]);
        // End EVERY half-finished sign-in of this account, not just this one.
        await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND state = 'mfa_pending' AND revoked_at IS NULL`, [a.userId]);
        await db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ($1,$2,$3,'mfa_bruteforce','high',$4,'platform')`,
          [newId('risk'), a.tenantId, a.userId, `${MAX_ACCOUNT_MFA_FAILURES} incorrect MFA codes across sign-ins: the password is likely known to someone else. Account locked for ${LOCK_MINUTES} minutes.`]);
      }
      if (accountLocked) await audit.record({ ...auditBase(req), actor: { type: 'system', label: 'sign-in protection' }, action: 'user.locked', result: 'failure', reason: `${MAX_ACCOUNT_MFA_FAILURES} wrong authenticator codes after the correct password: someone else probably knows the password. Locked for ${LOCK_MINUTES} minutes.`, target: { type: 'user', id: a.userId, label: a.email } });
      await audit.record({ ...auditBase(req), action: 'auth.mfa_challenge', result: 'failure', reason: replay ? 'TOTP code reuse' : accountLocked ? 'Too many MFA failures for this account; account locked' : exhausted ? `Invalid TOTP code; ${MAX_MFA_FAILURES} failures, sign-in cancelled` : 'Invalid TOTP code', target: { type: 'user', id: a.userId, label: a.email } });
      if (accountLocked) throw new AppError('UNAUTHENTICATED', 'Too many incorrect codes. Your account is temporarily locked; contact IT if this was not you.');
      if (exhausted) throw new AppError('UNAUTHENTICATED', 'Too many incorrect codes. Please sign in again.');
      throw new AppError('INVALID_CREDENTIALS', replay ? 'That code was already used. Wait for the next code.' : 'That code is not valid. Codes change every 30 seconds — try the current one.');
    }
    await db.query('UPDATE users SET mfa_failures = 0 WHERE id = $1', [a.userId]);
    // Rotate the session token on privilege change (session fixation defence).
    await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
    const s = await createUserSession(db, { tenantId: a.tenantId, userId: a.userId, authStrength: 'mfa', state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
    await issue(reply, s, 'active');
    await remember(req, reply, { tenantId: a.tenantId, userId: a.userId });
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
    const a = requireAuth(req); denyInEmergencySession(a, 'step up authentication');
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
    reply.clearCookie(SESSION_COOKIE, clearOpts(config));
    return { ok: true };
  });

  route(app, {
    method: 'POST', url: '/api/auth/accept-invite', summary: 'Accept an invitation and set a password (local IdP)', tag: 'Auth', auth: 'none',
    body: z.object({ token: z.string().min(20).max(200), password: z.string().min(12, 'Use at least 12 characters').max(256), displayName: safeName(120).optional() }),
  }, async (req, reply, { body }) => {
    const u = await db.one<{ id: string; tenant_id: string; email: string }>(
      `SELECT id, tenant_id, email FROM users WHERE invite_token_hash = $1 AND invite_expires_at > now() AND status = 'invited' AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [sha256(body.token)]);
    if (!u) throw new AppError('NOT_FOUND', 'This invitation link is invalid or has expired. Ask your administrator for a new one.');
    const localPart = u.email.split('@')[0]!.toLowerCase();
    if (localPart.length >= 3 && body.password.toLowerCase().includes(localPart)) { // "j@…" must not rule out every j
      throw new AppError('VALIDATION_FAILED', 'Your password must not contain your email name.', { fields: [{ path: 'password', message: 'Must not contain your email name' }] });
    }
    // Consume the invitation atomically: of two concurrent submits only one sets the password and signs in.
    const done = await db.query(`UPDATE users SET password_hash = $2, status = 'active', invite_token_hash = NULL, invite_expires_at = NULL, display_name = COALESCE($3, display_name), updated_at = now()
                                  WHERE id = $1 AND invite_token_hash = $4 AND status = 'invited' RETURNING id`,
      [u.id, await passwordGate.run(true, () => hashPassword(body.password)), body.displayName ?? null, sha256(body.token)]);
    if (done.length === 0) throw new AppError('NOT_FOUND', 'This invitation link is invalid or has expired. Ask your administrator for a new one.');
    await audit.record({ tenantId: u.tenant_id, actor: { type: 'user', id: u.id, label: u.email }, action: 'user.invite_accepted', result: 'success', sourceIp: req.clientIp, requestId: req.id, target: { type: 'user', id: u.id, label: u.email } });
    // SSO-only organization: the account is activated, but people sign in through the IdP. Super admins
    // still get a session here: an operator-issued invitation is the documented break-glass recovery.
    if (!(await getSettings(db, u.tenant_id)).localLoginEnabled) {
      const isSuper = await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [u.id]);
      if (!isSuper) return { ok: true, ssoRequired: true };
    }
    const s = await createUserSession(db, { tenantId: u.tenant_id, userId: u.id, authStrength: 'password', state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: config.sessionTtlMinutes });
    // The invitation link proved who this is: let this session enroll its first second factor for a while
    // (threat model R16: later, a password alone is not enough to enroll one).
    await db.query(`UPDATE user_sessions SET mfa_setup_until = now() + interval '30 minutes' WHERE id = $1`, [s.id]);
    await issue(reply, s, 'active');
    await remember(req, reply, { tenantId: u.tenant_id, userId: u.id });
    return { ok: true, mfaSetupMinutes: 30 };
  });

  // ---- OIDC (authorization code + PKCE) -------------------------------------------------------
  route(app, { method: 'GET', url: '/api/auth/oidc/:id/start', summary: 'Begin OIDC sign-in (redirects to the IdP)', tag: 'Auth', auth: 'none' }, async (req, reply) => {
    const url = await oidcStart(app.deps, req as Req, reply, req.params.id!);
    return reply.redirect(toConsole(config.webOrigin, url));
  });
  route(app, { method: 'GET', url: '/api/auth/oidc/callback', summary: 'OIDC redirect URI', tag: 'Auth', auth: 'none' }, async (req, reply) => {
    const result = await oidcCallback(app.deps, req as Req, reply);
    if (result.token) {
      reply.setCookie(SESSION_COOKIE, result.token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
      setCsrfCookie(reply, config);
    }
    return reply.redirect(toConsole(config.webOrigin, result.redirect));
  });

  // ---- Demo helpers (never registered in production) -------------------------------------------
  if (config.demoMode) {
    route(app, {
      method: 'GET', url: '/api/dev/mfa-code', summary: 'DEMO ONLY: current TOTP code for a demo user', tag: 'Demo', auth: 'none',
      query: z.object({ email: z.string().email() }),
    }, async (_req, _reply, { query }) => {
      const u = await db.one<{ tenant_id: string; mfa_secret_enc: string | null; mfa_last_step: string | null }>(`SELECT tenant_id, mfa_secret_enc, mfa_last_step FROM users WHERE lower(email) = lower($1) AND email LIKE '%@demo.dnb.local'`, [query.email]);
      if (!u?.mfa_secret_enc) throw new AppError('NOT_FOUND', 'Only seeded *@demo.dnb.local users expose demo MFA codes.');
      // Codes are single-use; hand out the next unused step inside the accepted ±1 window.
      const now = Math.floor(Date.now() / 30_000);
      const step = Math.max(now, u.mfa_last_step != null ? Number(u.mfa_last_step) + 1 : now);
      if (step > now + 1) throw new AppError('RATE_LIMITED', 'The demo codes for this moment are used up. Wait about 30 seconds and try again.');
      return { code: totp(await app.deps.keys.decrypt(u.tenant_id, 'user.mfa_secret', u.mfa_secret_enc), step * 30_000), note: 'Demo-only helper. Disabled when DNB_DEMO_MODE=false or NODE_ENV=production.' };
    });
  }
}

export const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};
