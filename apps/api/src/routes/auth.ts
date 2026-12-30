import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { createHash, randomBytes } from 'node:crypto';
import { hasPermission, ROLE_PERMISSIONS, type AuthStrength, type RoleKey } from '@dnb/shared';
import { appOrigin } from '../config.ts';
import {
  browserCookie,
  CSRF_COOKIE,
  SESSION_COOKIE,
  sessionCookieOpts,
  setCsrfCookie,
  type Req,
  clearOpts,
} from '../app.ts';
import type { Db } from '../db/index.ts';
import { hashPassword, newId, newToken, sha256, totp, verifyPassword, verifyTotp } from '../lib/crypto.ts';
import { passwordGate } from '../lib/passwordGate.ts';
import { rateKey } from '../lib/ssrf.ts';
import { noteSignIn } from '../services/unusual.ts';
import { browserFailed, forgetBrowsers, knownBrowser } from '../services/signInBrowsers.ts';
import { sendResetNotice, startCooloff } from '../services/identityChecks.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { assertPasswordRules } from '../lib/passwordRules.ts';
import { AppError } from '../lib/errors.ts';
import { auditBase, requireAuth, route, safeName, denyInEmergencySession } from '../lib/http.ts';
import { getSettings, resolveLoginTenant } from '../services/tenant.ts';
import { oidcCallback, oidcStart } from '../services/oidc.ts';
import { ssoStartTarget, toConsole } from './saml.ts';

const MAX_FAILED = 5;
const LOCK_MINUTES = 15;
const MAX_MFA_FAILURES = 5;
const MAX_ACCOUNT_MFA_FAILURES = 10;

/**
 * A step-up (the same person, a stronger sign-in) replaces the console session. Their running app sessions and tunnels
 * belong to the person, not to the old session's cookie: they move to the new one instead of being cut off.
 */
export async function carryAccessSessions(
  db: Pick<Db, 'query'>,
  fromSessionId: string,
  toSessionId: string,
): Promise<void> {
  await db.query(
    `UPDATE access_sessions SET user_session_id = $2 WHERE user_session_id = $1 AND terminated_at IS NULL`,
    [fromSessionId, toSessionId],
  );
}

/**
 * A new sign-in in this browser ends the one it had: otherwise a copy of the old cookie (malware, a shared computer) stays
 * valid, and signing out later ends only the new one.
 */
export async function endPreviousSession(db: Pick<Db, 'query'>, req: FastifyRequest, noted?: string): Promise<void> {
  const old = req.auth?.sessionId ?? noted;
  if (!old) return;
  await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, [old]);
  await db.query(
    `UPDATE access_sessions SET terminated_at = now(), termination_reason = 'signed in again' WHERE user_session_id = $1 AND terminated_at IS NULL`,
    [old],
  );
}

/** Length only; what else is refused: lib/passwordRules.ts. */
export const PASSWORD = z.string().min(12, 'Use at least 12 characters').max(256);

export async function createUserSession(
  db: Pick<Db, 'query'>,
  p: {
    tenantId: string;
    userId: string;
    authStrength: AuthStrength;
    state: 'active' | 'mfa_pending';
    ip: string;
    ua?: string;
    ttlMinutes: number;
    breakGlass?: boolean;
    /** Began with the DNB password (also when a second factor followed): only such a sign-in may recover lost factors. */
    byPassword?: boolean;
    mfaVouched?: boolean;
    /** When the person actually signed in, if earlier than now: a provider that answered from its own older session
     *  (silent single sign-on). "A recent sign-in" for sensitive changes counts from here, not from this session. */
    authenticatedAt?: Date;
  },
) {
  const token = newToken('dnbs');
  const id = newId('ses');
  const at = p.authenticatedAt && p.authenticatedAt.getTime() < Date.now() ? p.authenticatedAt.toISOString() : null;
  await db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, state, ip, user_agent, expires_at, break_glass, created_at, mfa_vouched, by_password)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now() + make_interval(mins => $9), $10, COALESCE($11::timestamptz, now()), $12, $13)`,
    [
      id,
      p.tenantId,
      p.userId,
      sha256(token),
      p.authStrength,
      p.state,
      p.ip,
      (p.ua ?? '').slice(0, 300),
      p.state === 'mfa_pending' ? 10 : p.ttlMinutes,
      p.breakGlass ?? false,
      at,
      p.mfaVouched ?? false,
      p.byPassword ?? false,
    ],
  );
  return { id, token };
}

export default async function authRoutes(app: FastifyInstance) {
  const nameOf = async (tenantId: string) =>
    (await app.deps.db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [tenantId]))?.name;
  const { db, config, audit, metrics } = app.deps;

  const issue = async (reply: FastifyReply, s: { token: string }, state: 'active' | 'mfa_pending') => {
    reply.setCookie(
      SESSION_COOKIE,
      s.token,
      sessionCookieOpts(config, state === 'mfa_pending' ? 600 : config.sessionTtlMinutes * 60),
    );
    setCsrfCookie(reply, config);
  };

  const BROWSER = browserCookie(config);
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/session',
      summary: 'Current session, user, permissions and CSRF token',
      tag: 'Auth',
      auth: 'none',
      query: z.object({ org: z.string().max(40).optional() }),
    },
    async (req, reply, { query }) => {
      // Naming organizations here is the same discovery as /api/auth/providers: same per-IP budget.
      if (query.org && !req.auth && !app.deps.limiter.take(`disc:${rateKey(req.clientIp)}`, config.signInIpPerMinute))
        throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
      const csrf = req.cookies[CSRF_COOKIE] ?? setCsrfCookie(reply, config);
      const tenant = req.auth
        ? await db.one<{ id: string; name: string; slug: string }>('SELECT id, name, slug FROM tenants WHERE id = $1', [
            req.auth.tenantId,
          ])
        : await resolveLoginTenant(db, { slug: query.org }).then((t) =>
            t ? { id: t.id, name: t.name, slug: t.slug } : undefined,
          );
      // A miss counts against the same tight budget as on /api/auth/providers: one place to find out which organizations exist.
      if (
        !req.auth &&
        query.org &&
        !tenant &&
        !app.deps.limiter.take(`disc-miss:${rateKey(req.clientIp)}`, config.signInDiscoveryMissesPerMinute)
      ) {
        throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
      }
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
        user: a
          ? {
              id: a.userId,
              email: a.email,
              displayName: full ? a.displayName : a.email,
              roles: full ? a.roles : [],
              permissions: perms,
              authStrength: a.authStrength,
              sessionStartedAt: a.sessionCreatedAt,
              breakGlass: !!a.breakGlass,
              mfaVouched: !!a.mfaVouched,
            }
          : null,
        mfaPending: a?.state === 'mfa_pending',
        isAdmin: full ? ['users:read', 'audit:read', 'apps:read'].some((p) => hasPermission(a.roles, p)) : false,
      };
    },
  );

  // Sign-in discovery: by organization (?org=slug) or by the email's verified domain. When neither
  // identifies a tenant (multi-tenant deployment), the page asks for the organization.
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/providers',
      summary: 'Sign-in options for the login page (by organization or email domain)',
      tag: 'Auth',
      auth: 'none',
      // Discovery reveals which organization owns an email domain: slow down bulk enumeration.
      rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
      query: z.object({ org: z.string().max(40).optional(), email: z.string().max(254).optional() }),
    },
    async (req, _r, { query }) => {
      const t = await resolveLoginTenant(db, { slug: query.org, email: query.email });
      // Enumeration (which organization owns which domain or slug) is mostly MISSES; an office signing in
      // through one NAT address looks up the same, existing organization (hits). So misses get a tight
      // per-IP budget and hits only the office-sized per-route limit.
      if (
        !t &&
        (query.org || query.email) &&
        !app.deps.limiter.take(`disc-miss:${rateKey(req.clientIp)}`, config.signInDiscoveryMissesPerMinute)
      ) {
        throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
      }
      if (!t)
        return {
          local: false,
          providers: [],
          organizationRequired: true,
          ...(query.org ? { organizationNotFound: true } : {}),
        };
      if (t.status !== 'active')
        return { local: false, providers: [], organization: { name: t.name, slug: t.slug }, suspended: true };
      const tenantId = t.id;
      const settings = await getSettings(db, tenantId);
      const rows = await db.query<{ id: string; name: string; kind: string }>(
        `SELECT id, name, kind FROM identity_providers WHERE tenant_id = $1 AND enabled AND kind IN ('oidc', 'saml') AND deleted_at IS NULL ORDER BY name`,
        [tenantId],
      );
      return {
        local: settings.localLoginEnabled,
        organization: { name: t.name, slug: t.slug },
        providers: rows.map((r) => ({ ...r, startUrl: `/api/auth/${r.kind}/${r.id}/start` })),
      };
    },
  );

  // Login is additionally rate-limited per IP (stricter than the global limit).
  {
    route(
      app,
      {
        method: 'POST',
        url: '/api/auth/login',
        summary: 'Sign in with the local identity provider',
        tag: 'Auth',
        auth: 'none',
        // Per source IP: generous (a whole office or VPN signs in through one address at 9 am). The
        // brute-force budget is per (IP, account), below; account lockout still applies on top.
        rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
        body: z.object({
          email: z.string().email().max(254),
          password: z.string().min(1).max(256),
          organization: z.string().max(40).optional(),
        }),
      },
      async (req, reply, { body }) => {
        if (!req.cookies[BROWSER]) passwordGate.refuseIfFull();
        if (
          !app.deps.limiter.take(
            `login:${rateKey(req.clientIp)}:${sha256(body.email.toLowerCase())}`,
            config.signInAccountPerMinute,
          )
        ) {
          throw new AppError(
            'RATE_LIMITED',
            'Too many sign-in attempts for this account. Wait a minute and try again.',
          );
        }
        const tenant = await resolveLoginTenant(db, { slug: body.organization, email: body.email });
        if (
          !tenant &&
          !app.deps.limiter.take(`disc-miss:${rateKey(req.clientIp)}`, config.signInDiscoveryMissesPerMinute)
        ) {
          throw new AppError('RATE_LIMITED', 'Too many lookups. Wait a minute and try again.');
        }
        if (!tenant) {
          req.refusal = {
            code: 'ORGANIZATION_REQUIRED',
            about: { organization: body.organization, emailDomain: body.email.split('@')[1] },
          };
          // Same answer for "unknown organization" and "unclaimed domain": no tenant enumeration beyond slugs.
          throw new AppError(
            'ORGANIZATION_REQUIRED',
            body.organization
              ? 'We could not find that organization. Check the sign-in link from your IT team.'
              : 'Enter your organization to continue.',
            { fields: [{ path: 'organization', message: 'Required' }] },
          );
        }
        if (tenant.status !== 'active')
          throw new AppError(
            'TENANT_SUSPENDED',
            "Your organization's access to this service is suspended. Contact your IT team.",
          );
        const tenantId = tenant.id;
        const settings = await getSettings(db, tenantId);
        // Emergency (break-glass) accounts never sign in here: only through /api/auth/emergency, which raises the alarms.
        const u = await db.one<{
          id: string;
          email: string;
          status: string;
          password_hash: string | null;
          mfa_enrolled: boolean;
          failed_logins: number;
          locked_until: Date | null;
          mfa_locked_until: Date | null;
        }>(
          `SELECT id, email, status, password_hash, mfa_enrolled, failed_logins, locked_until, mfa_locked_until FROM users
          WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL AND kind = 'person'`,
          [tenantId, body.email],
        );
        const fail = async (
          reason: string,
          msg = 'Email or password is incorrect. After several failed attempts, password sign-in pauses for 15 minutes (passkeys keep working).',
        ) => {
          metrics.failedLogins.inc({ reason });
          await audit.record({
            ...auditBase(req),
            tenantId,
            actor: { type: 'user', id: u?.id ?? null, label: body.email },
            action: 'auth.login',
            result: 'failure',
            reason,
            target: { type: 'user', id: u?.id ?? null, label: body.email },
          });
          throw new AppError('INVALID_CREDENTIALS', msg);
        };
        if (!settings.localLoginEnabled)
          await fail('local_login_disabled', "Password sign-in is disabled. Use your organization's single sign-on.");
        const browser = u ? await knownBrowser(db, req.cookies[BROWSER], u.id) : undefined;
        const ok = await passwordGate.run(!!browser, () => verifyPassword(body.password, u?.password_hash));
        if (!u) return fail('unknown_user');
        // Same answer as a wrong password: a distinct "locked" message would reveal which accounts exist.
        // Wrong guesses elsewhere don't lock a browser this person has used before (it has its own count). Wrong codes after the
        // right password lock every browser: then someone else knows the password.
        const until = browser ? u.mfa_locked_until : u.locked_until;
        if (browser?.locked || (until && new Date(until) > new Date())) return fail('locked');
        if (u.status !== 'active') return fail('user_not_active');
        if (!ok && browser) {
          await browserFailed(db, browser.hash, u.id, MAX_FAILED, LOCK_MINUTES);
          return fail('bad_password');
        }
        if (!ok) {
          // A lock that has expired starts a fresh count (otherwise one typo re-locks the account).
          // ONE atomic statement: concurrent wrong guesses can't all read the same count and stay under the limit.
          const r = await db.one<{ n: number }>(
            `UPDATE users SET
            failed_logins = CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_logins + 1 END,
            locked_until = CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 ELSE failed_logins + 1 END) >= $2::int
                                THEN COALESCE(CASE WHEN locked_until > now() THEN locked_until END, now() + make_interval(mins => $3::int)) ELSE NULL END
          WHERE id = $1 RETURNING failed_logins AS n`,
            [u.id, MAX_FAILED, LOCK_MINUTES],
          );
          const n = r?.n ?? 0;
          if (n === MAX_FAILED) {
            // At most one open signal: anyone can type wrong passwords, and adding one per lockout would raise the
            // victim's risk score until every app is blocked for them.
            await db.query(
              `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source)
                          SELECT $1,$2,$3,'failed_logins','medium',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE tenant_id = $2 AND user_id = $3 AND kind = 'failed_logins' AND status = 'open')`,
              [
                newId('risk'),
                tenantId,
                u.id,
                `${MAX_FAILED} consecutive failed sign-in attempts; account locked for ${LOCK_MINUTES} minutes.`,
              ],
            );
            await audit.record({
              ...auditBase(req),
              tenantId,
              actor: { type: 'system', label: 'sign-in protection' },
              action: 'user.locked',
              result: 'failure',
              reason: `${MAX_FAILED} wrong passwords in a row; password sign-in is paused for ${LOCK_MINUTES} minutes.`,
              target: { type: 'user', id: u.id, label: u.email },
            });
          }
          return fail('bad_password');
        }
        // The lock above was read before this request waited its turn at the password check, while other guesses could lock
        // the account: read it again, and accept the sign-in only if it is still open, in one statement.
        if (browser) {
          const now = await db.one<{ mfa_locked: boolean }>(
            `SELECT COALESCE(mfa_locked_until > now(), false) AS mfa_locked FROM users WHERE id = $1`,
            [u.id],
          );
          if (now?.mfa_locked || (await knownBrowser(db, req.cookies[BROWSER], u.id))?.locked) return fail('locked');
        } else {
          // From a known browser the strangers' count stays: otherwise each sign-in would give them five more guesses.
          const open = await db.one(
            `UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1 AND NOT COALESCE(locked_until > now(), false) RETURNING id`,
            [u.id],
          );
          if (!open) return fail('locked');
        }
        // The password was compared some time ago (this request may have waited its turn): with the account's row locked, it
        // must still be the password. A reset or change either comes first (refused here) or after, and then ends this session.
        // Whether a code is needed is read there too: they may have set up their authenticator app meanwhile.
        let state = 'active' as 'mfa_pending' | 'active';
        const s = await db.tx(async (t) => {
          const now = await t.one<{ mfa_enrolled: boolean }>(
            `SELECT mfa_enrolled FROM users WHERE id = $1 AND password_hash = $2 AND status = 'active' AND deleted_at IS NULL FOR NO KEY UPDATE`,
            [u.id, u.password_hash],
          );
          if (!now) return null;
          state = now.mfa_enrolled ? 'mfa_pending' : 'active';
          await endPreviousSession(t, req);
          return createUserSession(t, {
            tenantId,
            userId: u.id,
            authStrength: 'password',
            byPassword: true,
            state,
            ip: req.clientIp,
            ua: req.headers['user-agent'],
            ttlMinutes: config.sessionTtlMinutes,
          });
        });
        if (!s) return fail('password_changed_meanwhile');
        await issue(reply, s, state);
        if (state === 'active') {
          await noteSignIn(app.deps, req, reply, { tenantId, userId: u.id, email: u.email });
          await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [u.id]);
          metrics.logins.inc({ method: 'password' });
          await audit.record({
            ...auditBase(req),
            tenantId,
            actor: { type: 'user', id: u.id, label: u.email },
            action: 'auth.login',
            result: 'success',
            target: { type: 'user', id: u.id, label: u.email },
            details: { method: 'password', authStrength: 'password' },
          });
        } else {
          await audit.record({
            ...auditBase(req),
            tenantId,
            actor: { type: 'user', id: u.id, label: u.email },
            action: 'auth.mfa_challenge',
            result: 'info',
            target: { type: 'user', id: u.id, label: u.email },
            reason: 'Password verified; TOTP challenge issued',
          });
        }
        return { mfaRequired: state === 'mfa_pending' };
      },
    );
  }

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/mfa',
      summary: 'Complete the MFA challenge (TOTP)',
      tag: 'Auth',
      // Per half-signed-in session (not per IP); the account-wide failure counter bounds guessing.
      rateLimit: {
        max: config.env === 'test' ? 1000 : 10,
        timeWindow: '1 minute',
        keyGenerator: (req) => `mfa:${sha256(req.cookies?.[SESSION_COOKIE] ?? rateKey(req.ip))}`,
      },
      body: z.object({ code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit code from your authenticator app') }),
    },
    async (req, reply, { body }) => {
      const a = req.auth;
      if (!a || a.state !== 'mfa_pending')
        throw new AppError('UNAUTHENTICATED', 'Your sign-in expired. Please start again.');
      const u = await db.one<{
        id: string;
        email: string;
        mfa_secret_enc: string | null;
        mfa_last_step: string | null;
        locked: boolean;
        mfa_locked: boolean;
      }>(
        'SELECT id, email, mfa_secret_enc, mfa_last_step, COALESCE(locked_until > now(), false) AS locked, COALESCE(mfa_locked_until > now(), false) AS mfa_locked FROM users WHERE id = $1',
        [a.userId],
      );
      if (u?.mfa_locked || (u?.locked && !(await knownBrowser(db, req.cookies[BROWSER], a.userId)))) {
        // A locked account can't finish sign-ins started before the lock (pending sessions opened in advance).
        await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
        reply.clearCookie(SESSION_COOKIE, clearOpts(config));
        await audit.record({
          ...auditBase(req),
          action: 'auth.mfa_challenge',
          result: 'failure',
          reason: 'the account is locked',
          target: { type: 'user', id: a.userId, label: a.email },
        });
        throw new AppError(
          'UNAUTHENTICATED',
          'Too many incorrect codes. Your account is temporarily locked; contact IT if this was not you.',
        );
      }
      const secret = u?.mfa_secret_enc
        ? await app.deps.keys.decrypt(a.tenantId, 'user.mfa_secret', u.mfa_secret_enc)
        : null;
      const step = secret ? verifyTotp(secret, body.code) : null;
      // Each code is single-use. Claim the step atomically (compare-and-set) so two concurrent requests
      // with the same code cannot both succeed.
      const claimed =
        step === null
          ? []
          : await db.query(
              `UPDATE users SET mfa_last_step = $2 WHERE id = $1 AND (mfa_last_step IS NULL OR mfa_last_step < $2) RETURNING id`,
              [a.userId, step],
            );
      const replay = step !== null && claimed.length === 0;
      if (step === null || replay) {
        metrics.failedLogins.inc({ reason: replay ? 'mfa_replay' : 'bad_mfa' });
        const r = await db.one<{ mfa_failures: number }>(
          `UPDATE user_sessions SET mfa_failures = mfa_failures + 1 WHERE id = $1 RETURNING mfa_failures`,
          [a.sessionId],
        );
        // Per-ACCOUNT counter: a fresh password login does not reset the budget for guessing codes.
        const acct = await db.one<{ mfa_failures: number }>(
          `UPDATE users SET mfa_failures = mfa_failures + 1 WHERE id = $1 RETURNING mfa_failures`,
          [a.userId],
        );
        const accountLocked = (acct?.mfa_failures ?? 0) >= MAX_ACCOUNT_MFA_FAILURES;
        const exhausted = accountLocked || (r?.mfa_failures ?? MAX_MFA_FAILURES) >= MAX_MFA_FAILURES;
        if (exhausted) {
          await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
          reply.clearCookie(SESSION_COOKIE, clearOpts(config));
        }
        if (accountLocked) {
          await db.query(
            `UPDATE users SET locked_until = now() + make_interval(mins => $2::int), mfa_locked_until = now() + make_interval(mins => $2::int), mfa_failures = 0 WHERE id = $1`,
            [a.userId, LOCK_MINUTES],
          );
          // End EVERY half-finished sign-in of this account, not just this one.
          await db.query(
            `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND state = 'mfa_pending' AND revoked_at IS NULL`,
            [a.userId],
          );
          // One open signal per account (as for wrong passwords): repeated locks must not add up and shut the person out of every app.
          await db.query(
            `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source)
                        SELECT $1,$2,$3,'mfa_bruteforce','high',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE tenant_id = $2 AND user_id = $3 AND kind = 'mfa_bruteforce' AND status = 'open')`,
            [
              newId('risk'),
              a.tenantId,
              a.userId,
              `${MAX_ACCOUNT_MFA_FAILURES} incorrect MFA codes across sign-ins: the password is likely known to someone else. Account locked for ${LOCK_MINUTES} minutes.`,
            ],
          );
        }
        if (accountLocked)
          await audit.record({
            ...auditBase(req),
            actor: { type: 'system', label: 'sign-in protection' },
            action: 'user.locked',
            result: 'failure',
            reason: `${MAX_ACCOUNT_MFA_FAILURES} wrong authenticator codes after the correct password: someone else probably knows the password. Locked for ${LOCK_MINUTES} minutes.`,
            target: { type: 'user', id: a.userId, label: a.email },
          });
        await audit.record({
          ...auditBase(req),
          action: 'auth.mfa_challenge',
          result: 'failure',
          reason: replay
            ? 'TOTP code reuse'
            : accountLocked
              ? 'Too many MFA failures for this account; account locked'
              : exhausted
                ? `Invalid TOTP code; ${MAX_MFA_FAILURES} failures, sign-in cancelled`
                : 'Invalid TOTP code',
          target: { type: 'user', id: a.userId, label: a.email },
        });
        if (accountLocked)
          throw new AppError(
            'UNAUTHENTICATED',
            'Too many incorrect codes. Your account is temporarily locked; contact IT if this was not you.',
          );
        if (exhausted) throw new AppError('UNAUTHENTICATED', 'Too many incorrect codes. Please sign in again.');
        throw new AppError(
          'INVALID_CREDENTIALS',
          replay
            ? 'That code was already used. Wait for the next code.'
            : 'That code is not valid. Codes change every 30 seconds — try the current one.',
        );
      }
      // Checked again now: wrong codes sent at the same time may have locked the account meanwhile.
      const open = await db.one<{ locked: boolean }>(
        `UPDATE users SET mfa_failures = 0 WHERE id = $1 AND NOT COALESCE(mfa_locked_until > now(), false) RETURNING COALESCE(locked_until > now(), false) AS locked`,
        [a.userId],
      );
      if (!open || (open.locked && !(await knownBrowser(db, req.cookies[BROWSER], a.userId)))) {
        await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
        reply.clearCookie(SESSION_COOKIE, clearOpts(config));
        await audit.record({
          ...auditBase(req),
          action: 'auth.mfa_challenge',
          result: 'failure',
          reason: 'the account is locked',
          target: { type: 'user', id: a.userId, label: a.email },
        });
        throw new AppError(
          'UNAUTHENTICATED',
          'Too many incorrect codes. Your account is temporarily locked; contact IT if this was not you.',
        );
      }
      // Rotate the session token on privilege change (session fixation defence).
      // Under a lock on the person: a reset of the authenticator that finished while the code was checked has ended this sign-in.
      const s = await db.tx(async (t) => {
        await t.query(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, [a.userId]);
        if (
          !(await t.one(
            `UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING id`,
            [a.sessionId],
          ))
        )
          return null;
        return createUserSession(t, {
          tenantId: a.tenantId,
          userId: a.userId,
          authStrength: 'mfa',
          state: 'active',
          ip: req.clientIp,
          ua: req.headers['user-agent'],
          ttlMinutes: config.sessionTtlMinutes,
        });
      });
      if (!s) {
        reply.clearCookie(SESSION_COOKIE, clearOpts(config));
        await audit.record({
          ...auditBase(req),
          action: 'auth.mfa_challenge',
          result: 'failure',
          reason: 'the sign-in was ended meanwhile (reset or signed out)',
          target: { type: 'user', id: a.userId, label: a.email },
        });
        throw new AppError('UNAUTHENTICATED', 'Your sign-in was ended. Please start again.');
      }
      await issue(reply, s, 'active');
      await noteSignIn(app.deps, req, reply, a);
      await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [a.userId]);
      metrics.logins.inc({ method: 'password+totp' });
      await audit.record({
        ...auditBase(req),
        action: 'auth.mfa_challenge',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
      });
      await audit.record({
        ...auditBase(req),
        action: 'auth.login',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
        details: { method: 'password+totp', authStrength: 'mfa' },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/step-up',
      summary: 'Demo only: pretend to use a security key (refused in production, where passkeys do this)',
      tag: 'Auth',
      body: z.object({ method: z.literal('security_key') }),
    },
    async (req, reply) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'step up authentication');
      if (!config.demoMode)
        throw new AppError(
          'FORBIDDEN',
          "Security-key step-up requires WebAuthn, which is not configured. Use your identity provider's phishing-resistant MFA.",
        );
      if (a.authStrength !== 'mfa' && a.authStrength !== 'phishing_resistant')
        throw new AppError('MFA_REQUIRED', 'Complete MFA before stepping up.');
      await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [a.sessionId]);
      const s = await createUserSession(db, {
        tenantId: a.tenantId,
        userId: a.userId,
        authStrength: 'phishing_resistant',
        state: 'active',
        ip: req.clientIp,
        ua: req.headers['user-agent'],
        ttlMinutes: config.sessionTtlMinutes,
      });
      await carryAccessSessions(db, a.sessionId, s.id);
      await issue(reply, s, 'active');
      await audit.record({
        ...auditBase(req),
        action: 'auth.step_up',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
        details: { method: 'security_key (simulated)' },
      });
      return { ok: true, authStrength: 'phishing_resistant' };
    },
  );

  route(
    app,
    { method: 'POST', url: '/api/auth/logout', summary: 'Sign out and revoke the session', tag: 'Auth' },
    async (req, reply) => {
      if (req.auth) {
        await db.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [req.auth.sessionId]);
        await db.query(
          `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'logout' WHERE user_session_id = $1 AND terminated_at IS NULL`,
          [req.auth.sessionId, req.auth.userId],
        );
        await audit.record({
          ...auditBase(req),
          action: 'auth.logout',
          result: 'success',
          target: { type: 'user', id: req.auth.userId, label: req.auth.email },
        });
      }
      reply.clearCookie(SESSION_COOKIE, clearOpts(config));
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/accept-invite',
      summary: 'Accept an invitation and set a password (local IdP)',
      tag: 'Auth',
      auth: 'none',
      body: z.object({ token: z.string().min(20).max(200), password: PASSWORD, displayName: safeName(120).optional() }),
    },
    async (req, reply, { body }) => {
      const u = await db.one<{ id: string; tenant_id: string; email: string }>(
        `SELECT id, tenant_id, email FROM users WHERE invite_token_hash = $1 AND invite_expires_at > now() AND status = 'invited' AND NOT guest AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
        [sha256(body.token)],
      );
      if (!u)
        throw new AppError(
          'NOT_FOUND',
          'This invitation link was already used or has expired. If you set up your account before, sign in. Otherwise ask your administrator for a new one.',
        );
      assertPasswordRules({ email: u.email, organization: await nameOf(u.tenant_id) }, body.password);
      // Consume the invitation atomically: of two concurrent submits only one sets the password and signs in.
      const done = await db.query(
        `UPDATE users SET password_hash = $2, status = 'active', invite_token_hash = NULL, invite_expires_at = NULL, display_name = COALESCE($3, display_name), updated_at = now()
                                  WHERE id = $1 AND invite_token_hash = $4 AND status = 'invited' RETURNING id`,
        [
          u.id,
          await passwordGate.run(true, () => hashPassword(body.password)),
          body.displayName ?? null,
          sha256(body.token),
        ],
      );
      if (done.length === 0)
        throw new AppError(
          'NOT_FOUND',
          'This invitation link was already used or has expired. If you set up your account before, sign in. Otherwise ask your administrator for a new one.',
        );
      await audit.record({
        tenantId: u.tenant_id,
        actor: { type: 'user', id: u.id, label: u.email },
        action: 'user.invite_accepted',
        result: 'success',
        sourceIp: req.clientIp,
        requestId: req.id,
        target: { type: 'user', id: u.id, label: u.email },
      });
      // SSO-only organization: the account is activated, but people sign in through the IdP. Super admins
      // still get a session here: an operator-issued invitation is the documented break-glass recovery.
      if (!(await getSettings(db, u.tenant_id)).localLoginEnabled) {
        const isSuper = await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [
          u.id,
        ]);
        if (!isSuper)
          return {
            ok: true,
            ssoRequired: true,
            organization: (await db.one<{ slug: string }>(`SELECT slug FROM tenants WHERE id = $1`, [u.tenant_id]))
              ?.slug,
          };
      }
      await endPreviousSession(db, req);
      const s = await createUserSession(db, {
        tenantId: u.tenant_id,
        userId: u.id,
        authStrength: 'password',
        byPassword: true,
        state: 'active',
        ip: req.clientIp,
        ua: req.headers['user-agent'],
        ttlMinutes: config.sessionTtlMinutes,
      });
      // The invitation link proved who this is: let this session enroll its first second factor for a while
      // (threat model R16: later, a password alone is not enough to enroll one).
      await db.query(`UPDATE user_sessions SET mfa_setup_until = now() + interval '30 minutes' WHERE id = $1`, [s.id]);
      await issue(reply, s, 'active');
      await noteSignIn(app.deps, req, reply, { tenantId: u.tenant_id, userId: u.id, email: u.email });
      return { ok: true, mfaSetupMinutes: 30 };
    },
  );

  // ---- Passwords --------------------------------------------------------------------------------
  /** After a new password: every other sign-in ends (whoever knew the old one is out), and browsers become strangers (but not the one
   *  where the person has just changed it). */
  const afterNewPassword = async (userId: string, keep?: string, thisBrowser?: string) => {
    const s = await db.query(
      `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2 RETURNING id`,
      [userId, keep ?? null],
    );
    await db.query(
      `UPDATE access_sessions SET terminated_at = now(), termination_reason = 'password changed' WHERE user_id = $1 AND terminated_at IS NULL AND user_session_id IS DISTINCT FROM $2`,
      [userId, keep ?? null],
    );
    await forgetBrowsers(db, userId, keep ? thisBrowser : undefined);
    return s.length;
  };
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/password',
      summary: 'Change your own password (the current one, and a recent MFA sign-in if you have a second factor)',
      tag: 'Auth',
      rateLimit: {
        max: config.env === 'test' ? 1000 : 5,
        timeWindow: '1 minute',
        keyGenerator: (req) => `pw:${sha256(req.cookies?.[SESSION_COOKIE] ?? rateKey(req.ip))}`,
      },
      body: z.object({ currentPassword: z.string().min(1).max(256), newPassword: PASSWORD }),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'change passwords');
      const u = await db.one<{ email: string; password_hash: string | null; factors: boolean }>(
        `SELECT email, password_hash, (mfa_enrolled OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = users.id)) AS factors FROM users WHERE id = $1 AND deleted_at IS NULL`,
        [a.userId],
      );
      if (!u?.password_hash)
        throw new AppError('CONFLICT', 'Your organization manages your password (single sign-on).');
      // A stolen session alone is not enough: the current password, and with a second factor a recent sign-in with it.
      if (u.factors) requireRecentStrongAuth(a, 'changing your password');
      if (!(await passwordGate.run(true, () => verifyPassword(body.currentPassword, u.password_hash)))) {
        await audit.record({
          ...auditBase(req),
          action: 'user.password_changed',
          result: 'failure',
          reason: 'wrong current password',
          target: { type: 'user', id: a.userId, label: u.email },
        });
        // A stolen session must not be a place to guess: after a handful it ends, and the account is flagged.
        const n =
          (
            await db.one<{ n: number }>(
              `UPDATE user_sessions SET wrong_passwords = wrong_passwords + 1 WHERE id = $1 RETURNING wrong_passwords AS n`,
              [a.sessionId],
            )
          )?.n ?? 0;
        if (n >= MAX_FAILED) {
          await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, [
            a.sessionId,
          ]);
          await db.query(
            `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) SELECT $1,$2,$3,'failed_logins','medium',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE user_id = $3 AND kind = 'failed_logins' AND status = 'open')`,
            [
              newId('risk'),
              a.tenantId,
              a.userId,
              `${MAX_FAILED} wrong current passwords while changing the password; that sign-in was ended.`,
            ],
          );
          throw new AppError('UNAUTHENTICATED', 'Too many wrong passwords. Sign in again.');
        }
        throw new AppError('VALIDATION_FAILED', 'Your current password is not right.', {
          fields: [{ path: 'currentPassword', message: 'Wrong password' }],
        });
      }
      if (body.newPassword === body.currentPassword)
        throw new AppError('VALIDATION_FAILED', 'Choose a password you have not used here before.', {
          fields: [{ path: 'newPassword', message: 'Same as the current one' }],
        });
      assertPasswordRules({ email: u.email, organization: await nameOf(a.tenantId) }, body.newPassword, 'newPassword');
      // Only over the password that was checked: a reset by the help desk (or a sign-out everywhere) that finished meanwhile wins.
      const changed = await db.one(
        `UPDATE users SET password_hash = $2, failed_logins = 0, locked_until = NULL, password_reset_token_hash = NULL, password_reset_expires_at = NULL, updated_at = now()
                                   WHERE id = $1 AND password_hash = $3 AND status = 'active' AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM user_sessions s WHERE s.id = $4 AND s.revoked_at IS NULL) RETURNING id`,
        [a.userId, await passwordGate.run(true, () => hashPassword(body.newPassword)), u.password_hash, a.sessionId],
      );
      if (!changed) {
        await audit.record({
          ...auditBase(req),
          action: 'user.password_changed',
          result: 'failure',
          reason: 'the password was reset or the session ended meanwhile',
          target: { type: 'user', id: a.userId, label: u.email },
        });
        throw new AppError('CONFLICT', 'Your password or sign-in changed meanwhile. Sign in again.');
      }
      const ended = await afterNewPassword(a.userId, a.sessionId, req.cookies[BROWSER]);
      await audit.record({
        ...auditBase(req),
        action: 'user.password_changed',
        result: 'success',
        target: { type: 'user', id: a.userId, label: u.email },
        details: { otherSessionsEnded: ended },
      });
      await sendResetNotice(app.deps, a.tenantId, u.email, {
        what: 'Your password was changed',
        by: 'by you',
        until: null,
      });
      return { ok: true, otherSessionsEnded: ended };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/password-reset',
      summary: 'Choose a new password with the one-time link from the help desk',
      tag: 'Auth',
      auth: 'none',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
      body: z.object({ token: z.string().min(20).max(200), password: PASSWORD }),
    },
    async (req, _r, { body }) => {
      const u = await db.one<{ id: string; tenant_id: string; email: string }>(
        `SELECT id, tenant_id, email FROM users WHERE password_reset_token_hash = $1 AND password_reset_expires_at > now() AND status = 'active' AND deleted_at IS NULL AND kind = 'person'
          AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
        [sha256(body.token)],
      );
      const gone = () =>
        new AppError('NOT_FOUND', 'This link is invalid, already used or expired. Ask your help desk for a new one.');
      if (!u) throw gone();
      assertPasswordRules({ email: u.email, organization: await nameOf(u.tenant_id) }, body.password);
      // Used up in the same statement: of two submits only one sets the password.
      const done = await db.query(
        `UPDATE users SET password_hash = $2, password_reset_token_hash = NULL, password_reset_expires_at = NULL, failed_logins = 0, locked_until = NULL, updated_at = now()
                                  WHERE id = $1 AND password_reset_token_hash = $3 AND password_reset_expires_at > now() RETURNING id`,
        [u.id, await passwordGate.run(true, () => hashPassword(body.password)), sha256(body.token)],
      );
      if (!done.length) throw gone();
      const ended = await afterNewPassword(u.id);
      const until = await startCooloff(db, u.tenant_id, u.id); // a reset by someone else: high and critical apps wait, as after any reset
      await audit.record({
        tenantId: u.tenant_id,
        actor: { type: 'user', id: u.id, label: u.email },
        action: 'user.password_reset_completed',
        result: 'success',
        sourceIp: req.clientIp,
        requestId: req.id,
        target: { type: 'user', id: u.id, label: u.email },
        details: { sessionsEnded: ended, recoveryUntil: until?.toISOString() ?? null },
      });
      await sendResetNotice(app.deps, u.tenant_id, u.email, {
        what: 'Your password was reset',
        by: 'with a link from your help desk',
        until,
      });
      return { ok: true };
    },
  );

  // ---- OIDC (authorization code + PKCE) -------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/oidc/:id/start',
      summary: 'Begin OIDC sign-in (redirects to the IdP)',
      tag: 'Auth',
      auth: 'none',
    },
    async (req, reply) => {
      const url = await oidcStart(app.deps, req as Req, reply, req.params.id!);
      return reply.redirect(ssoStartTarget(config.webOrigin, url)); // the provider's authorization endpoint from its stored discovery document
    },
  );
  // One redirect address per organization and issuer (services/oidc.ts, redirectUri).
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/oidc/callback/:tenantId/:issuer',
      summary: 'OIDC redirect URI of one identity provider',
      tag: 'Auth',
      auth: 'none',
    },
    async (req, reply) => {
      const result = await oidcCallback(app.deps, req as Req, reply, {
        tenantId: req.params.tenantId!,
        issuer: req.params.issuer!,
      });
      if (result.token) {
        await endPreviousSession(db, req);
        reply.setCookie(SESSION_COOKIE, result.token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
        setCsrfCookie(reply, config);
      }
      return reply.redirect(toConsole(config.webOrigin, result.redirect));
    },
  );

  // ---- Demo helpers (never registered in production) -------------------------------------------
  if (config.demoMode) {
    route(
      app,
      {
        method: 'GET',
        url: '/api/dev/mfa-code',
        summary: 'DEMO ONLY: current TOTP code for a demo user',
        tag: 'Demo',
        auth: 'none',
        query: z.object({ email: z.string().email() }),
      },
      async (_req, _reply, { query }) => {
        const u = await db.one<{ tenant_id: string; mfa_secret_enc: string | null; mfa_last_step: string | null }>(
          `SELECT tenant_id, mfa_secret_enc, mfa_last_step FROM users WHERE lower(email) = lower($1) AND email LIKE '%@demo.dnb.local'`,
          [query.email],
        );
        if (!u?.mfa_secret_enc)
          throw new AppError('NOT_FOUND', 'Only seeded *@demo.dnb.local users expose demo MFA codes.');
        // Codes are single-use; hand out the next unused step inside the accepted ±1 window.
        const now = Math.floor(Date.now() / 30_000);
        const step = Math.max(now, u.mfa_last_step != null ? Number(u.mfa_last_step) + 1 : now);
        if (step > now + 1)
          throw new AppError(
            'RATE_LIMITED',
            'The demo codes for this moment are used up. Wait about 30 seconds and try again.',
          );
        return {
          code: totp(await app.deps.keys.decrypt(u.tenant_id, 'user.mfa_secret', u.mfa_secret_enc), step * 30_000),
          note: 'Demo-only helper. Disabled when DNB_DEMO_MODE=false or NODE_ENV=production.',
        };
      },
    );
  }
}

export const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};
