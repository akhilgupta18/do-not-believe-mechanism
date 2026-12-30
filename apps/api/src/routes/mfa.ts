import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { endAppsOf } from './directory.ts';
import { newTotpSecret, sha256, verifyTotp } from '../lib/crypto.ts';
import { rateKey } from '../lib/ssrf.ts';
import { AppError } from '../lib/errors.ts';
import { auditBase, requireAuth, route, type AuthContext, denyInEmergencySession, provedFactor } from '../lib/http.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { SESSION_COOKIE } from '../app.ts';

/**
 * Self-service authenticator-app MFA (TOTP, RFC 6238) for local accounts.
 *
 *  - Enroll: a new secret is generated and held ENCRYPTED and PENDING (10 minutes, 5 attempts) until
 *    the user proves it with a valid code. Replacing an existing authenticator requires a recent
 *    MFA-strength sign-in, so a stolen password alone cannot swap the second factor.
 *  - FIRST enrollment (no authenticator yet) needs proof beyond the password (threat model R16): the
 *    session created by accepting the invitation (30 minutes), an administrator-issued one-time setup
 *    link, or a recent MFA/passkey sign-in. Someone who only stole the password cannot enroll their phone.
 *  - SSO accounts are refused: their identity provider enforces MFA.
 *  - Any change (enable, remove) signs the user out of all OTHER sessions.
 */
const PENDING_MINUTES = 10;
/** Budget per signed-in session, not per IP: a whole office behind one NAT address enrolls on day one. */
const perSession = (req: FastifyRequest) => `mfa:${sha256(req.cookies?.[SESSION_COOKIE] ?? rateKey(req.ip))}`;
const MAX_ATTEMPTS = 5;

export default async function mfaRoutes(app: FastifyInstance) {
  const { db, audit, keys } = app.deps;
  type U = {
    id: string;
    email: string;
    tenant_id: string;
    password_hash: string | null;
    mfa_enrolled: boolean;
    mfa_pending_secret_enc: string | null;
    mfa_pending_expires_at: string | null;
    mfa_pending_attempts: number;
    mfa_pending_session_id: string | null;
  };
  const loadUser = (id: string) =>
    db.one<U>(
      `SELECT id, email, tenant_id, password_hash, mfa_enrolled, mfa_pending_secret_enc, mfa_pending_expires_at, mfa_pending_attempts, mfa_pending_session_id FROM users WHERE id = $1 AND deleted_at IS NULL`,
      [id],
    );
  const strongRecent = (a: AuthContext) =>
    provedFactor(a) && Date.now() - new Date(a.sessionCreatedAt).getTime() <= 30 * 60_000;
  const sessionGrant = async (sessionId: string) =>
    !!(await db.one(`SELECT 1 FROM user_sessions WHERE id = $1 AND mfa_setup_until > now()`, [sessionId]));
  /** Why this session may enroll a FIRST authenticator, or null (a password alone is not enough). */
  const firstEnrollmentProof = async (a: AuthContext, setupToken?: string): Promise<string | null> => {
    if (strongRecent(a)) return 'recent_strong_sign_in';
    if (await sessionGrant(a.sessionId)) return 'grant';
    if (setupToken) {
      // Single use, bound to this user: consumed atomically, then this session gets a 10-minute window
      // (so a typo in the first code doesn't burn the link).
      const used = await db.one(
        `UPDATE users SET mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL
                                  WHERE id = $1 AND mfa_setup_token_hash = $2 AND mfa_setup_expires_at > now() RETURNING id`,
        [a.userId, sha256(setupToken)],
      );
      if (used) {
        await db.query(`UPDATE user_sessions SET mfa_setup_until = now() + interval '10 minutes' WHERE id = $1`, [
          a.sessionId,
        ]);
        return 'setup_link';
      }
    }
    return null;
  };
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/mfa/setup-link',
      summary:
        'Use a setup link in this session: 10 minutes to add the first passkey (accounts without a DNB password)',
      tag: 'Auth',
      rateLimit: { max: 10, timeWindow: '1 minute', keyGenerator: perSession },
      body: z.object({ setupToken: z.string().max(200) }),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'add a passkey');
      const u = await loadUser(a.userId);
      if (u?.password_hash) throw new AppError('CONFLICT', 'Set up your authenticator app with this link.');
      // Signed in with a second factor just now (single sign-on): the link isn't needed, and is no reason to stop.
      if (!(await firstEnrollmentProof(a, body.setupToken)))
        throw new AppError('FORBIDDEN', 'This setup link is invalid, already used or expired. Ask IT for a new one.', {
          reason: 'MFA_SETUP_LINK_REQUIRED',
        });
      await audit.record({
        ...auditBase(req),
        action: 'user.mfa_setup_link_used',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
      });
      return { ok: true };
    },
  );

  const signOutOthers = async (userId: string, keep: string) => {
    const ended = await db.query<{ id: string }>(
      `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL RETURNING id`,
      [userId, keep],
    );
    await endAppsOf(db, ended, userId, 'authenticator changed');
    return ended;
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/mfa/status',
      summary: 'Authenticator-app MFA status for the signed-in user',
      tag: 'Auth',
    },
    async (req) => {
      const a = requireAuth(req);
      const u = await loadUser(a.userId);
      const available = !!u?.password_hash;
      const needsSetupLink = available && !u!.mfa_enrolled && !strongRecent(a) && !(await sessionGrant(a.sessionId));
      return {
        enrolled: !!u?.mfa_enrolled,
        available,
        needsSetupLink,
        reason: available ? undefined : "Your organization's single sign-on handles MFA for your account.",
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/mfa/enroll',
      summary: 'Start authenticator-app setup (returns the secret and an otpauth:// URI)',
      tag: 'Auth',
      rateLimit: { max: 10, timeWindow: '1 minute', keyGenerator: perSession },
      body: z.object({ setupToken: z.string().max(200).optional() }).optional(),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'change the authenticator');
      const u = await loadUser(a.userId);
      if (!u) throw new AppError('UNAUTHENTICATED', 'Please sign in again.');
      if (!u.password_hash)
        throw new AppError('CONFLICT', "Your organization's single sign-on handles MFA for your account.");
      let proof = 'replace';
      if (u.mfa_enrolled) requireRecentStrongAuth(a, 'replacing your authenticator app');
      else {
        const p = await firstEnrollmentProof(a, body?.setupToken);
        if (!p) {
          await audit.record({
            ...auditBase(req),
            action: 'user.mfa_enroll_refused',
            result: 'denied',
            target: { type: 'user', id: u.id, label: u.email },
            details: { setupTokenPresented: !!body?.setupToken },
          });
          throw new AppError(
            'FORBIDDEN',
            body?.setupToken
              ? 'This setup link is invalid, already used or expired. Ask IT for a new one.'
              : "To set up your first authenticator app, open the setup link from your IT team. It proves it's really you, not just someone who knows your password.",
            { reason: 'MFA_SETUP_LINK_REQUIRED' },
          );
        }
        proof = p;
      }
      const secret = newTotpSecret();
      await db.query(
        `UPDATE users SET mfa_pending_secret_enc = $2, mfa_pending_expires_at = now() + make_interval(mins => $3), mfa_pending_attempts = 0, mfa_pending_session_id = $4 WHERE id = $1`,
        [u.id, await keys.encrypt(u.tenant_id, 'user.mfa_pending', secret), PENDING_MINUTES, a.sessionId],
      );
      const t = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [u.tenant_id]);
      const issuer = `Do Not Believe (${t?.name ?? 'Access'})`;
      const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(u.email)}`;
      await audit.record({
        ...auditBase(req),
        action: 'user.mfa_enroll_started',
        result: 'info',
        target: { type: 'user', id: u.id, label: u.email },
        details: { proof },
      });
      return {
        secret,
        issuer,
        account: u.email,
        expiresInSeconds: PENDING_MINUTES * 60,
        otpauthUri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/mfa/enroll/verify',
      summary: 'Confirm authenticator-app setup with a current code',
      tag: 'Auth',
      rateLimit: { max: 20, timeWindow: '1 minute', keyGenerator: perSession },
      body: z.object({
        code: z
          .string()
          .trim()
          .regex(/^\d{6}$/, 'Enter the 6-digit code'),
      }),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'change the authenticator');
      const u = await loadUser(a.userId);
      // Only the session that started the setup may confirm it: someone with just the password can't burn
      // the real user's setup with wrong codes.
      if (
        !u?.mfa_pending_secret_enc ||
        !u.mfa_pending_expires_at ||
        new Date(u.mfa_pending_expires_at) < new Date() ||
        u.mfa_pending_session_id !== a.sessionId
      ) {
        throw new AppError(
          'VALIDATION_FAILED',
          'Setup expired or was not started. Start the authenticator setup again.',
        );
      }
      const secret = await keys.decrypt(u.tenant_id, 'user.mfa_pending', u.mfa_pending_secret_enc);
      const step = verifyTotp(secret, body.code);
      if (step === null) {
        // Atomic count (concurrent wrong codes can't exceed the budget).
        const r = await db.one<{ n: number }>(
          `UPDATE users SET mfa_pending_attempts = mfa_pending_attempts + 1 WHERE id = $1 RETURNING mfa_pending_attempts AS n`,
          [u.id],
        );
        const n = r?.n ?? MAX_ATTEMPTS;
        await audit.record({
          ...auditBase(req),
          action: 'user.mfa_enrolled',
          result: 'failure',
          reason: 'wrong code while setting up the authenticator app',
          target: { type: 'user', id: u.id, label: u.email },
        });
        if (n >= MAX_ATTEMPTS)
          await db.query(
            `UPDATE users SET mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_pending_attempts = 0, mfa_pending_session_id = NULL WHERE id = $1`,
            [u.id],
          );
        throw new AppError(
          'VALIDATION_FAILED',
          n >= MAX_ATTEMPTS
            ? 'Too many wrong codes. Start the setup again.'
            : 'That code is not valid. Check the time on your phone and try the current code.',
          { fields: [{ path: 'code', message: 'Invalid code' }] },
        );
      }
      // Re-encrypt under the sign-in purpose (the purpose is bound into the ciphertext as AAD). The WHERE
      // clause on the pending ciphertext makes a concurrent restart of the setup win instead of us.
      const done = await db.query(
        `UPDATE users SET mfa_secret_enc = $3, mfa_enrolled = true, mfa_last_step = $2, mfa_failures = 0,
                      mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_pending_attempts = 0, mfa_pending_session_id = NULL, mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL, updated_at = now()
                    WHERE id = $1 AND mfa_pending_secret_enc = $4 RETURNING id`,
        [u.id, step, await keys.encrypt(u.tenant_id, 'user.mfa_secret', secret), u.mfa_pending_secret_enc],
      );
      if (done.length === 0) throw new AppError('CONFLICT', 'Setup was restarted elsewhere. Use the newest QR code.');
      // Deliberately NOT upgrading this session to MFA strength: it was established with the password only,
      // and a factor the session itself just created proves nothing more. The code counts from the next sign-in.
      await db.query(`UPDATE user_sessions SET mfa_setup_until = NULL WHERE user_id = $1`, [u.id]);
      const others = await signOutOthers(u.id, a.sessionId);
      await audit.record({
        ...auditBase(req),
        action: 'user.mfa_enrolled',
        result: 'success',
        target: { type: 'user', id: u.id, label: u.email },
        details: { method: 'totp', replaced: u.mfa_enrolled, otherSessionsSignedOut: others.length },
      });
      return { enrolled: true, otherSessionsSignedOut: others.length };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/auth/mfa',
      summary: 'Remove my authenticator app (requires a recent MFA sign-in)',
      tag: 'Auth',
    },
    async (req) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'change the authenticator');
      requireRecentStrongAuth(a, 'removing your authenticator app');
      const u = await loadUser(a.userId);
      if (!u?.mfa_enrolled) throw new AppError('NOT_FOUND', 'No authenticator app is set up.');
      await db.query(
        `UPDATE users SET mfa_secret_enc = NULL, mfa_enrolled = false, mfa_last_step = NULL, mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_pending_session_id = NULL, updated_at = now() WHERE id = $1`,
        [u.id],
      );
      const others = await signOutOthers(u.id, a.sessionId);
      await audit.record({
        ...auditBase(req),
        action: 'user.mfa_removed',
        result: 'success',
        target: { type: 'user', id: u.id, label: u.email },
        details: { method: 'totp', otherSessionsSignedOut: others.length },
      });
      return { enrolled: false };
    },
  );
}
