import type { Db } from '../db/index.ts';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { forgetBrowsers } from '../services/signInBrowsers.ts';
import { z } from 'zod';
import { keepOneSuperAdmin } from '../services/superAdmins.ts';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { SESSION_COOKIE, sessionCookieOpts, setCsrfCookie } from '../app.ts';
import type { AppDeps } from '../app.ts';
import type { Config } from '../config.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { endAppsOf, endAppSessions } from './directory.ts';
import {
  auditBase,
  requireAuth,
  requirePerm,
  route,
  type AuthContext,
  safeName,
  denyInEmergencySession,
} from '../lib/http.ts';
import { carryAccessSessions, createUserSession } from './auth.ts';
import { getSettings } from '../services/tenant.ts';
import { noteSignIn } from '../services/unusual.ts';

/**
 * Passkeys (WebAuthn) for the local identity provider.
 *
 *  - A passkey is a complete, phishing-resistant sign-in: user verification (PIN/biometric) is
 *    required, so it counts as `phishing_resistant` auth strength on its own.
 *  - Registering or removing a passkey needs a *recent* MFA-strength session, so a stolen
 *    password alone can never mint a phishing-resistant credential.
 *  - Challenges live in the database, expire after 5 minutes and are consumed atomically.
 *  - A signature counter that does not increase indicates a cloned authenticator: the sign-in is
 *    refused and a high-severity risk signal is raised.
 */

const CHALLENGE_TTL = "interval '5 minutes'";
const REAUTH_MINUTES = 30;

export function rp(config: Pick<Config, 'webOrigin' | 'publicUrl'>) {
  const web = new URL(config.webOrigin);
  return { id: web.hostname, origins: [...new Set([web.origin, new URL(config.publicUrl).origin])] };
}

export const credSchema = z
  .object({
    id: z.string().max(1024),
    rawId: z.string().max(1024),
    type: z.literal('public-key'),
    response: z.record(z.string(), z.unknown()),
    clientExtensionResults: z.record(z.string(), z.unknown()).optional(),
    authenticatorAttachment: z.string().optional(),
  })
  .passthrough();

function challengeOf(resp: { response: Record<string, unknown> }): string {
  try {
    const c = JSON.parse(Buffer.from(String(resp.response.clientDataJSON ?? ''), 'base64url').toString('utf8')) as {
      challenge?: string;
    };
    if (typeof c.challenge === 'string' && c.challenge.length <= 200) return c.challenge;
  } catch {
    /* fallthrough */
  }
  throw new AppError('VALIDATION_FAILED', 'The passkey response is malformed.');
}

interface Cred {
  id: string;
  user_id: string;
  tenant_id: string;
  credential_id: string;
  public_key: string;
  counter: string;
  transports: AuthenticatorTransport[];
}
/**
 * Take note of a use. The counter only ever goes up (or stays 0, where passkeys don't count). False: revoked meanwhile, or another
 * answer with this number came first. Of two at the same moment, one from a copy of the passkey, only one gets through.
 */
const countUse = async (db: Pick<Db, 'one'>, id: string, counter: number): Promise<boolean> =>
  !!(await db.one(
    `UPDATE webauthn_credentials SET counter = $2, last_used_at = now() WHERE id = $1 AND (counter < $2 OR (counter = 0 AND $2 = 0)) RETURNING id`,
    [id, counter],
  ));

/** Is this answer signed by this passkey, by the person themselves? Returns the new counter, or why not. A copied passkey raises a risk signal. */
async function checkAssertion(
  d: Pick<AppDeps, 'db' | 'config'>,
  cred: Cred,
  response: AuthenticationResponseJSON,
  challenge: string,
): Promise<{ counter: number } | { reason: string }> {
  const R = rp(d.config);
  let v;
  try {
    v = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge,
      expectedOrigin: R.origins,
      expectedRPID: R.id,
      requireUserVerification: true,
      // The counter is compared below, after the signature: the library compares it first, so anyone who knows a
      // credential id (not the key) could raise "cloned passkey" alarms against its owner.
      credential: {
        id: cred.credential_id,
        publicKey: Buffer.from(cred.public_key, 'base64url'),
        counter: 0,
        transports: cred.transports,
      },
    });
  } catch (e) {
    return { reason: (e as Error).message };
  }
  if (!v.verified) return { reason: 'signature not verified' };
  // A counter that does not go up means a copy of the passkey signs too (authenticators without a counter send 0).
  const stored = Number(cred.counter);
  const next = v.authenticationInfo.newCounter;
  if ((stored > 0 || next > 0) && next <= stored) {
    await d.db.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source)
                    SELECT $1,$2,$3,'passkey_clone','high',$4,'platform' WHERE NOT EXISTS (SELECT 1 FROM risk_signals WHERE tenant_id = $2 AND user_id = $3 AND kind = 'passkey_clone' AND status = 'open' AND description LIKE $5)`,
      [
        newId('risk'),
        cred.tenant_id,
        cred.user_id,
        `Passkey "${cred.id}" presented a non-increasing signature counter (possible cloned authenticator).`,
        `%"${cred.id}"%`,
      ],
    );
    return { reason: 'signature counter did not increase (possible cloned passkey)' };
  }
  return { counter: next };
}

/**
 * An app that wants a passkey each time it is opened. Without an answer: refuses with a challenge for this person, sign-in
 * session and app. With one: returns the passkey that signed it. The challenge works once, for 5 minutes.
 */
export async function confirmWithPasskey(
  d: Pick<AppDeps, 'db' | 'config'>,
  a: AuthContext,
  app: { id: string; name: string },
  answer?: z.infer<typeof credSchema>,
): Promise<string> {
  const { db } = d;
  const mine = await db.query<Cred>(`SELECT * FROM webauthn_credentials WHERE user_id = $1`, [a.userId]);
  if (!mine.length)
    throw new AppError(
      'PASSKEY_REQUIRED',
      `${app.name} asks for a passkey each time it is opened, and you have none yet. Add one under Security.`,
      { setup: true },
    );
  const ask = async (message: string): Promise<never> => {
    const options = await generateAuthenticationOptions({
      rpID: rp(d.config).id,
      userVerification: 'required',
      allowCredentials: mine.map((c) => ({ id: c.credential_id, transports: c.transports })),
    });
    await db.query(
      `DELETE FROM webauthn_challenges WHERE expires_at < now() OR (purpose = 'confirm' AND session_id = $1 AND application_id = $2)`,
      [a.sessionId, app.id],
    );
    await db.query(
      `INSERT INTO webauthn_challenges (id, challenge, purpose, user_id, session_id, application_id, expires_at) VALUES ($1,$2,'confirm',$3,$4,$5, now() + ${CHALLENGE_TTL})`,
      [newId('wch'), options.challenge, a.userId, a.sessionId, app.id],
    );
    throw new AppError('PASSKEY_REQUIRED', message, { options });
  };
  if (!answer) return ask(`${app.name} asks for your passkey each time it is opened.`);
  const response = answer as unknown as AuthenticationResponseJSON;
  const challenge = challengeOf(answer as never);
  const good = await db.one(
    `DELETE FROM webauthn_challenges WHERE challenge = $1 AND purpose = 'confirm' AND user_id = $2 AND session_id = $3 AND application_id = $4 AND expires_at > now() RETURNING id`,
    [challenge, a.userId, a.sessionId, app.id],
  );
  if (!good) return ask('That request expired. Use your passkey again.');
  const cred = mine.find((c) => c.credential_id === response.id);
  const r = cred ? await checkAssertion(d, cred, response, challenge) : { reason: 'not a passkey of this person' };
  // The counter only ever goes up; a passkey revoked at this very moment no longer counts.
  if ('reason' in r || !(await countUse(db, cred!.id, r.counter)))
    throw new AppError('ACCESS_DENIED', 'That passkey could not be used here. Use one of your own passkeys.');
  return cred!.id;
}

/** Sensitive credential management needs a recent sign-in at MFA strength or better. */
export function requireRecentStrongAuth(a: AuthContext, what = 'managing passkeys') {
  if (a.approval) return; // asked for after such a sign-in, and approved after another person's
  if (a.mfaVouched) {
    throw new AppError(
      'REAUTH_REQUIRED',
      `Your company's sign-in doesn't tell DNB when you used your second factor. Sign in with a passkey, or with your DNB password and a code, before ${what}.`,
    );
  }
  const ageMin = (Date.now() - new Date(a.sessionCreatedAt).getTime()) / 60_000;
  if (!['mfa', 'phishing_resistant'].includes(a.authStrength) || ageMin > REAUTH_MINUTES) {
    throw new AppError(
      'REAUTH_REQUIRED',
      `For your security, sign in again with MFA (within the last ${REAUTH_MINUTES} minutes) before ${what}.`,
    );
  }
}

export default async function passkeyRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;
  const R = rp(config);

  const consume = async (challenge: string, purpose: 'register' | 'authenticate') =>
    db.one<{ user_id: string | null; session_id: string | null }>(
      `DELETE FROM webauthn_challenges WHERE challenge = $1 AND purpose = $2 AND expires_at > now() RETURNING user_id, session_id`,
      [challenge, purpose],
    );
  const store = async (
    challenge: string,
    purpose: 'register' | 'authenticate',
    userId?: string,
    sessionId?: string,
  ) => {
    await db.query(`DELETE FROM webauthn_challenges WHERE expires_at < now()`);
    await db.query(
      `INSERT INTO webauthn_challenges (id, challenge, purpose, user_id, session_id, expires_at) VALUES ($1,$2,$3,$4,$5, now() + ${CHALLENGE_TTL})`,
      [newId('wch'), challenge, purpose, userId ?? null, sessionId ?? null],
    );
  };

  /**
   * The first passkey of someone who can't sign in strongly yet: their account came from a provider that doesn't report a second
   * factor (Google). IT hands out a setup link after an identity check; it opens a window of 10 minutes in this session.
   */
  const firstWithLink = async (a: AuthContext) =>
    !!(await db.one(
      `SELECT 1 FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1 AND s.mfa_setup_until > now() AND u.password_hash IS NULL AND NOT u.mfa_enrolled
    AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)`,
      [a.sessionId],
    ));
  // ---- Registration (signed-in user adds a passkey) ------------------------------------------
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/passkeys/register/options',
      summary: 'Start adding a passkey (needs a recent MFA sign-in)',
      tag: 'Passkeys',
    },
    async (req) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'register passkeys');
      if (!(await firstWithLink(a))) requireRecentStrongAuth(a);
      const existing = await db.query<{ credential_id: string; transports: AuthenticatorTransport[] }>(
        `SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = $1`,
        [a.userId],
      );
      if (existing.length >= 10)
        throw new AppError('CONFLICT', 'You already have 10 passkeys. Remove one before adding another.');
      const options = await generateRegistrationOptions({
        rpName: 'Do Not Believe Access',
        rpID: R.id,
        userName: a.email,
        userDisplayName: a.displayName,
        userID: new TextEncoder().encode(a.userId),
        attestationType: 'none',
        excludeCredentials: existing.map((c) => ({ id: c.credential_id, transports: c.transports })),
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      });
      await store(options.challenge, 'register', a.userId, a.sessionId);
      return options;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/passkeys/register/verify',
      summary: 'Finish adding a passkey',
      tag: 'Passkeys',
      body: z.object({ response: credSchema, name: safeName(60).default('Passkey') }),
    },
    async (req, reply, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'register passkeys');
      if (!(await firstWithLink(a))) requireRecentStrongAuth(a);
      const challenge = challengeOf(body.response as never);
      const ch = await consume(challenge, 'register');
      if (!ch || ch.user_id !== a.userId || ch.session_id !== a.sessionId)
        throw new AppError('VALIDATION_FAILED', 'This passkey request expired. Start again.');
      let v;
      try {
        v = await verifyRegistrationResponse({
          response: body.response as unknown as RegistrationResponseJSON,
          expectedChallenge: challenge,
          expectedOrigin: R.origins,
          expectedRPID: R.id,
          requireUserVerification: true,
        });
      } catch (e) {
        await audit.record({
          ...auditBase(req),
          action: 'passkey.registered',
          result: 'failure',
          target: { type: 'user', id: a.userId, label: a.email },
          reason: (e as Error).message,
        });
        throw new AppError('VALIDATION_FAILED', 'Your browser returned a passkey we could not verify. Try again.');
      }
      if (!v.verified || !v.registrationInfo)
        throw new AppError('VALIDATION_FAILED', 'The passkey could not be verified.');
      const { credential, credentialDeviceType, credentialBackedUp } = v.registrationInfo;
      const id = newId('pk');
      // With the person's row locked: a reset or "sign out everywhere" that finished meanwhile has ended this session, and must
      // not find a new passkey behind it.
      await db.tx(async (t) => {
        await t.query(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, [a.userId]);
        if (!(await t.one(`SELECT 1 FROM user_sessions WHERE id = $1 AND revoked_at IS NULL`, [a.sessionId])))
          throw new AppError('UNAUTHENTICATED', 'You were signed out meanwhile. Please sign in again.');
        if (
          ((
            await t.one<{ n: number }>(`SELECT count(*)::int AS n FROM webauthn_credentials WHERE user_id = $1`, [
              a.userId,
            ])
          )?.n ?? 0) >= 10
        )
          throw new AppError('CONFLICT', 'You already have 10 passkeys. Remove one before adding another.');
        await t.query(
          `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, transports, device_type, backed_up, name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [
            id,
            a.tenantId,
            a.userId,
            credential.id,
            Buffer.from(credential.publicKey).toString('base64url'),
            credential.counter,
            JSON.stringify(credential.transports ?? []),
            credentialDeviceType,
            credentialBackedUp,
            body.name,
          ],
        );
      });
      await db.query(`UPDATE users SET invite_token_hash = NULL WHERE id = $1 AND guest`, [a.userId]); // a guest's link has done its work
      await audit.record({
        ...auditBase(req),
        action: 'passkey.registered',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
        details: { passkeyId: id, name: body.name, deviceType: credentialDeviceType, backedUp: credentialBackedUp },
      });
      reply.status(201);
      return { id, name: body.name };
    },
  );

  // ---- Authentication (passwordless sign-in or step-up) --------------------------------------
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/passkeys/login/options',
      summary: 'Start signing in with a passkey',
      tag: 'Passkeys',
      auth: 'none',
      rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
    },
    async () => {
      // Discoverable credentials: the authenticator picks the account, so no username is revealed.
      const options = await generateAuthenticationOptions({
        rpID: R.id,
        userVerification: 'required',
        allowCredentials: [],
      });
      await store(options.challenge, 'authenticate');
      return options;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/passkeys/login/verify',
      summary: 'Finish signing in with a passkey (phishing-resistant session)',
      tag: 'Passkeys',
      auth: 'none',
      rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' },
      body: z.object({ response: credSchema }),
    },
    async (req, reply, { body }) => {
      const resp = body.response as unknown as AuthenticationResponseJSON;
      const challenge = challengeOf(body.response as never);
      const fail = async (
        reason: string,
        userId?: string,
        email?: string,
        message = 'That passkey could not be used to sign in.',
      ) => {
        metrics.failedLogins.inc({ reason: 'passkey' });
        const tenantId = userId
          ? (await db.one<{ tenant_id: string }>('SELECT tenant_id FROM users WHERE id = $1', [userId]))?.tenant_id
          : undefined;
        if (tenantId)
          await audit.record({
            tenantId,
            actor: { type: 'user', id: userId, label: email },
            action: 'auth.login',
            result: 'failure',
            reason,
            sourceIp: req.clientIp,
            requestId: req.id,
            target: { type: 'user', id: userId, label: email },
            details: { method: 'passkey' },
          });
        throw new AppError('INVALID_CREDENTIALS', message);
      };
      if (!(await consume(challenge, 'authenticate')))
        await fail('challenge expired or reused', undefined, undefined, 'This sign-in request expired. Try again.');
      const cred = await db.one<{
        id: string;
        user_id: string;
        tenant_id: string;
        credential_id: string;
        public_key: string;
        counter: string;
        transports: AuthenticatorTransport[];
        email: string;
        status: string;
        guest: boolean;
        deleted_at: Date | null;
      }>(
        `SELECT c.*, u.email, u.status, u.guest, u.deleted_at FROM webauthn_credentials c JOIN users u ON u.id = c.user_id WHERE c.credential_id = $1 AND c.tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
        [resp.id],
      );
      if (!cred) return fail('unknown credential');
      if (cred.status !== 'active' || cred.deleted_at)
        return fail('user not active', cred.user_id, cred.email, 'Your account is not active.');
      // The password lockout does not block passkeys: anyone can lock an account by typing wrong passwords,
      // and a passkey (user-verified, phishing-resistant, not guessable) proves the real user is here.
      // SSO-only tenants: a passkey may step up an existing session of the same user, but never start one
      // (otherwise IdP deprovisioning would not stop a local passkey holder).
      // Guests aren't in the organization's provider: their passkey is their sign-in, and ends with their account.
      const ssoOnly = !cred.guest && !(await getSettings(db, cred.tenant_id)).localLoginEnabled;
      if (ssoOnly && req.auth?.userId !== cred.user_id) {
        return fail(
          'passkey sign-in disabled (SSO-only tenant)',
          cred.user_id,
          cred.email,
          "Sign in with your organization's single sign-on first, then use your passkey to verify.",
        );
      }
      const v = await checkAssertion(app.deps, cred, resp, challenge);
      if ('reason' in v) return fail(v.reason, cred.user_id, cred.email);
      // A step-up from a signed-in browser must stay that person: never switch to whoever's passkey was picked
      // (shared computers list several). To use another account, sign out first.
      if (req.auth?.state === 'active' && req.auth.userId !== cred.user_id) {
        throw new AppError(
          'CONFLICT',
          `You are signed in as ${req.auth.email}. That passkey belongs to another account: sign out first to use it.`,
          { reason: 'OTHER_ACCOUNT' },
        );
      }
      // Under a lock on the person: a reset, revocation or disabling that finished while the signature was checked wins.
      const s = await db.tx(async (t) => {
        if (
          !(await t.one(`SELECT 1 FROM users WHERE id = $1 AND status = 'active' AND deleted_at IS NULL FOR UPDATE`, [
            cred.user_id,
          ]))
        )
          return null;
        // Another sign-in with it may have come first: the counter only ever goes up (or stays 0, where passkeys don't count).
        if (!(await countUse(t, cred.id, v.counter))) return null;
        if (req.auth) await t.query('UPDATE user_sessions SET revoked_at = now() WHERE id = $1', [req.auth.sessionId]); // rotate
        return createUserSession(t, {
          tenantId: cred.tenant_id,
          userId: cred.user_id,
          authStrength: 'phishing_resistant',
          state: 'active',
          ip: req.clientIp,
          ua: req.headers['user-agent'],
          ttlMinutes: config.sessionTtlMinutes,
        });
      });
      if (!s) return fail('passkey removed or account disabled meanwhile', cred.user_id, cred.email);
      // Single sign-on only: a step-up doesn't start the clock again, or a passkey could keep a session alive for ever without
      // the provider being asked.
      if (ssoOnly && req.auth)
        await db.query(
          `UPDATE user_sessions SET expires_at = LEAST(expires_at, (SELECT o.expires_at FROM user_sessions o WHERE o.id = $2)) WHERE id = $1`,
          [s.id, req.auth.sessionId],
        );
      if (req.auth?.userId === cred.user_id) await carryAccessSessions(db, req.auth.sessionId, s.id); // a step-up keeps the person's tunnels
      issue(reply, config, s.token);
      if (req.auth?.userId !== cred.user_id)
        await noteSignIn(app.deps, req, reply, { tenantId: cred.tenant_id, userId: cred.user_id, email: cred.email }); // a step-up is no new sign-in
      // The password lock stays: it doesn't block passkeys, and clearing it would give whoever guesses passwords five more tries.
      await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [cred.user_id]);
      metrics.logins.inc({ method: 'passkey' });
      await audit.record({
        tenantId: cred.tenant_id,
        actor: { type: 'user', id: cred.user_id, label: cred.email },
        action: req.auth?.userId === cred.user_id ? 'auth.step_up' : 'auth.login',
        result: 'success',
        sourceIp: req.clientIp,
        requestId: req.id,
        target: { type: 'user', id: cred.user_id, label: cred.email },
        details: { method: 'passkey', authStrength: 'phishing_resistant', passkeyId: cred.id },
      });
      return { ok: true, authStrength: 'phishing_resistant' };
    },
  );

  // ---- Self-service management --------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/auth/passkeys', summary: 'My passkeys', tag: 'Passkeys' }, async (req) => {
    const a = requireAuth(req);
    return {
      items: await db.query(
        `SELECT id, name, device_type, backed_up, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at`,
        [a.userId],
      ),
      reauthMinutes: REAUTH_MINUTES,
      withoutPassword: !(await db.one(`SELECT 1 FROM users WHERE id = $1 AND password_hash IS NOT NULL`, [a.userId])),
    };
  });

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/auth/passkeys/:id',
      summary: 'Remove one of my passkeys (needs a recent MFA sign-in)',
      tag: 'Passkeys',
    },
    async (req) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'remove passkeys');
      requireRecentStrongAuth(a);
      // A passkey can be the only way in for the only super admin.
      const r = await keepOneSuperAdmin(db, a.tenantId, (t) =>
        t.one<{ name: string }>(`DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2 RETURNING name`, [
          req.params.id,
          a.userId,
        ]),
      );
      if (!r) throw notFound('Passkey');
      // Sign-ins made with it end too (a session doesn't record which passkey made it: all passkey sign-ins but this one).
      const ended = await db.query(
        `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND auth_strength = 'phishing_resistant' AND id <> $2 RETURNING id`,
        [a.userId, a.sessionId],
      );
      await endAppsOf(db, ended as { id: string }[], a.userId, 'passkey removed');
      await audit.record({
        ...auditBase(req),
        action: 'passkey.removed',
        result: 'success',
        target: { type: 'user', id: a.userId, label: a.email },
        details: { passkeyId: req.params.id, name: r.name, sessionsEnded: ended.length },
      });
      return { ok: true };
    },
  );

  // ---- Admin ----------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/users/:id/passkeys/:pid',
      summary: "Revoke a user's passkey",
      tag: 'Users',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      denyInEmergencySession(a, 'revoke passkeys');
      requireRecentStrongAuth(a, "revoking someone's passkey");
      if (
        !a.roles.includes('super_admin') &&
        (await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key = 'super_admin'`, [
          req.params.id,
        ]))
      ) {
        throw new AppError('FORBIDDEN', 'Only super admins can change or remove another super admin.');
      }
      const r = await keepOneSuperAdmin(db, a.tenantId, (t) =>
        t.one<{ name: string; email: string }>(
          `DELETE FROM webauthn_credentials c USING users u WHERE c.id = $1 AND c.user_id = $2 AND c.tenant_id = $3 AND u.id = c.user_id RETURNING c.name, u.email`,
          [req.params.pid, req.params.id, a.tenantId],
        ),
      );
      if (!r) throw notFound('Passkey');
      // A revoked passkey (lost, stolen) must not leave its sign-ins running: sign the person out everywhere, as an
      // authenticator reset does.
      const ended = await db.query(
        `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING id`,
        [req.params.id],
      );
      await endAppSessions(db, req.params.id!, a.userId, 'passkey revoked');
      await forgetBrowsers(db, req.params.id!); // the lost computer is a stranger again for password guesses and the lock
      await audit.record({
        ...auditBase(req),
        action: 'passkey.revoked',
        result: 'success',
        target: { type: 'user', id: req.params.id, label: r.email },
        details: { passkeyId: req.params.pid, name: r.name, sessionsRevoked: ended.length },
      });
      return { ok: true, sessionsRevoked: ended.length };
    },
  );
}

function issue(reply: FastifyReply, config: Config, token: string) {
  reply.setCookie(SESSION_COOKIE, token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
  setCsrfCookie(reply, config);
}
