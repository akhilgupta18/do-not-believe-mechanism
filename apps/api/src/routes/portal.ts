/** What a person sees after signing in: their apps, opening one, and what they have open. */
import { type SignInRow, type SshSettings, type DatabaseSettings, loadSignIn } from '../services/signIn/settings.ts';
import type { Decision } from '@dnb/policy';
import type { FastifyInstance } from 'fastify';
import { portalAccess, currentDevice } from '../services/proxy/access.ts';
import { route, requireAuth, auditBase } from '../lib/http.ts';
import { loadUserFacts, type AppFacts } from '../services/context.ts';
import { getSettings } from '../services/tenant.ts';
import { isGranted } from '../services/access.ts';
import { appHealth } from '../services/appHealth.ts';
import { z } from 'zod';
import { CONNECT_CHALLENGE, newToken, sha256, connectCode, normalizeConnectCode } from '../lib/crypto.ts';
import { credSchema, confirmWithPasskey } from './passkeys.ts';
import { notFound, AppError } from '../lib/errors.ts';
import { safeRelativePath } from '../services/proxy/rules.ts';
import { appOrigin } from '../config.ts';

const LOCAL_PORT: Record<string, number> = {
  ssh: 2222,
  database: 15432,
  kubernetes: 16443,
  tcp: 18443,
  generic: 18443,
};

const USAGE: Record<string, (port: number) => string> = {
  ssh: (p) => `ssh -p ${p} <your-username>@127.0.0.1`,
  database: (p) => `psql "host=127.0.0.1 port=${p} dbname=<database> user=<user>"`,
  kubernetes: (p) => `kubectl --server https://127.0.0.1:${p} --tls-server-name <api-server-name> get pods`,
  tcp: (p) => `Connect your client to 127.0.0.1:${p}`,
  generic: (p) => `Connect your client to 127.0.0.1:${p}`,
};

/** For the person: how they are signed in, and whether someone sees it. */
const signInView = (s: SignInRow) => ({
  kind: s.kind,
  recorded: s.record,
  watched: s.watch,
  ...(s.kind === 'kubernetes'
    ? {}
    : s.kind === 'ssh'
      ? { logins: (s.settings as SshSettings).logins }
      : { database: (s.settings as DatabaseSettings).database }),
});

/** DNB signs in itself: no key or password to mention, and the logins that work. */
function signedInUsage(s: SignInRow, alias: string, port: number): string {
  if (s.kind === 'ssh')
    return `ssh -p ${port} -o HostKeyAlias=dnb-${alias} ${(s.settings as SshSettings).logins[0]}@127.0.0.1`;
  if (s.kind === 'kubernetes') return `kubectl --kubeconfig /dev/null --server http://127.0.0.1:${port} get pods`;
  const { database } = s.settings as DatabaseSettings;
  return s.kind === 'mysql'
    ? `mysql -h 127.0.0.1 -P ${port}${database ? ` ${database}` : ''}`
    : `psql "host=127.0.0.1 port=${port} dbname=${database}"`;
}

const ERROR_FOR: Partial<Record<Decision['code'], string>> = {
  MFA_REQUIRED: 'MFA_REQUIRED',
  STEP_UP_REQUIRED: 'MFA_REQUIRED',
  DEVICE_NOT_REGISTERED: 'DEVICE_POSTURE_FAILED',
  DEVICE_UNMANAGED: 'DEVICE_POSTURE_FAILED',
  DEVICE_POSTURE_FAILED: 'DEVICE_POSTURE_FAILED',
  CONNECTOR_UNAVAILABLE: 'CONNECTOR_UNAVAILABLE',
};

/** End-user-safe view of a decision: reasons and remediation, never the policy trace. */
export const publicDecision = (d: Decision) => ({
  outcome: d.outcome,
  code: d.code,
  reasons: d.reasons,
  remediation: d.remediation,
  obligations: d.obligations,
});

export default async function portalRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config } = d;
  const { browserCertificateProblem, decideFor, createAccessSession } = portalAccess(d);

  // ---- Portal APIs ------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/me',
      summary: 'Portal home: user, device status and required actions',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      const user = await loadUserFacts(db, a.tenantId, a.userId);
      const device = await currentDevice(d, req, a.userId);
      const checks = device
        ? await db.one<{ checks: unknown }>(
            `SELECT checks FROM device_posture_checks WHERE device_id = $1 ORDER BY created_at DESC LIMIT 1`,
            [device.id],
          )
        : undefined;
      const actions: { kind: string; title: string; description: string }[] = [];
      if (user?.guest?.restricted) {
        /* works without a device of ours, and can't register one */
      } else if (!device)
        actions.push({
          kind: 'register_device',
          title: 'Register this device',
          description: 'Many apps require a registered device. It takes under a minute.',
        });
      else if (device.posture_status === 'blocked')
        actions.push({
          kind: 'fix_posture',
          title: 'Fix your device posture',
          description: 'Some security checks failed on this device. See "My device" for steps.',
        });
      else if (device.posture_status === 'warning')
        actions.push({
          kind: 'review_posture',
          title: 'Review device warnings',
          description: 'Your device passed required checks but has warnings.',
        });
      const settings = await getSettings(db, a.tenantId);
      // How THIS person can get past an MFA requirement. Signing in again helps only with an authenticator app
      // already set up: for anyone else it would lead straight back here.
      let verifyWith: 'sign_in' | 'passkey' | 'setup' | 'sso' | undefined;
      if (a.authStrength === 'none') verifyWith = 'setup'; // a guest who came through the link and has no passkey yet
      if (a.authStrength === 'password') {
        const f = await db.one<{ mfa_enrolled: boolean; local: boolean; passkeys: number }>(
          `SELECT mfa_enrolled, password_hash IS NOT NULL AS local, (SELECT count(*)::int FROM webauthn_credentials w WHERE w.user_id = users.id) AS passkeys FROM users WHERE id = $1`,
          [a.userId],
        );
        const local = !!f?.local && settings.localLoginEnabled;
        verifyWith = local && f?.mfa_enrolled ? 'sign_in' : f?.passkeys ? 'passkey' : local ? 'setup' : 'sso';
        actions.push({
          kind: 'mfa',
          ...{
            sign_in: {
              title: 'Sign in with MFA',
              description: 'You signed in with a password only. Apps that need MFA will ask you to verify.',
            },
            passkey: {
              title: 'Verify with your passkey',
              description: 'You signed in without a second factor. Apps that need MFA will ask for your passkey.',
            },
            setup: {
              title: 'Set up MFA',
              description: 'You have no authenticator app yet. Apps that need MFA stay closed until you set one up.',
            },
            sso: {
              title: 'Sign in with MFA',
              description:
                "Your organization's sign-in did not confirm a second factor. Sign in again and complete MFA there; if you are not asked for it, contact your IT team.",
            },
          }[verifyWith],
        });
      }
      const recoveryUntil =
        user?.recovery_until && new Date(user.recovery_until) > new Date()
          ? new Date(user.recovery_until).toISOString()
          : null;
      return {
        recoveryUntil,
        guest: user?.guest ? { until: user.guest.until, restricted: user.guest.restricted } : null,
        user: {
          id: a.userId,
          email: a.email,
          displayName: a.displayName,
          groups: Object.values(user?.groupNames ?? {}),
          authStrength: a.authStrength,
        },
        device: device
          ? {
              id: device.id,
              name: device.name,
              osType: device.os_type,
              osVersion: device.os_version,
              managed: device.managed,
              posture: device.posture_status,
              failedChecks: device.failed_checks,
              lastCheckinAt: device.last_checkin_at,
              checks: checks?.checks ?? [],
            }
          : null,
        requiredActions: actions,
        supportContact: settings.supportContact,
        verifyWith,
        demoCountry: config.demoMode ? (req.cookies.dnb_demo_country ?? null) : undefined,
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/apps',
      summary: 'Apps for the current user with live access status',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      // With how DNB signs in to each, in the same question: this page is what everybody opens, again and again. Never the secret.
      const apps = await db.query<
        AppFacts & { description: string; icon: string; environment: string; sign_in: SignInRow | null }
      >(
        `SELECT ap.*, to_jsonb(s) - 'secret_enc' AS sign_in FROM applications ap LEFT JOIN app_sign_in s ON s.application_id = ap.id AND s.tenant_id = ap.tenant_id WHERE ap.tenant_id = $1 AND ap.status = 'published' AND ap.deleted_at IS NULL ORDER BY ap.name`,
        [a.tenantId],
      );
      const device = await currentDevice(d, req, a.userId); // once, not once per app
      const guest = !!(await loadUserFacts(db, a.tenantId, a.userId))?.guest;
      const open = new Map(
        (
          await db.query<{
            id: string;
            application_id: string;
            status: string;
            minutes: number;
            expires_at: Date | null;
          }>(
            `SELECT id, application_id, status, minutes, expires_at FROM access_requests WHERE tenant_id = $1 AND user_id = $2 AND status IN ('pending', 'approved')`,
            [a.tenantId, a.userId],
          )
        ).map((r) => [
          r.application_id,
          {
            id: r.id,
            status: r.status,
            minutes: r.minutes,
            expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
          },
        ]),
      );
      const items = [];
      for (const ap of apps) {
        const { decision } = await decideFor(req, a, ap, 'connect', false, device);
        const entitled = !['NOT_ENTITLED', 'EXPLICIT_DENY'].includes(decision.code);
        // An app this person can't open and can't ask for is none of their business (its name, owner team, sensitivity).
        if (!entitled && (!ap.requests_enabled || guest)) continue;
        items.push({
          // An MCP server: nothing for a person to open, but they may lend an agent their access to it.
          agentsOnly: !!ap.mcp,
          // DNB signs in to it, so it opens in the browser too.
          ...(entitled && ap.sign_in && ap.sign_in.kind !== 'kubernetes' ? { browser: signInView(ap.sign_in) } : {}),
          id: ap.id,
          name: ap.name,
          description: ap.description,
          icon: ap.icon,
          appType: ap.app_type,
          sensitivity: ap.sensitivity,
          environment: ap.environment,
          alias: ap.public_alias,
          entitled,
          status: isGranted(decision)
            ? 'available'
            : ['REQUIRE_MFA', 'REQUIRE_STEP_UP', 'REQUIRE_MANAGED_DEVICE'].includes(decision.outcome) ||
                ['DEVICE_POSTURE_FAILED', 'DEVICE_NOT_REGISTERED'].includes(decision.code)
              ? 'action_required'
              : decision.code === 'CONNECTOR_UNAVAILABLE'
                ? 'unavailable'
                : 'denied',
          decision: publicDecision(decision),
          ...(entitled ? { health: await appHealth(d, ap) } : {}),
          // Just-in-time access: whether the person may ask, and their open request or temporary access.
          requests: ap.requests_enabled && !guest ? { maxMinutes: ap.request_max_minutes ?? 480 } : null,
          request: open.get(ap.id) ?? null,
        });
      }
      return { items };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/apps/:id/access',
      summary: 'Request access to an app (policy decision point + session creation)',
      tag: 'Portal',
      body: z.object({
        action: z.enum(['connect', 'read', 'write']).default('connect'),
        next: z.string().max(2000).optional(),
        /** dnb connect: the hash of the dnb client's secret (base64url SHA-256), from the link the client printed. */
        connect: z
          .string()
          .regex(CONNECT_CHALLENGE, 'Not a dnb connect link: run dnb connect again and open the link it prints.')
          .optional(),
        /** Open it here, in the browser: a terminal or a SQL page, for apps DNB signs in to. */
        browser: z.boolean().optional(),
        /** The passkey's answer to `details.options` of PASSKEY_REQUIRED, for apps that ask each time. */
        passkey: credSchema.optional(),
      }),
    },
    async (req, reply, { body }) => {
      const a = requireAuth(req);
      const ap = await db.one<AppFacts>(
        `SELECT * FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!ap) throw notFound('Application');
      if (ap.mcp)
        throw new AppError(
          'ACCESS_DENIED',
          `${ap.name} is for AI agents: there is nothing to open. You can let an agent use it for you under AI agents.`,
        );
      const { decision, device } = await decideFor(req, a, ap, body.action);
      if (!isGranted(decision)) {
        const code = ERROR_FOR[decision.code] ?? 'ACCESS_DENIED';
        throw new AppError(
          code as 'ACCESS_DENIED',
          decision.reasons.at(-1) ?? 'Access denied.',
          publicDecision(decision),
          decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403,
        );
      }
      const port = LOCAL_PORT[ap.app_type] ?? 18443;
      const signIn = ap.app_type === 'web' ? undefined : await loadSignIn(db, ap.id);
      const usage =
        (signIn ? signedInUsage(signIn, ap.public_alias, port) : USAGE[ap.app_type]?.(port)) ??
        `Point your client at 127.0.0.1:${port}`;
      const own = signIn ? { signIn: signInView(signIn) } : {};
      if (body.browser && (!signIn || signIn.kind === 'kubernetes'))
        throw new AppError('CONFLICT', `${ap.name} can't be opened in the browser: there is no page for it.`);
      // Native TCP without the client's link: nothing to redeem yet. The dnb client starts (it holds a secret of its own),
      // the person opens the link it prints, and only that client can redeem the code then shown.
      if (ap.app_type !== 'web' && !body.connect && !body.browser) {
        const start = `connect ${ap.public_alias} --local-port ${port} --url ${config.publicUrl}`;
        return {
          decision: publicDecision(decision),
          launch: {
            kind: ap.app_type,
            step: 'start',
            localPort: port,
            usage,
            ...own,
            command: `dnb ${start}`,
            ...(config.demoMode ? { demoCommand: `npm run dnb -- ${start}` } : {}),
          },
        };
      }
      // A database or SSH connection never shows the browser again, so the proof is asked for here, before its code is given out.
      // (Web apps are asked on their own address, on every request.)
      if (ap.app_type !== 'web' && (await getSettings(db, a.tenantId)).posture.requireBrowserCertificate) {
        const problem = await browserCertificateProblem(req, a.tenantId, device);
        if (problem) {
          await audit.record({
            ...auditBase(req),
            action: 'access.browser_certificate_refused',
            result: 'denied',
            target: { type: 'application', id: ap.id, label: ap.name },
            deviceId: device?.id ?? null,
            reason: problem,
          });
          throw new AppError(
            'DEVICE_POSTURE_FAILED',
            'This browser could not prove it runs on your enrolled device (no matching device certificate). Use a browser on the device you enrolled; if you just renewed or enrolled it, restart the browser.',
          );
        }
      }
      // Last, when nothing else stands in the way. An emergency account has no passkey, and opens only apps in emergency mode.
      const passkeyId =
        ap.confirm_sessions && !a.breakGlass ? await confirmWithPasskey(d, a, ap, body.passkey) : undefined;
      const sessionId = await createAccessSession(req, a, ap, decision, device?.id ?? null, passkeyId);
      reply.status(201);
      let launch: Record<string, unknown>;
      if (ap.app_type === 'web') {
        // One-time, 60-second launch code: exchanged on the app's own origin for a host-only cookie.
        const code = newToken('dnbl');
        await db.query(
          `UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '60 seconds' WHERE id = $1`,
          [sessionId, sha256(code)],
        );
        const next = safeRelativePath(body.next) ?? '/';
        launch = {
          kind: 'web',
          url: `${appOrigin(config, ap.public_alias)}/__dnb/start?code=${encodeURIComponent(code)}&next=${encodeURIComponent(next)}`,
        };
      } else if (body.browser) {
        // For the page that asked, in this sign-in session (routes/tunnel.ts).
        const ticket = newToken('dnbb');
        await db.query(
          `UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '60 seconds' WHERE id = $1`,
          [sessionId, sha256(ticket)],
        );
        launch = { kind: ap.app_type, step: 'browser', ticket, ...own };
      } else {
        // Native TCP: a 5-minute single-use code, typed into the dnb client that printed the link. It is redeemed only
        // together with that client's secret, so a code seen by someone else (a chat, a screen share) is useless.
        const code = connectCode();
        await db.query(
          `UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '5 minutes', launch_challenge = $3 WHERE id = $1`,
          [sessionId, sha256(normalizeConnectCode(code)), body.connect],
        );
        launch = { kind: ap.app_type, step: 'code', code, expiresInSeconds: 300, localPort: port, usage, ...own };
      }
      return { sessionId, decision: publicDecision(decision), launch };
    },
  );

  route(
    app,
    { method: 'GET', url: '/api/portal/sessions', summary: 'My recent app sessions', tag: 'Portal' },
    async (req) => {
      const a = requireAuth(req);
      return {
        items: await db.query(
          `SELECT s.id, s.outcome, s.created_at, s.expires_at, s.terminated_at, s.termination_reason, ap.name AS app_name, ap.id AS app_id FROM access_sessions s JOIN applications ap ON ap.id = s.application_id WHERE s.user_id = $1 ORDER BY s.created_at DESC LIMIT 25`,
          [a.userId],
        ),
      };
    },
  );

  route(
    app,
    { method: 'POST', url: '/api/portal/sessions/:id/terminate', summary: 'End one of my app sessions', tag: 'Portal' },
    async (req) => {
      const a = requireAuth(req);
      const s = await db.one(
        `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'ended by user' WHERE id = $1 AND user_id = $2 AND terminated_at IS NULL RETURNING id`,
        [req.params.id, a.userId],
      );
      if (!s) throw notFound('Session');
      await audit.record({
        ...auditBase(req),
        action: 'session.terminated',
        result: 'success',
        target: { type: 'access_session', id: req.params.id },
        reason: 'ended by user',
      });
      return { ok: true };
    },
  );

  // Where this person is signed in, so that they can spot and end what isn't theirs.
  route(
    app,
    { method: 'GET', url: '/api/portal/sign-ins', summary: 'Where I am signed in', tag: 'Portal' },
    async (req) => {
      const a = requireAuth(req);
      return {
        items: await db.query(
          `SELECT id, ip, user_agent, created_at, last_seen_at, id = $2 AS current FROM user_sessions
            WHERE user_id = $1 AND state = 'active' AND revoked_at IS NULL AND expires_at > now() AND last_seen_at > now() - make_interval(mins => $3)
            ORDER BY id = $2 DESC, last_seen_at DESC LIMIT 100`,
          [a.userId, a.sessionId, config.sessionIdleMinutes],
        ),
      };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/sign-ins/end',
      summary: 'End one of my other sign-ins, or all of them, with what was opened there',
      tag: 'Portal',
      body: z.object({ id: z.string().max(60).optional() }).prefault({}),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      const ended = await db.tx(async (t) => {
        const gone = await t.query<{ id: string }>(
          `UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND ($3::text IS NULL OR id = $3) AND revoked_at IS NULL AND expires_at > now() RETURNING id`,
          [a.userId, a.sessionId, body.id ?? null],
        );
        await t.query(
          `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'ended by user' WHERE user_session_id = ANY($1::text[]) AND terminated_at IS NULL`,
          [gone.map((g) => g.id), a.userId],
        );
        return gone.length;
      });
      if (body.id && !ended) throw notFound('Sign-in');
      if (ended)
        await audit.record({
          ...auditBase(req),
          action: 'user.sign_ins_ended',
          result: 'success',
          target: { type: 'user', id: a.userId, label: a.email },
          details: { ended },
        });
      return { ended };
    },
  );

  if (config.demoMode) {
    route(
      app,
      {
        method: 'POST',
        url: '/api/portal/demo-location',
        summary: 'DEMO ONLY: pretend to connect from another country',
        tag: 'Demo',
        body: z.object({
          country: z
            .string()
            .regex(/^[A-Za-z]{2}$/)
            .nullable(),
        }),
      },
      async (req, reply, { body }) => {
        requireAuth(req);
        if (body.country)
          reply.setCookie('dnb_demo_country', body.country.toUpperCase(), {
            path: '/',
            httpOnly: true,
            sameSite: 'lax',
          });
        else reply.clearCookie('dnb_demo_country', { path: '/' });
        return { ok: true };
      },
    );
  }
}
