/** The way to the apps: every request of a browser or an agent is checked here, and only then goes through the connector. */
import { Recent } from '../lib/recent.ts';
import { envNumber, appOrigin, aliasFromHost } from '../config.ts';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { portalAccess, country } from '../services/proxy/access.ts';
import { Unread } from '../services/bandwidth.ts';
import { WebStreamAgents, wholeOrError } from '../services/webStream.ts';
import { IdleCheck } from '../services/idle.ts';
import { type Decision, type McpRules, parseRpc, decideMcp, filterToolsAnswer } from '@dnb/policy';
import {
  headerKey,
  overridesMethod,
  MAX_UPLOAD,
  readUpTo,
  SIGNED_BODY_LIMIT,
  bodyOverridePattern,
  hiddenBody,
  METHOD_OVERRIDE_REFUSED,
  limitBytes,
  refuseBodyOverride,
} from '../services/proxy/body.ts';
import { authCache } from '../services/authCache.ts';
import { type DeviceRow, loadUserFacts } from '../services/context.ts';
import { InFlight } from '../services/rateLimit.ts';
import { agentGates, type AskFirst, type Identity, type McpGate, type WebApp } from '../services/proxy/agentGate.ts';
import { route, auditBase, type AuthContext } from '../lib/http.ts';
import { sha256, newToken } from '../lib/crypto.ts';
import {
  denyPage,
  safeRelativePath,
  isWebSocket,
  sameOriginWrite,
  redactQuery,
  asciiHeader,
  rewriteLocation,
  isolatedFile,
  validStatus,
  upstreamFailure,
} from '../services/proxy/rules.ts';
import type { Socket } from 'node:net';
import { type IncomingMessage, request as httpRequest } from 'node:http';
import {
  handshakeProblem,
  sameOriginSocket,
  MAX_PERSON_WEBSOCKETS,
  switched,
  switchingProtocols,
  relay,
} from '../services/webSocketRelay.ts';
import { resolveAgentToken } from '../services/agents.ts';
import { scopeToTenant } from '../db/scope.ts';
import { LAUNCH_COOKIE, clearOpts, APP_COOKIE, PLATFORM_COOKIE_RE } from '../app.ts';
import { getSettings } from '../services/tenant.ts';
import { endedWhy, isGranted } from '../services/access.ts';
import { RECHECK_FAILURES_TOLERATED } from './tunnel.ts';
import { Readable, pipeline } from 'node:stream';
import { rpcError, clipArgs, sseFilter, MCP_ANSWER_LIMIT, filterSseText } from '../services/mcpGateway.ts';
import { redact } from '../lib/audit.ts';
import { toolCall, httpRequest as shownRequest, onlyWhatWasSeen, onlyTheCall } from '../services/agentApprovals.ts';
import {
  isForm,
  offersThatWork,
  passesToApp,
  postAgainHeaders,
  postAgainPage,
  signInAnswer,
} from '../services/proxy/signIn.ts';
import { cookiesForApp, learnCookies, holdCookie, releaseHeld } from '../services/proxy/cookies.ts';
import { createHmac, randomBytes } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { NoStreamError } from '../services/streams.ts';
import { TunnelTimeoutError, NoConnectorError } from '../services/tunnel.ts';

/** Requests that may run at the same time, per replica: one agent, all agents of an organization, one person. */
export const MAX_AGENT_REQUESTS = 50;

export const MAX_ALL_AGENTS_REQUESTS = 300;

export const MAX_PERSON_REQUESTS = 200;

/** A visitor may pause a download for this long. */
const PAUSED_MS = 60 * 60_000;

const UPSTREAM_IDLE_MS = envNumber('DNB_UPSTREAM_IDLE_SECONDS', 120, { min: 1 }) * 1000;

export default async function appProxyRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config, hub, metrics, streams } = d;
  const { browserCertificateProblem, decideFor } = portalAccess(d);
  const secure = config.publicUrl.startsWith('https://');

  const unread = new Unread();
  app.addHook('onClose', async () => unread.close());
  // The principal of a pool: `<organization>|<person or agent>`.
  const webAgents = new WebStreamAgents((group, appId, host, port, who) => {
    const [tenantId, principal] = who.split('|') as [string, string];
    return d.openFor({ tenantId, principal }, { group, appId, host, port });
  });

  d.budget.makeRoom = () => webAgents.releaseIdle();
  const pools = setInterval(() => {
    metrics.appPools.set(webAgents.size);
    metrics.streams.set(d.budget.open);
    for (const [state, n] of Object.entries(webAgents.connections())) metrics.appConnections.set({ state }, n);
  }, 10_000);
  pools.unref();
  app.addHook('onClose', async () => {
    clearInterval(pools);
    webAgents.close();
  });

  // ---- Identity-aware reverse proxy (Policy Enforcement Point) ---------------------------------
  // Every web app is served from its own origin (<alias>.<appsDomain>). The console's session and
  // CSRF cookies are host-only on the console host, so app scripts can never read them or ride
  // them. On the app origin the browser holds a separate, app-scoped HttpOnly cookie (`dnb_app`).
  const idle = new IdleCheck(db, config.sessionIdleMinutes);

  const REVERIFY_MS = config.reverifySeconds * 1000;

  const verifyCache = new Recent<{ decision: Decision; gen: string }>(100_000, REVERIFY_MS);

  /** Whose use of an app was written down in the last half minute. */
  const lastActivity = new Recent<true>(100_000, 30_000);

  const HOP = new Set([
    'expect',
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
    'host',
    'content-length',
    'cookie',
    'authorization',
    'forwarded',
    'x-forwarded-for',
    'x-forwarded-host',
    'x-forwarded-proto',
  ]);

  /** Client-supplied headers apps commonly trust for the client address or to override the request
   *  path (IIS/Symfony X-Original-URL), plus the ingress's own headers: never forwarded as sent. */
  const spoofable = new Set([
    'x-real-ip',
    'true-client-ip',
    'x-client-ip',
    'client-ip',
    'cf-connecting-ip',
    'fastly-client-ip',
    'x-cluster-client-ip',
    'x-remote-ip',
    'x-remote-addr',
    'x-originating-ip',
    'x-host',
    'x-original-host',
    'x-forwarded-server',
    'x-proxyuser-ip',
    'x-original-url',
    'x-rewrite-url',
    'x-original-uri',
    'x-envoy-original-path',
    ...[config.clientCertHeader, config.geoHeader].filter((h): h is string => !!h).map(headerKey),
  ]);

  /** CGI, WSGI, Rack and PHP servers read `X_DNB_Groups` and `X-DNB-Groups` as the same header (and join the values), so
   *  a name is compared the way the app may read it: everything that is not a letter or digit counts as a dash. */
  const dropFromClient = (name: string) => {
    const k = headerKey(name);
    return HOP.has(name) || HOP.has(k) || k.startsWith('x-dnb-') || k.startsWith('x-forwarded-') || spoofable.has(k);
  };

  const loadApp = (alias: string) =>
    authCache(db).get(
      `app:${alias}`,
      () =>
        db.one<WebApp>(
          `SELECT * FROM applications WHERE lower(public_alias) = $1 AND deleted_at IS NULL AND app_type = 'web'`,
          [alias],
        ),
      (v) => v.tenant_id,
    );

  const inFlight = new InFlight();

  const { agentCredentialOf, agentProofProblem, strayAgent, agentGate } = agentGates(d, loadApp);

  // Step (b) of the bound launch: runs on the CONSOLE origin with the console session.
  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/launch/confirm',
      summary: 'Confirm an app launch for the signed-in user (bound launch, step 2)',
      tag: 'Portal',
      auth: 'none',
    },
    async (req, reply) => {
      const q = req.query as Record<string, string>;
      if (!req.auth || req.auth.state !== 'active')
        return reply.redirect(`${config.webOrigin}/login?next=${encodeURIComponent(req.url)}`);
      const row = q.code
        ? await db.one<{ id: string; user_id: string; alias: string; name: string; tenant_id: string }>(
            `SELECT s.id, s.user_id, a.public_alias AS alias, a.name, s.tenant_id FROM access_sessions s JOIN applications a ON a.id = s.application_id
        WHERE s.launch_code_hash = $1 AND s.launch_code_expires_at > now() AND s.launch_nonce_hash IS NOT NULL AND s.terminated_at IS NULL AND s.expires_at > now()`,
            [sha256(q.code)],
          )
        : undefined;
      if (!row)
        return reply
          .status(400)
          .type('text/html')
          .send(
            denyPage(
              'This launch link has expired',
              {
                reasons: ['App launch links work once, for a short time.'],
                remediation: ['Open the app again from your portal.'],
              },
              req.id,
              config.webOrigin,
            ),
          );
      if (row.user_id !== req.auth.userId) {
        // Possible fixation attempt: end the whole access session, not just this launch.
        await db.query(
          `UPDATE access_sessions SET launch_code_hash = NULL, launch_nonce_hash = NULL, terminated_at = now(), termination_reason = 'launch link opened by another account' WHERE id = $1`,
          [row.id],
        );
        await audit.record({
          ...auditBase(req),
          action: 'session.launch_mismatch',
          result: 'denied',
          target: { type: 'application', label: row.name },
          reason: 'A launch link created for another account was opened (possible session-fixation attempt).',
        });
        return reply
          .status(403)
          .type('text/html')
          .send(
            denyPage(
              'This link was created for someone else',
              {
                reasons: ['App launch links only work for the person who requested them.'],
                remediation: [
                  'Open the app from your own portal. If someone sent you this link, report it to your security team.',
                ],
              },
              req.id,
              config.webOrigin,
            ),
          );
      }
      const code2 = newToken('dnbl');
      await db.query(
        `UPDATE access_sessions SET launch_code_hash = $2, launch_code_expires_at = now() + interval '60 seconds' WHERE id = $1`,
        [row.id, sha256(code2)],
      );
      // nosemgrep: unknown-value-in-redirect -- our own origin, and safeRelativePath() lets only a path of it through
      return reply.redirect(
        `${appOrigin(config, row.alias)}/__dnb/finish?code=${encodeURIComponent(code2)}&next=${encodeURIComponent(safeRelativePath(q.next) ?? '/')}`,
      );
    },
  );

  await app.register(async (proxy) => {
    proxy.removeAllContentTypeParsers();
    // Request bodies are NOT buffered: the raw stream is handed to the handler (streaming uploads).
    proxy.addContentTypeParser('*', (_req, payload, done) => done(null, payload));
    // The WebSocket plugin would answer the handshake before any check. Here the app's handler decides first.
    proxy.addHook('preHandler', async (req, reply) => {
      if (isWebSocket(req)) return handler(req as never, reply);
    });
    const sockets = new Set<Socket>();
    app.addHook('preClose', async () => {
      for (const s of sockets) s.destroy();
    });
    // Bytes that came together with the handshake: Node gives them only to this event.
    const early = new WeakMap<object, Buffer>();
    app.server.prependListener('upgrade', (raw: IncomingMessage, _s: unknown, head: Buffer) => {
      if (head.length) early.set(raw, head);
    });

    const relaunch = (reply: FastifyReply, alias: string, path: string) =>
      reply.redirect(
        `${config.webOrigin}/portal?launch=${encodeURIComponent(alias)}&next=${encodeURIComponent((path.length <= 2000 ? safeRelativePath(path) : null) ?? '/')}`,
      );

    const handler = async (req: FastifyRequest<{ Params: { alias: string; '*': string } }>, reply: FastifyReply) => {
      reply.removeHeader('content-security-policy'); // the app supplies its own CSP on its own origin
      const alias = req.params.alias.toLowerCase();
      // Only reachable through the Host-based rewrite; a console-origin request to /__dnb_app is refused.
      if (aliasFromHost(config, req.headers.host) !== alias)
        return reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.', requestId: req.id } });
      const rest = '/' + (req.params['*'] ?? '');
      // Forward the RAW (still percent-encoded) path: route params are decoded, which would turn
      // %3F into a query, %2F into a separator, %2e%2e into a traversal and %0d%0a into raw CR/LF.
      const prefix = `/__dnb_app/${req.params.alias}`;
      // req.url is the original request target (Host-routed) or the internal /__dnb_app/<alias>/… form.
      const rawTarget = req.url.toLowerCase().startsWith(prefix) ? req.url.slice(prefix.length) || '/' : req.url;
      if (!rawTarget.startsWith('/') || /[\u0000-\u0020\u007f-\uffff#]/.test(rawTarget)) {
        // browsers never send '#'; servers that strip it would see another path
        return reply
          .status(400)
          .type('text/html')
          .send(
            denyPage(
              'Bad request',
              {
                reasons: ['The address contains characters that are not allowed.'],
                remediation: ['Check the link and try again.'],
              },
              req.id,
              config.webOrigin,
            ),
          );
      }
      const ws = isWebSocket(req);
      const wsProblem = ws ? handshakeProblem(req.method, req.headers) : null;
      if (wsProblem)
        return reply
          .status(400)
          .header('connection', 'close')
          .send({ error: { code: 'VALIDATION_FAILED', message: wsProblem, requestId: req.id } });
      // The generation first, then the facts: something changed in between counts as changed (else the old decision would be kept as new).
      const first = await loadApp(alias);
      const gen = first ? authCache(db).gen(first.tenant_id) : '';
      const ap = first && (await loadApp(alias));
      if (!ap) {
        const stray = agentCredentialOf(req);
        const p = stray ? await resolveAgentToken(db, stray.token) : undefined;
        if (p) scopeToTenant(p.tenantId);
        if (p && !(await agentProofProblem(req, p, stray!, rawTarget))) {
          await strayAgent(req, p, 'UNKNOWN_APP', `There is no application called ${alias.slice(0, 60)}.`);
        }
      }
      if (!ap)
        return reply
          .status(404)
          .type('text/html')
          .send(
            denyPage(
              'Application not found',
              {
                reasons: ['There is no application at this address.'],
                remediation: ['Open the app from your portal.'],
              },
              req.id,
              config.webOrigin,
            ),
          );

      // 1. Launch, bound to the requesting browser AND user (prevents login-CSRF / session fixation with
      //    a forwarded launch link):
      //    a) /__dnb/start?code=C1  (app origin): set a nonce cookie N, bounce to the console;
      //    b) console /api/portal/launch/confirm?code=C1: the SAME user must be signed in → mint C2 bound to N;
      //    c) /__dnb/finish?code=C2 (app origin): requires cookie N → issue the app-session cookie.
      if (rest === '/__dnb/start') {
        const q = req.query as Record<string, string>;
        // Single use, and the code is SWAPPED: the confirm step needs C1', which only this browser's
        // redirect carries. Someone who knows C1 (e.g. who sent the victim this link) can no longer
        // confirm it with their own console session and bind the victim's browser to their session.
        const nonce = newToken('dnbn');
        const code1b = newToken('dnbl');
        const row = q.code
          ? await db.one<{ id: string }>(
              `UPDATE access_sessions SET launch_nonce_hash = $3, launch_code_hash = $4, launch_code_expires_at = now() + interval '60 seconds'
            WHERE launch_code_hash = $1 AND launch_nonce_hash IS NULL AND launch_code_expires_at > now() AND terminated_at IS NULL AND expires_at > now() AND application_id = $2 RETURNING id`,
              [sha256(q.code), ap.id, sha256(nonce), sha256(code1b)],
            )
          : undefined;
        if (!row) return relaunch(reply, alias, '/');
        reply.setCookie(LAUNCH_COOKIE, nonce, { path: '/', httpOnly: true, sameSite: 'lax', secure, maxAge: 120 });
        // nosemgrep: unknown-value-in-redirect -- our own origin, and safeRelativePath() lets only a path of it through
        return reply.redirect(
          `${config.webOrigin}/api/portal/launch/confirm?code=${encodeURIComponent(code1b)}&next=${encodeURIComponent(safeRelativePath(q.next) ?? '/')}`,
        );
      }
      if (rest === '/__dnb/finish') {
        const q = req.query as Record<string, string>;
        const nonce = req.cookies[LAUNCH_COOKIE];
        const row =
          q.code && nonce
            ? await db.one<{ id: string }>(
                `SELECT id FROM access_sessions WHERE launch_code_hash = $1 AND launch_nonce_hash = $2 AND launch_code_expires_at > now() AND terminated_at IS NULL AND expires_at > now() AND application_id = $3`,
                [sha256(q.code), sha256(nonce), ap.id],
              )
            : undefined;
        reply.clearCookie(LAUNCH_COOKIE, clearOpts(config));
        if (!row) return relaunch(reply, alias, '/');
        const token = newToken('dnbapp');
        await db.query(
          `UPDATE access_sessions SET token_hash = $2, launch_code_hash = NULL, launch_code_expires_at = NULL, launch_nonce_hash = NULL WHERE id = $1`,
          [row.id, sha256(token)],
        );
        reply.setCookie(APP_COOKIE, token, {
          path: '/',
          httpOnly: true,
          sameSite: 'lax',
          secure,
          maxAge: config.accessSessionMinutes * 60,
        });
        // nosemgrep: unknown-value-in-redirect -- our own origin, and safeRelativePath() lets only a path of it through
        return reply.redirect(safeRelativePath(q.next) ?? '/');
      }

      // 1b. A sign-in answer that a provider's site posts to the app. Nothing reaches the app yet: the browser is asked to post
      //     it again from the app's own address, and that request takes the way of every other one below.
      const signsIn = !ws && !ap.mcp && req.method === 'POST' && !!ap.sign_in_paths?.includes(rawTarget);
      if (
        signsIn &&
        isForm(req.headers['content-type']) &&
        // Not strict: who doesn't say where it comes from is judged below, or this would ask such a browser again and again.
        !sameOriginWrite(req.headers, appOrigin(config, alias), false) &&
        !agentCredentialOf(req)
      ) {
        const read = await readUpTo(req.body as Readable, SIGNED_BODY_LIMIT);
        const fields = read.ended ? signInAnswer(req.headers, Buffer.concat(read.chunks)) : null;
        if (!fields)
          return reply
            .status(400)
            .header('connection', 'close')
            .type('text/html')
            .send(
              denyPage(
                `${ap.name} refused this request`,
                {
                  reasons: ['Another site sent something here that is not a sign-in answer.'],
                  remediation: ['Open the app from your portal and sign in again.'],
                },
                req.id,
                config.webOrigin,
              ),
            );
        const nonce = randomBytes(16).toString('base64');
        return reply
          .headers(postAgainHeaders(nonce))
          .type('text/html')
          .send(postAgainPage(rawTarget, fields, nonce));
      }

      // 2a. Agents (service accounts / AI agents): OAuth token (bearer, or bound to a key: DPoP) in Proxy-Authorization (preferred:
      //     the app's own Authorization header then passes through untouched) or in Authorization.
      const agentToken = agentCredentialOf(req);
      /** Is this still allowed? Asked again while a request lasts: downloads and event streams can run for hours. */
      let recheck: () => Promise<string | null>;
      let idn: Identity;
      let mcp: McpGate | undefined;
      let askFirst: AskFirst | undefined;
      let approved = false;
      let used = () => {};
      if (agentToken) {
        const gate = await agentGate(req, reply, ap, agentToken, rawTarget);
        if ('reply' in gate) return gate.reply;
        idn = gate.idn;
        recheck = gate.recheck;
        mcp = gate.mcp;
        askFirst = gate.askFirst;
        // An agent's rules name methods, paths and tools. Inside a WebSocket none of them could be checked.
        if (ws)
          return reply
            .status(501)
            .header('connection', 'close')
            .send({
              error: {
                code: 'NOT_SUPPORTED',
                message: "AI agents can't open WebSockets to web apps: DNB could not check what is sent inside.",
                requestId: req.id,
              },
            });
      } else if (ap.mcp) {
        // MCP servers are for AI agents, through their tool rules: a browser session would go past them.
        return reply
          .status(403)
          .type('text/html')
          .send(
            denyPage(
              `${ap.name} is for AI agents`,
              {
                reasons: [
                  'This application is an MCP server: AI agents use it with their own credentials, and DNB checks every tool call.',
                ],
                remediation: ['Ask your administrator for an agent, or use the app this server belongs to.'],
              },
              req.id,
              config.webOrigin,
            ),
          );
      } else {
        // 2. Authenticate the app-origin session (and the portal session it belongs to).
        const tok = req.cookies[APP_COOKIE];
        // Cached per app session (authCache): termination, logout, user/role/tenant changes invalidate it
        // instantly; both expiries are still checked on every request.
        const loadAppSession = async () =>
          tok
            ? await authCache(db).get(
                `as:${sha256(tok)}:${ap.id}`,
                async () => {
                  const row = await db.one<{
                    id: string;
                    device_id: string | null;
                    tenant_id: string;
                    user_id: string;
                    user_session_id: string;
                    email: string;
                    display_name: string;
                    status: string;
                    auth_strength: string;
                    us_created: Date;
                    s_exp: Date;
                    us_exp: Date;
                    break_glass: boolean;
                  }>(
                    `SELECT s.id, s.device_id, s.tenant_id, s.user_id, s.user_session_id, u.email, u.display_name, u.status, us.auth_strength, us.break_glass, us.created_at AS us_created, s.expires_at AS s_exp, us.expires_at AS us_exp
               FROM access_sessions s JOIN users u ON u.id = s.user_id JOIN user_sessions us ON us.id = s.user_session_id
               JOIN tenants tn ON tn.id = s.tenant_id AND tn.status = 'active'
              WHERE s.token_hash = $1 AND s.application_id = $2 AND s.terminated_at IS NULL AND s.expires_at > now()
                AND us.revoked_at IS NULL AND us.expires_at > now() AND u.status = 'active' AND u.deleted_at IS NULL`,
                    [sha256(tok), ap.id],
                  );
                  if (!row) return undefined;
                  const roles = (
                    await db.query<{ role_key: string }>('SELECT role_key FROM role_assignments WHERE user_id = $1', [
                      row.user_id,
                    ])
                  ).map((r) => r.role_key);
                  return { row, roles };
                },
                (v) => v.row.tenant_id,
              )
            : undefined;
        const loaded = await loadAppSession();
        const now = Date.now();
        const sess =
          loaded &&
          new Date(loaded.row.s_exp).getTime() > now &&
          new Date(loaded.row.us_exp).getTime() > now &&
          !(await idle.idle(loaded.row.user_session_id))
            ? loaded.row
            : undefined;
        if (sess && sess.tenant_id === ap.tenant_id) {
          scopeToTenant(sess.tenant_id);
          try {
            await d.tenantLimiter.check(sess.tenant_id);
          } catch {
            return reply
              .status(429)
              .type('text/html')
              .send(
                denyPage(
                  'Too many requests',
                  {
                    reasons: ['Your organization has reached its request limit.'],
                    remediation: ['Wait a moment and try again.'],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
          }
          if (!d.limiter.take(`as:${sess.id}`, config.appSessionRatePerMinute))
            return reply
              .status(429)
              .type('text/html')
              .send(
                denyPage(
                  'Too many requests',
                  {
                    reasons: ['This app session is sending too many requests.'],
                    remediation: ['Wait a minute and try again.'],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
        }
        if (!sess || sess.tenant_id !== ap.tenant_id) {
          if (ws)
            return reply
              .status(401)
              .header('connection', 'close')
              .send({
                error: { code: 'UNAUTHENTICATED', message: 'Open the app from your portal first.', requestId: req.id },
              });
          reply.clearCookie(APP_COOKIE, clearOpts(config));
          // A sign-in answer is lost on the way to the portal; its address alone shows nothing, so the app starts again.
          return relaunch(reply, alias, signsIn ? '/' : rawTarget); // raw: decoding would turn %2F or %3F into another address
        }
        if ((await getSettings(db, sess.tenant_id)).requestLog)
          d.requests.follow(req, reply, {
            tenant_id: sess.tenant_id,
            user_id: sess.user_id,
            email: sess.email,
            app_id: ap.id,
            app_name: ap.name,
            session_id: sess.id,
            device_id: sess.device_id ?? null,
            target: rawTarget,
            socket: ws,
          });
        const foreign = ws
          ? !sameOriginSocket(req.headers, appOrigin(config, alias))
          : (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) || overridesMethod(req.headers, rawTarget)) &&
            !sameOriginWrite(req.headers, appOrigin(config, alias), config.strictAppOrigin);
        if (foreign) {
          req.log.warn(
            { app: ap.id, site: req.headers['sec-fetch-site'], origin: req.headers.origin },
            'write from another site refused',
          );
          return reply
            .status(403)
            .type('text/html')
            .send(
              denyPage(
                `${ap.name} refused this request`,
                {
                  reasons: ["The request came from another site or app, not from this app's own pages."],
                  remediation: [
                    'Use the app directly. If you followed a link or a form on another site, go back to the app and try there.',
                  ],
                },
                req.id,
                config.webOrigin,
              ),
            );
        }
        const roles = loaded!.roles;
        const a: AuthContext = {
          tenantId: sess.tenant_id,
          userId: sess.user_id,
          email: sess.email,
          displayName: sess.display_name,
          roles,
          sessionId: sess.user_session_id,
          authStrength: sess.auth_strength as AuthContext['authStrength'],
          sessionCreatedAt: new Date(sess.us_created).toISOString(),
          state: 'active',
          breakGlass: !!sess.break_glass,
        };
        req.auth = a;
        const loadDevice = async () =>
          sess.device_id
            ? ((await authCache(db).get(
                `dev:${sess.device_id}`,
                () =>
                  db.one<DeviceRow & { tenant_id: string }>(
                    `SELECT * FROM devices WHERE id = $1 AND deleted_at IS NULL`,
                    [sess.device_id],
                  ),
                (v) => v.tenant_id,
              )) ?? null)
            : null;
        const device = await loadDevice();

        // 2b. Browser ↔ device proof (posture "require browser certificate"): the browser must present
        //     this device's certificate via mutual TLS at the ingress. A copied device cookie or claim
        //     link on another machine has no private key, so it is refused here.
        if ((await getSettings(db, sess.tenant_id)).posture.requireBrowserCertificate) {
          const problem = await browserCertificateProblem(req, sess.tenant_id, device);
          if (problem) {
            await audit.record({
              ...auditBase(req),
              action: 'access.browser_certificate_refused',
              result: 'denied',
              target: { type: 'application', id: ap.id, label: ap.name },
              deviceId: device?.id ?? null,
              reason: problem,
            });
            return reply
              .status(403)
              .type('text/html')
              .send(
                denyPage(
                  `${ap.name} needs your device`,
                  {
                    reasons: [
                      'This browser could not prove it runs on your enrolled device (no matching device certificate).',
                    ],
                    remediation: [
                      'Use a browser on the device you enrolled, where your IT team or the device agent installed its certificate.',
                      'If you just renewed or re-enrolled the device, restart the browser.',
                    ],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
          }
        }

        // 3. Continuous verification (cached ≤30 s per session and action).
        // A GET that asks the app to treat it as a DELETE is a write. So is a WebSocket: anything can be sent through it.
        const action =
          !ws && (req.method === 'GET' || req.method === 'HEAD') && !overridesMethod(req.headers, rawTarget)
            ? 'read'
            : 'write';
        // The country is part of the key: a stolen session used from a blocked country must not live on the owner's decision.
        const cacheKey = `${sess.id}:${action}:${country(d, req) ?? ''}`;
        const cached = verifyCache.get(cacheKey);
        // `gen`: any policy, user, device or app change since this request began → re-evaluate now
        let decision: Decision;
        // Never past the end of a temporary grant it counted on.
        if (cached && cached.gen === gen && !(cached.decision.until && Date.parse(cached.decision.until) <= Date.now()))
          decision = cached.decision;
        else {
          decision = (await decideFor(req, a, ap, action, false, device)).decision;
          verifyCache.set(cacheKey, { decision, gen });
        }
        const isolated = decision.outcome === 'BROWSER_ISOLATION';
        const readOnly = decision.outcome === 'ALLOW_READ_ONLY' || isolated;
        if (!isGranted(decision) || (readOnly && action === 'write')) {
          // A write refused by a read-only/isolated grant is not a reason to end the session.
          // Nor is a connector outage: the person's access is unchanged, and ending every session of the group would make
          // everyone relaunch their apps and tunnels once it is back.
          const outage = decision.code === 'CONNECTOR_UNAVAILABLE';
          // Refused only as a write (a read-only grant, a policy for reads only): the person may go on reading.
          const readsOn =
            action === 'write' &&
            !outage &&
            (!!decision.obligations.readOnly ||
              readOnly ||
              isGranted((await decideFor(req, a, ap, 'read', false, device)).decision));
          const keepSession = readsOn || outage;
          if (!keepSession) {
            await db.query(
              `UPDATE access_sessions SET terminated_at = now(), terminated_by = 'policy', termination_reason = $2 WHERE id = $1 AND terminated_at IS NULL`,
              [sess.id, `re-evaluation: ${decision.code}`],
            );
            verifyCache.delete(cacheKey);
            await audit.record({
              ...auditBase(req),
              action: 'session.terminated',
              result: 'denied',
              target: { type: 'application', id: ap.id, label: ap.name },
              reason: `Continuous verification failed: ${decision.reasons.join(' ')}`,
              details: { accessSessionId: sess.id, code: decision.code },
            });
          }
          const view = outage
            ? decision
            : keepSession
              ? {
                  reasons: ['Your access to this application is read-only.'],
                  remediation: ['Request write access from the application owner.'],
                }
              : decision;
          return reply
            .status(decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403)
            .type('text/html')
            .send(
              denyPage(
                `You can't do that in ${ap.name}`,
                view,
                req.id,
                config.webOrigin,
                (await getSettings(db, sess.tenant_id)).supportContact,
              ),
            );
        }
        // At most one activity write per session every 30 s (no DB round trip on every proxied request).
        used = () => {
          if (lastActivity.get(sess.id)) return;
          lastActivity.set(sess.id, true);
          void db
            .query(
              `UPDATE access_sessions SET last_activity_at = now() WHERE id = $1 AND last_activity_at < now() - interval '30 seconds'`,
              [sess.id],
            )
            .catch(() => undefined);
          // Working in an app is using DNB: the idle time-out of the console session counts from here too.
          idle.used(sess.user_session_id);
          void db
            .query(
              `UPDATE user_sessions SET last_seen_at = now() WHERE id = $1 AND revoked_at IS NULL AND last_seen_at < now() - interval '30 seconds'`,
              [sess.user_session_id],
            )
            .catch(() => undefined);
        };
        used();
        recheck = async () => {
          const still = await loadAppSession();
          if (
            !still ||
            new Date(still.row.s_exp).getTime() <= Date.now() ||
            new Date(still.row.us_exp).getTime() <= Date.now() ||
            (await idle.idle(still.row.user_session_id))
          )
            return endedWhy(db, sess.id);
          const target = await loadApp(alias);
          if (
            ws &&
            target &&
            (target.internal_host !== ap.internal_host ||
              target.internal_port !== ap.internal_port ||
              target.connector_group_id !== ap.connector_group_id)
          )
            return 'application target changed';
          const again = (
            await decideFor(
              req,
              { ...a, roles: still.roles },
              target ?? { ...ap, status: 'decommissioned' },
              action,
              false,
              await loadDevice(),
            )
          ).decision;
          if (again.outcome === 'BROWSER_ISOLATION' && !isolated)
            return 'access is limited to the isolated mode now, without downloads';
          if (again.code === 'CONNECTOR_UNAVAILABLE') return null; // an outage says nothing about the person's access
          return isGranted(again) && (action === 'read' || again.outcome === 'ALLOW')
            ? null
            : (again.reasons.at(-1) ?? 'policy');
        };
        const facts = await loadUserFacts(db, a.tenantId, a.userId);
        idn = {
          principalType: 'user',
          userId: a.userId,
          email: a.email,
          displayName: a.displayName,
          groupIds: (facts?.groups ?? []).join(','),
          groupNames: Object.values(facts?.groupNames ?? {})
            .map(encodeURIComponent)
            .join(','),
          authStrength: a.authStrength,
          access: decision.outcome,
          sessionId: sess.id,
          agentId: '',
          agentName: '',
          isolated,
          forwardAuthorization: passesToApp(req.headers.authorization),
        };
      }

      // 3b. At the same time: each request may hold a megabyte of body and a connection to the app.
      const isAgent = idn.principalType === 'agent';
      const meter = isAgent ? undefined : d.usage.of(ap.tenant_id, idn.userId, ap.id);
      const release = inFlight.takeAll(
        isAgent
          ? [
              [`a:${idn.agentId}`, MAX_AGENT_REQUESTS],
              [`ta:${ap.tenant_id}`, MAX_ALL_AGENTS_REQUESTS],
            ]
          : [ws ? [`ws:${idn.userId}`, MAX_PERSON_WEBSOCKETS] : [`u:${idn.userId}`, MAX_PERSON_REQUESTS]],
      );
      if (!release) {
        return isAgent
          ? reply.status(429).send({
              error: {
                code: 'RATE_LIMITED',
                message: 'Too many requests at the same time. Wait for some to finish.',
                requestId: req.id,
              },
            })
          : reply
              .status(429)
              .type('text/html')
              .send(
                denyPage(
                  'Too many requests',
                  {
                    reasons: ['Too many of your requests are running at the same time.'],
                    remediation: ['Close some tabs or wait for downloads to finish, then try again.'],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
      }
      // 3c. While it runs: the kill switch ends agents' transfers at once; everything else is asked again regularly.
      const cut = (why: string) => {
        if (reply.raw.destroyed || reply.raw.writableFinished) return;
        req.log.info({ app: ap.id, why }, 'transfer ended by DNB');
        reply.raw.destroy();
      };
      let failures = 0;
      const timer = setInterval(
        () =>
          void recheck().then(
            (why) => {
              failures = 0;
              if (why !== null) cut(why);
            },
            (e: Error) => {
              req.log.warn({ err: e }, 're-verification of a running request failed');
              if (++failures >= RECHECK_FAILURES_TOLERATED) cut('re-verification failed');
            },
          ),
        Math.max(1000, REVERIFY_MS),
      );
      const untrack = isAgent ? d.agentGuard.track(idn.agentId, () => cut('agent stopped')) : () => undefined;
      const read = unread.watch(`${ap.tenant_id}|${isAgent ? idn.agentId : idn.userId}`, reply.raw, () =>
        cut('nobody read the answer'),
      );
      const over = () => {
        clearInterval(timer);
        untrack();
        read();
        release();
      };
      reply.raw.once('close', over);
      reply.raw.once('finish', over);
      // The visitor left while the checks above ran: 'close' has already been, so nothing else would ever give the place back.
      if (reply.raw.destroyed || reply.raw.closed) {
        over();
        reply.hijack();
        return reply;
      }

      // 4. Request body: small bodies are buffered (so the signature can cover their hash); larger ones
      //    stream through untouched and are marked UNSIGNED-PAYLOAD (cf. AWS SigV4).
      if (!ap.connector_group_id)
        return reply
          .status(503)
          .type('text/html')
          .send(
            denyPage(
              `${ap.name} is unavailable`,
              {
                reasons: ['No connector group is assigned to this application.'],
                remediation: ['Contact the application owner.'],
              },
              req.id,
              config.webOrigin,
            ),
          );
      const declared = Number(req.headers['content-length'] ?? 0);
      if (declared > MAX_UPLOAD)
        return reply
          .status(413)
          .type('text/html')
          .send(
            denyPage(
              'Upload too large',
              {
                reasons: [`Uploads are limited to ${Math.round(MAX_UPLOAD / 1048576)} MB.`],
                remediation: ['Contact your administrator if you need to send larger files.'],
              },
              req.id,
              config.webOrigin,
            ),
          );
      let bodyBuf: Buffer | undefined;
      let bodyStream: Readable | undefined;
      // Fastify reads no body of a GET; some apps take their query from it (Elasticsearch). Dropped, the app would answer for "everything".
      const src = (req.body ??
        (declared > 0 || req.headers['transfer-encoding'] !== undefined ? req.raw : undefined)) as Readable | undefined;
      if (src && typeof src.pipe === 'function') {
        const head = await readUpTo(src, SIGNED_BODY_LIMIT);
        if (head.ended) bodyBuf = Buffer.concat(head.chunks);
        else bodyStream = Readable.from(limitBytes(head.chunks, src, MAX_UPLOAD));
      }
      // Agents: a method named in the body (`_method=DELETE`) would make the app run one the policy did not decide on.
      const override = isAgent ? bodyOverridePattern(req.headers['content-type']) : null;
      if (override && (bodyStream || bodyBuf?.length) && hiddenBody(req.headers))
        return reply.status(400).send({
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Send forms and JSON uncompressed and as UTF-8: DNB checks what an agent sends.',
            requestId: req.id,
          },
        });
      if (override && bodyBuf && override.test(bodyBuf.toString('latin1')))
        return reply
          .status(400)
          .send({ error: { code: 'VALIDATION_FAILED', message: METHOD_OVERRIDE_REFUSED, requestId: req.id } });
      if (override && bodyStream) bodyStream = Readable.from(refuseBodyOverride(bodyStream, override));

      // 4b. MCP gateway: one endpoint; one JSON-RPC message per request, decided before anything reaches the server.
      let filterTools: McpRules | null = null;
      if (mcp) {
        // No longer an open request of this agent: a suspension a refusal causes ends the agent's open requests,
        // and this one must still get its answer (with the reason), not a cut connection.
        const counted = async (code: string, message: string, extra: Record<string, unknown>) => {
          over();
          return mcp!.refused(code, message, extra);
        };
        const refuse = async (id: unknown, code: string, message: string, extra: Record<string, unknown> = {}) => {
          const suspended = await counted(code, message, extra);
          return reply
            .status(200)
            .header('x-dnb-mcp-refused', code)
            .send(rpcError(id, message, suspended ? 'AGENT_SUSPENDED' : code));
        };
        // Not an MCP message at all (another path, method or shape): an HTTP refusal, before any tool rule applies.
        const reject = async (status: number, message: string) => {
          const suspended = await counted('MCP_TRANSPORT', message, {
            mcpTransport: `${req.method} ${redactQuery(rawTarget).slice(0, 200)}`,
          });
          return reply
            .status(status)
            .header('x-dnb-mcp-refused', 'MCP_TRANSPORT')
            .send({
              error: {
                code: 'ACCESS_DENIED',
                message,
                details: { reason: suspended ? 'AGENT_SUSPENDED' : 'MCP_TRANSPORT' },
                requestId: req.id,
              },
            });
        };
        const endpoint = ap.mcp_path ?? '/mcp';
        // Anything else the server serves on its origin (REST, admin pages) would be reachable past the tool rules.
        if (rawTarget.split('?')[0] !== endpoint) return reject(404, `This MCP server is reached at ${endpoint} only.`);
        // Also when the server never parsed it (GET): the header says a body was sent.
        const hasBody =
          !!bodyStream || (bodyBuf?.length ?? 0) > 0 || declared > 0 || req.headers['transfer-encoding'] !== undefined;
        if (req.method === 'GET') {
          // The server's own event stream (messages it starts); its tool lists are filtered like any other.
          if (
            hasBody ||
            !String(req.headers.accept ?? '')
              .toLowerCase()
              .includes('text/event-stream')
          )
            return reject(
              400,
              'GET on an MCP server opens its event stream only (Accept: text/event-stream, no body).',
            );
          filterTools = mcp.rules;
        } else if (req.method === 'DELETE') {
          // A session id is visible ASCII (MCP spec); an empty or odd one names no session.
          const sid = req.headers['mcp-session-id'];
          if (hasBody || typeof sid !== 'string' || !/^[\x21-\x7e]{1,200}$/.test(sid))
            return reject(400, 'DELETE on an MCP server ends a session only (Mcp-Session-Id, no body).');
        } else if (req.method !== 'POST') {
          return reject(
            405,
            'An MCP server takes POST (messages), GET (its event stream) and DELETE (end of a session) only.',
          );
        } else {
          if (bodyStream)
            return refuse(
              null,
              'MCP_TOO_LARGE',
              `MCP messages through DNB are limited to ${Math.round(SIGNED_BODY_LIMIT / 1024)} KiB.`,
            );
          const parsed = parseRpc((bodyBuf ?? Buffer.alloc(0)).toString('utf8'));
          if ('error' in parsed) return refuse(null, 'MCP_INVALID', parsed.error);
          let m = parsed.msg;
          const decided = decideMcp(mcp.rules, m);
          if (decided.kind === 'refuse')
            return refuse(m.id, 'MCP_METHOD_DENIED', decided.reason, { mcpMethod: m.method });
          if (decided.kind === 'call') {
            const args = (m.params?.arguments ?? {}) as Record<string, unknown>;
            const seen = {
              mcpMethod: 'tools/call',
              tool: decided.tool.slice(0, 120),
              arguments: redact(clipArgs(args)),
            };
            if (!decided.check.ok) return refuse(m.id, 'API_NOT_ALLOWED', decided.check.reason, seen);
            if (!decided.check.readOnly && !(await mcp.mayWrite()))
              return refuse(
                m.id,
                'API_NOT_ALLOWED',
                `"${decided.tool}" changes things, and this agent (or the person it acts for) may only read.`,
                seen,
              );
            const { readOnly } = decided.check;
            if (askFirst && !readOnly) {
              const call = onlyTheCall(m);
              if (!call)
                return refuse(
                  m.id,
                  'APPROVAL_IMPOSSIBLE',
                  'A person has to approve this call, so its id and progressToken must be numbers or short names (letters, digits and . : _ -, at most 64).',
                  seen,
                );
              m = call;
              const no = await askFirst(
                toolCall(
                  decided.tool,
                  m.params,
                  idn.forwardAuthorization ? req.headers : { ...req.headers, authorization: undefined },
                  rawTarget.split('?').slice(1).join('?'),
                ),
                (approvalId) => mcp!.called({ ...seen, readOnly, approvalId }),
                () => mcp!.stillAllowed(call),
                over,
              );
              if (no)
                return reply
                  .status(200)
                  .header('x-dnb-mcp-refused', no.code)
                  .send(rpcError(m.id, no.message, no.code));
              approved = true;
            } else await mcp.called({ ...seen, readOnly });
          }
          if (decided.kind === 'list') filterTools = mcp.rules;
          // The server gets the message as DNB read it, written out again: a duplicate key (`"name":"delete_repo","name":"query"`)
          // or bytes that aren't UTF-8 can't mean one thing to the gateway and another to the server's parser.
          bodyBuf = Buffer.from(JSON.stringify(m));
        }
      }

      // 4c. The person the agent acts for approves this very request before it goes on.
      if (askFirst && !mcp) {
        const no = await askFirst(
          shownRequest({
            method: req.method,
            path: rawTarget,
            headers: idn.forwardAuthorization ? req.headers : { ...req.headers, authorization: undefined },
            body: bodyBuf,
            tooLarge: !!bodyStream,
          }),
          async () => undefined,
          async () => null,
          over,
        );
        if (no)
          return reply
            .status(no.code === 'APPROVAL_PENDING' ? 428 : 403)
            .headers(no.code === 'APPROVAL_PENDING' ? { 'retry-after': '10' } : {})
            .send({
              error: {
                code: 'ACCESS_DENIED',
                message: no.message,
                details: { reason: no.code, ...(no.id ? { approvalId: no.id } : {}) },
                requestId: req.id,
              },
            });
        approved = true;
      }

      // 5. Identity headers. (Header values are ASCII: an internationalised address is percent-encoded, not a 500.)
      idn.email = asciiHeader(idn.email);
      let headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (!dropFromClient(k) && typeof v === 'string') headers[k] = v;
      if (approved) headers = onlyWhatWasSeen(headers);
      if (idn.usedProof) delete headers.dpop; // it was for us; a person's browser may send one that is meant for the app
      if (filterTools) delete headers['accept-encoding']; // a tools/list answer is filtered: it must arrive readable
      // An MCP message goes as the JSON it was decided on: no other reading of the same bytes (a form, a compressed body).
      if (mcp && req.method === 'POST') {
        headers['content-type'] = 'application/json';
        delete headers['content-encoding'];
      }
      // The broker states the client address itself (apps often trust these for allowlists and audit).
      headers['x-forwarded-for'] = req.clientIp;
      headers['x-real-ip'] = req.clientIp;
      // The app's own credential: an agent's API key (its DNB token came in Proxy-Authorization), a person's Basic or page token.
      if (idn.forwardAuthorization && typeof req.headers.authorization === 'string')
        headers.authorization = req.headers.authorization;
      const upstreamCookies = cookiesForApp(req.headers.cookie ?? '', rawTarget, secure ? ap.held_cookies : []);
      if (upstreamCookies) headers.cookie = upstreamCookies;
      const path = rawTarget; // exactly what the browser sent (path + query), never decoded
      const ts = Math.floor(Date.now() / 1000).toString();
      Object.assign(headers, {
        'x-dnb-principal-type': idn.principalType,
        ...(idn.agentId
          ? { 'x-dnb-agent-id': idn.agentId, 'x-dnb-agent-name': encodeURIComponent(idn.agentName) }
          : {}),
        'x-dnb-user-id': idn.userId,
        'x-dnb-user-email': idn.email,
        'x-dnb-groups': idn.groupNames,
        'x-dnb-group-ids': idn.groupIds,
        'x-dnb-user-name': encodeURIComponent(idn.displayName),
        'x-dnb-session': idn.sessionId,
        'x-dnb-auth-strength': idn.authStrength,
        'x-dnb-request-id': req.id,
        'x-dnb-timestamp': ts,
        'x-dnb-access': idn.access,
        'x-dnb-header-version': '1', // groups and names are percent-encoded; group ids are canonical
        'x-forwarded-proto': secure ? 'https' : 'http',
        'x-forwarded-host': String(req.headers.host ?? ''),
      });
      if (ap.signing_secret_enc) {
        const key = await d.keys.decrypt(ap.tenant_id, 'app.signing_secret', ap.signing_secret_enc);
        // Binds every identity header (a captured signature can't be replayed with other groups or another email), the
        // body hash (nor with another body), the request id and the names (a connector can't replay a request under
        // another id or rename the person).
        headers['x-dnb-content-sha256'] = bodyStream ? 'UNSIGNED-PAYLOAD' : sha256(bodyBuf ?? Buffer.alloc(0));
        const canonical = [
          ts,
          idn.userId,
          idn.email,
          headers['x-dnb-group-ids'],
          headers['x-dnb-groups'],
          headers['x-dnb-auth-strength'],
          headers['x-dnb-access'],
          idn.sessionId,
          req.method,
          path,
          headers['x-dnb-content-sha256'],
          idn.principalType,
          idn.agentId,
          req.id,
          headers['x-dnb-user-name'],
          headers['x-dnb-agent-name'] ?? '',
        ].join('\n');
        headers['x-dnb-signature'] = 'v1=' + createHmac('sha256', key).update(canonical).digest('hex');
      }

      // Shared response post-processing (both data paths).
      const respondHeaders = (h: Record<string, string | string[] | undefined>): FastifyReply | undefined => {
        // Ours are for the console. On an app's pages no-referrer makes browsers send `Origin: null` with form posts
        // (the app's CSRF check fails), and the cross-origin policies break its sign-in popups and shared assets.
        for (const k of [
          'referrer-policy',
          'cross-origin-opener-policy',
          'cross-origin-resource-policy',
          'origin-agent-cluster',
        ])
          reply.removeHeader(k);
        for (const [k, v] of Object.entries(h)) {
          const lk = k.toLowerCase();
          // The length stays where the body is passed on as it is (HEAD, download progress); what is changed removes it below.
          if (
            v === undefined ||
            (HOP.has(lk) && !(lk === 'content-length' && /^\d+$/.test(String(v)) && !h['transfer-encoding'])) ||
            lk === 'set-cookie'
          )
            continue;
          // It would clear the cookies of the whole site, the console's and other apps' included: only what stays on this address.
          if (lk === 'clear-site-data') {
            const own = String(v)
              .split(',')
              .map((x) => x.trim())
              .filter((x) => /^"(cache|storage)"$/i.test(x));
            if (own.length) reply.header(k, own.join(', '));
            continue;
          }
          if (lk === 'location') reply.header(k, rewriteLocation(String(v), ap));
          else if (lk === 'www-authenticate' && !isAgent) {
            const offers = offersThatWork(([] as string[]).concat(v).join(', '));
            if (offers) reply.header(k, offers);
          } else reply.header(k, v);
        }
        // Upstream cookies stay host-only on the app origin and may not shadow platform cookies.
        // Rebuilt attribute by attribute: browsers trim spaces around attribute names (`; Domain =x`),
        // so a regex on `domain=` is not enough to keep cookies host-only.
        const own = ([] as string[]).concat(h['set-cookie'] ?? []).filter((c) => !PLATFORM_COOKIE_RE.test(c));
        const learned = secure ? learnCookies(ap.held_cookies ?? [], own) : undefined;
        if (learned)
          void db
            .query(`UPDATE applications SET held_cookies = $2 WHERE id = $1`, [ap.id, learned])
            .catch((e) => req.log.warn({ err: e }, 'cookie names not remembered'));
        const cookies = own.map((c) =>
          holdCookie(
            c
              .split(';')
              .filter((part, i) => i === 0 || part.split('=')[0]!.trim().toLowerCase() !== 'domain')
              .join(';'),
            secure,
            rawTarget,
          ),
        );
        if (cookies.length)
          reply.header('set-cookie', [...cookies, ...releaseHeld(cookies, req.headers.cookie ?? '', rawTarget)]);
        if (idn.isolated) {
          // Until a remote browser isolation service is integrated: read-only, no file downloads, no caching.
          // Pages, scripts, styles, fonts, images and media still render, so they can be saved by hand.
          if (isolatedFile(h)) {
            reply.removeHeader('content-length');
            reply.removeHeader('content-type');
            reply.removeHeader('content-disposition');
            reply.removeHeader('content-encoding');
            for (const k of ['etag', 'last-modified', 'expires']) reply.removeHeader(k);
            reply.header('cache-control', 'no-store'); // or the browser would keep this refusal as long as the app wanted its file kept
            return reply
              .status(403)
              .type('text/html')
              .send(
                denyPage(
                  'Downloads are blocked',
                  {
                    reasons: [
                      'Your device is not managed, so this app is available in restricted (isolated) mode, which blocks downloads.',
                    ],
                    remediation: ['Use a managed, healthy device for full access.'],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
          }
          reply.header('cache-control', 'no-store');
        }
        return undefined;
      };
      /** tools/list: only the tools the agent may use reach it, as JSON or as an event stream. Anything unreadable fails closed. */
      const sendFilteredTools = async (
        rules: McpRules,
        h: Record<string, string | string[] | undefined>,
        body: Readable,
      ) => {
        reply.removeHeader('content-length');
        const enc = String(h['content-encoding'] ?? 'identity').toLowerCase();
        if (enc !== 'identity') {
          body.destroy();
          reply.removeHeader('content-encoding');
          reply.header('content-type', 'application/json');
          return reply
            .status(502)
            .send(
              rpcError(
                null,
                'The MCP server answered compressed although DNB asked it not to; its tool list could not be checked.',
                'MCP_UNREADABLE',
              ),
            );
        }
        reply.removeHeader('content-encoding');
        const type = String(h['content-type'] ?? '').toLowerCase();
        if (type.startsWith('text/event-stream')) {
          const out = sseFilter(rules);
          pipeline(body, out, () => undefined);
          return reply.send(out);
        } // a broken answer ends the agent's stream too
        const chunks: Buffer[] = [];
        let n = 0;
        for await (const c of body as AsyncIterable<Buffer>) {
          n += c.length;
          if (n > MCP_ANSWER_LIMIT) {
            body.destroy();
            return reply
              .status(502)
              .send(rpcError(null, "The MCP server's tool list is too large to check.", 'MCP_UNREADABLE'));
          }
          chunks.push(c);
        }
        const text = Buffer.concat(chunks)
          .toString('utf8')
          .replace(/^\uFEFF/, '');
        // By what it is, not only by what it is called: a list sent as text/plain is a list.
        return reply.send(
          type.includes('json') || /^\s*[[{]/.test(text) ? filterToolsAnswer(rules, text) : filterSseText(rules, text),
        );
      };
      const unavailable = (why: string, status = 502) =>
        reply
          .status(status)
          .type('text/html')
          .send(
            denyPage(
              `${ap.name} did not respond`,
              { reasons: [why], remediation: ['Try again shortly. If this continues, contact the application owner.'] },
              req.id,
              config.webOrigin,
            ),
          );

      // 6a. Streaming data path (default): HTTP/1.1 over a flow-controlled tunnel stream.
      const group = ap.connector_group_id;
      const streamable =
        streams.connected(group).length > 0 || (await d.cluster.ownersCached(group, 'stream')).length > 0;
      if (streamable) {
        const tooBusy = (why = 'DNB is serving as many people and programs as it can at the moment.') =>
          reply
            .status(503)
            .header('retry-after', '10')
            .type('text/html')
            .send(
              denyPage(
                `${ap.name} can't be opened now`,
                { reasons: [why], remediation: ['Try again in a moment. If this lasts, tell your administrator.'] },
                req.id,
                config.webOrigin,
              ),
            );
        // Per-principal pool: a person, or an agent (plus the user it acts for). Never shared.
        const principal = `${ap.tenant_id}|${isAgent ? `a:${idn.agentId}:${idn.userId}` : `u:${idn.userId}`}`;
        const agent = webAgents.get(
          group,
          ap.id,
          ap.internal_host,
          ap.internal_port,
          ap.protocol === 'https',
          principal,
        );
        if (!agent) {
          metrics.tunnelRequests.inc({ result: 'error' });
          return tooBusy();
        }
        // Always with its length, or in chunks: without either, Node sends the body of a GET or DELETE as bare bytes, and the app
        // reads them as the NEXT request, which nobody has checked.
        const framing: Record<string, string> = bodyBuf
          ? { 'content-length': String(bodyBuf.length) }
          : !bodyStream
            ? {}
            : declared > 0 && req.headers['transfer-encoding'] === undefined
              ? { 'content-length': String(declared) }
              : { 'transfer-encoding': 'chunked' };
        const newRequest = () =>
          (ap.protocol === 'https' ? httpsRequest : httpRequest)({
            agent,
            host: ap.internal_host,
            port: ap.internal_port,
            method: req.method,
            path,
            headers: {
              ...headers,
              host: `${ap.internal_host}:${ap.internal_port}`,
              ...(ws ? { connection: 'Upgrade', upgrade: 'websocket' } : {}),
              ...framing,
            },
            timeout: UPSTREAM_IDLE_MS,
          });
        let upstream = newRequest();
        let opened: { socket: Socket; head: Buffer } | undefined;
        // Browser went away → abort upstream. (Watch the RESPONSE: IncomingMessage 'close' fires as soon as the
        // request body has been read, which would kill every streamed upload.)
        reply.raw.once('close', () => {
          if (!reply.raw.writableFinished) upstream.destroy();
        });
        try {
          const answer = () =>
            new Promise<IncomingMessage>((resolve, reject) => {
              upstream.once('response', resolve);
              upstream.once('error', reject);
              // A "101 Switching Protocols" nobody asked for is neither a response nor an error: it would hang the request forever.
              upstream.once('upgrade', (r, socket, head) => {
                if (ws && switched(r)) {
                  opened = { socket: socket as Socket, head };
                  resolve(r);
                  return;
                }
                socket.destroy();
                reject(new Error('the application switched protocols without being asked'));
              });
              const sent = upstream;
              sent.on('timeout', () => {
                // A visitor who paused a download (or a video): it is them who don't read, not the app that is silent. Not for ever, though.
                if (reply.raw.writableNeedDrain && !reply.raw.destroyed) {
                  const enough = setTimeout(() => sent.destroy(), PAUSED_MS);
                  enough.unref();
                  sent.once('close', () => clearTimeout(enough));
                  reply.raw.once('drain', () => {
                    clearTimeout(enough);
                    sent.setTimeout(UPSTREAM_IDLE_MS);
                  });
                  return;
                }
                sent.destroy(Object.assign(new Error('upstream timed out'), { code: 'ETIMEDOUT' }));
              });
              if (bodyStream) {
                bodyStream.on('error', (e) => upstream.destroy(e));
                bodyStream.pipe(upstream);
              } else upstream.end(bodyBuf);
            });
          // The app may close a kept connection just when we use it. Reading again is safe; anything else could be done twice.
          const again = (e: NodeJS.ErrnoException) =>
            upstream.reusedSocket &&
            e.code === 'ECONNRESET' &&
            (req.method === 'GET' || req.method === 'HEAD') &&
            !ws &&
            !bodyStream &&
            !bodyBuf?.length &&
            !reply.raw.destroyed;
          const res = await answer().catch((e: NodeJS.ErrnoException) => {
            if (!again(e)) throw e;
            upstream = newRequest();
            upstream.setHeader('connection', 'close');
            return answer();
          });
          if (!validStatus(res.statusCode)) {
            res.destroy();
            return unavailable('The application sent an answer that is not valid HTTP.');
          }
          metrics.tunnelRequests.inc({ result: 'ok' });
          const blocked = respondHeaders(res.headers);
          if (blocked) {
            res.destroy();
            return blocked;
          }
          if (opened) {
            const visitor = req.raw.socket;
            reply.hijack();
            if (visitor.destroyed) {
              opened.socket.destroy();
              return reply;
            }
            sockets.add(visitor);
            visitor.once('close', () => sockets.delete(visitor));
            visitor.write(
              switchingProtocols(
                res,
                ([] as string[]).concat((reply.getHeader('set-cookie') as string[] | undefined) ?? []),
              ),
            );
            if (opened.head.length) visitor.write(opened.head);
            const first = early.get(req.raw);
            if (first) opened.socket.write(first);
            relay(visitor, opened.socket, used);
            return reply;
          }
          if (ws) reply.header('connection', 'close'); // the app said no: its answer goes back as it is
          reply.status(res.statusCode ?? 502);
          // What the person takes out of the app. Along with the pipe, so it changes nothing about the flow.
          if (meter) {
            meter.request();
            reply.raw.once('pipe', (src: Readable) => {
              src.on('data', (c: Buffer) => meter.bytes(c.length));
            });
          }
          // The page of an event stream waits for the head ("connected"), not for the first event. Fastify would send both together.
          if (/^text\/event-stream/i.test(String(res.headers['content-type'] ?? '')))
            reply.raw.once('pipe', () => reply.raw.flushHeaders());
          if (filterTools) return sendFilteredTools(filterTools, res.headers, res);
          return reply.send(wholeOrError(res, req.method));
        } catch (e) {
          const err = e as NodeJS.ErrnoException;
          metrics.tunnelRequests.inc({ result: err.code === 'ETIMEDOUT' ? 'timeout' : 'error' });
          if (err.code === 'DNB_METHOD_OVERRIDE')
            return reply
              .status(400)
              .send({ error: { code: 'VALIDATION_FAILED', message: METHOD_OVERRIDE_REFUSED, requestId: req.id } });
          if (err.code === 'DNB_BUSY') return tooBusy(err.message);
          if (err.code === 'DNB_UPLOAD_TOO_LARGE')
            return reply
              .status(413)
              .type('text/html')
              .send(
                denyPage(
                  'Upload too large',
                  {
                    reasons: [`Uploads are limited to ${Math.round(MAX_UPLOAD / 1048576)} MB.`],
                    remediation: ['Contact your administrator if you need to send larger files.'],
                  },
                  req.id,
                  config.webOrigin,
                ),
              );
          if (err.code === 'ETIMEDOUT')
            return reply
              .status(504)
              .type('text/html')
              .send(
                denyPage(
                  `${ap.name} timed out`,
                  { reasons: ['The application did not answer in time.'], remediation: ['Try again in a moment.'] },
                  req.id,
                  config.webOrigin,
                ),
              );
          // Details (internal host, port, TLS names) go to the log, not to the user's browser.
          if (!(err instanceof NoStreamError)) {
            const f = upstreamFailure(err.code, req.id);
            req.log.warn({ err: err.message, code: err.code, app: ap.id }, f.log);
            return unavailable(f.user);
          }
          // The stream channel went away between the check and the open: fall through to long-poll.
        }
      }

      // 6b. Fallback: long-poll job relay (connectors without a stream channel). Buffered, ≤ 10 MiB. Never for an https app: there the
      // connector would speak TLS with the app and read everything, and a hijacked one could bring that about by opening no channel.
      if (ap.protocol === 'https') {
        metrics.tunnelRequests.inc({ result: 'error' });
        return unavailable(
          'This app needs a connector with a streaming channel, and none is connected right now. Try again in a moment.',
          503,
        );
      }
      if (ws)
        return unavailable(
          'WebSockets need a connector with a streaming channel, and none is connected right now.',
          503,
        );
      if (bodyStream)
        return unavailable('Large uploads need a connector with a streaming channel (update the connector).', 503);
      try {
        const r = await hub.dispatch(
          group,
          {
            kind: 'http',
            appId: ap.id,
            target: { host: ap.internal_host, port: ap.internal_port, protocol: ap.protocol },
            method: req.method,
            path,
            headers,
            bodyB64: bodyBuf?.length ? bodyBuf.toString('base64') : undefined,
          },
          20_000,
        );
        metrics.tunnelRequests.inc({ result: r.ok ? 'ok' : 'upstream_error' });
        if (!r.ok) {
          req.log.warn({ err: r.error, app: ap.id }, 'connector could not reach app');
          return unavailable(`The connector could not reach the application. Quote request ID ${req.id} to IT.`);
        }
        if (!validStatus(r.status ?? 200)) return unavailable('The application sent an answer that is not valid HTTP.');
        // The connector relays the app's bytes as they are (compressed or not), so Content-Encoding stays.
        const blocked = respondHeaders({
          ...(r.headers ?? {}),
          'set-cookie': r.setCookies ?? (r.headers?.['set-cookie'] ? [r.headers['set-cookie']] : []),
        });
        if (blocked) return blocked;
        if (req.method !== 'HEAD') reply.removeHeader('content-length'); // counted from the body
        reply.status(r.status ?? 200);
        if (meter) {
          meter.request();
          meter.bytes(Math.floor((r.bodyB64?.length ?? 0) * 0.75));
        }
        if (filterTools)
          return sendFilteredTools(
            filterTools,
            r.headers ?? {},
            Readable.from([r.bodyB64 ? Buffer.from(r.bodyB64, 'base64') : Buffer.alloc(0)]),
          );
        // nosemgrep: direct-response-write -- the app's own answer on the app's own address: passing it on is the point
        return reply.send(r.bodyB64 ? Buffer.from(r.bodyB64, 'base64') : '');
      } catch (e) {
        metrics.tunnelRequests.inc({ result: e instanceof TunnelTimeoutError ? 'timeout' : 'error' });
        if (e instanceof NoConnectorError)
          return unavailable('No connector of its network is connected right now.', 503);
        return reply
          .status(504)
          .type('text/html')
          .send(
            denyPage(
              `${ap.name} timed out`,
              { reasons: ['The connector did not answer in time.'], remediation: ['Try again in a moment.'] },
              req.id,
              config.webOrigin,
            ),
          );
      }
    };
    proxy.all('/__dnb_app/:alias', handler as never);
    proxy.all('/__dnb_app/:alias/*', handler);
  });
}
