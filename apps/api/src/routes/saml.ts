import { strengthOf } from '../services/signInEvidence.ts';
import type { FastifyInstance, FastifyReply } from 'fastify';
import formbody from '@fastify/formbody';
import { z } from 'zod';
import { randomBytes } from 'node:crypto';
import { sha256 } from '../lib/crypto.ts';
import { hasPermission } from '@dnb/shared';
import { browserCookie, SESSION_COOKIE, sessionCookieOpts, setCsrfCookie } from '../app.ts';
import { noteSignIn } from '../services/unusual.ts';
import type { AppDeps } from '../app.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { requirePerm, route } from '../lib/http.ts';
import { linkResult, linkSessionUser, resolveFederatedUser, ssoErrorCode } from '../services/federation.ts';
import {
  acsUrl,
  attr,
  authnInstant,
  DbCacheProvider,
  parseIdpMetadata,
  samlEvidence,
  samlFor,
  spEntityId,
  type SamlIdpRow,
} from '../services/saml.ts';
import { createUserSession, endPreviousSession } from './auth.ts';

/** Redirect targets for federated sign-in land on the console origin. */
/** An address in the console: anything but a path there (an absolute or protocol-relative address) goes to its start page. */
export const toConsole = (webOrigin: string, path: string) =>
  `${webOrigin.replace(/\/$/, '')}${path.startsWith('/') && !path.startsWith('//') ? path : '/'}`;
/** Where the browser goes after starting single sign-on: the provider's own sign-in page (from its stored settings), or a console path. */
export const ssoStartTarget = (webOrigin: string, url: string) =>
  /^https?:\/\//.test(url) ? url : toConsole(webOrigin, url);

/**
 * Browser binding for SP-initiated SAML (login-CSRF defence, like the OIDC state cookie): /start sets a
 * random nonce cookie and stores its hash with the AuthnRequest; the ACS only accepts a response posted
 * by the browser holding that cookie. The IdP posts cross-site, so the cookie must be SameSite=None
 * (which requires Secure: https, or http://localhost where browsers allow Secure cookies). On https it is
 * a __Host- cookie (like every platform cookie): a sibling app origin can't plant one with a Domain
 * attribute (cookie tossing), which would otherwise let an attacker supply their own nonce.
 */
const bindingCookie = (publicUrl: string) => {
  const u = new URL(publicUrl);
  const https = u.protocol === 'https:';
  const secure = https || ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  return {
    name: `${https ? '__Host-' : ''}dnb_saml`,
    opts: { path: '/', httpOnly: true, secure, sameSite: (secure ? 'none' : 'lax') as 'none' | 'lax', maxAge: 600 },
  };
};

/** Begin a sign-in, a test login or a "link my account": sets the binding cookie and returns the IdP URL. */
export async function samlStart(
  d: Pick<AppDeps, 'db' | 'config'>,
  reply: FastifyReply,
  idp: SamlIdpRow,
  meta: { test?: boolean; link?: string; fresh?: boolean; previous?: string; browser?: string },
): Promise<string> {
  const cache = new DbCacheProvider(d.db);
  const nonce = randomBytes(24).toString('base64url');
  cache.pendingMeta = {
    idpId: idp.id,
    test: !!meta.test,
    link: meta.link,
    previous: meta.previous,
    browser: meta.browser,
    binding: sha256(nonce),
  };
  const bc = bindingCookie(d.config.publicUrl);
  reply.setCookie(bc.name, nonce, bc.opts);
  return samlFor(d.db, d.config, idp, cache, { fresh: !!meta.fresh || !!meta.link }).getAuthorizeUrlAsync(
    idp.id,
    undefined,
    {},
  );
}

export default async function samlRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;
  const load = (id: string) =>
    db.one<SamlIdpRow>(
      `SELECT * FROM identity_providers WHERE id = $1 AND kind = 'saml' AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
      [id],
    );

  // ---- SP metadata (give this URL or file to the IdP) -----------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/saml/:id/metadata',
      summary: 'SAML service provider metadata for this IdP connection',
      tag: 'Auth',
      auth: 'none',
    },
    async (req, reply) => {
      const idp = await load(req.params.id!);
      if (!idp) throw notFound('SAML identity provider');
      const head = '<?xml version="1.0"?>\n';
      // nosemgrep: raw-html-format -- XML made of our own address and an id we gave; nothing of a visitor
      const xml = `${head}<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${spEntityId(config, idp.id)}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" AuthnRequestsSigned="false" WantAssertionsSigned="true">
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${acsUrl(config)}" index="1"/>
  </SPSSODescriptor>
</EntityDescriptor>`;
      return reply.type('application/samlmetadata+xml').send(xml);
    },
  );

  // ---- Wizard helper: parse IdP metadata ------------------------------------------------------
  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-providers/saml/parse-metadata',
      summary: 'Extract SSO URL, entity ID and certificate from IdP metadata XML',
      tag: 'Identity',
      permission: 'idp:write',
      body: z.object({ xml: z.string().min(50).max(200_000) }),
    },
    async (req, _r, { body }) => {
      requirePerm(req, 'idp:write');
      const m = parseIdpMetadata(body.xml);
      return {
        ssoUrl: m.ssoUrl,
        entityId: m.entityId,
        cert: m.certs
          .map((c) => `-----BEGIN CERTIFICATE-----\n${c.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----`)
          .join('\n'),
      };
    },
  );

  // ---- Start (SP-initiated) ---------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/saml/:id/start',
      summary: 'Begin SAML sign-in (redirects to the IdP)',
      tag: 'Auth',
      auth: 'none',
    },
    async (req, reply) => {
      const idp = await load(req.params.id!);
      if (!idp) throw notFound('SAML identity provider');
      const test = (req.query as Record<string, string>).test === '1';
      if (
        test &&
        !(
          req.auth?.state === 'active' &&
          hasPermission(req.auth.roles, 'idp:write') &&
          req.auth.tenantId === idp.tenant_id
        )
      )
        throw new AppError('FORBIDDEN', 'Only identity administrators can run a test login.');
      if (!idp.enabled && !test) throw new AppError('NOT_FOUND', 'This sign-in option is not enabled.');
      const browser = req.cookies[browserCookie(config)];
      return reply.redirect(
        await samlStart(app.deps, reply, idp, {
          test,
          previous: req.auth?.sessionId,
          browser: browser && sha256(browser),
          fresh: (req.query as Record<string, string>).fresh === '1',
        }),
      ); // the provider's sign-in address from its stored settings
    },
  );

  // ---- Assertion consumer service ----------------------------------------------------------------
  await app.register(async (acs) => {
    await acs.register(formbody, { bodyLimit: 512 * 1024 });
    route(
      acs,
      {
        method: 'POST',
        url: '/api/auth/saml/acs',
        summary: 'SAML assertion consumer service (HTTP-POST binding)',
        tag: 'Auth',
        auth: 'none',
        rateLimit: { max: config.signInIpPerMinute, timeWindow: '1 minute' }, // office-sized, like the other sign-in routes
        body: z.object({ SAMLResponse: z.string().min(20).max(400_000), RelayState: z.string().max(80).optional() }),
      },
      async (req, reply, { body }) => {
        let link: string | undefined; // the session that asked to link its account, once we know this is such a request
        const fail = (msg: string) =>
          reply.redirect(toConsole(config.webOrigin, link ? linkResult(msg) : `/login?error=${ssoErrorCode(msg)}`));
        const idpId = body.RelayState ?? '';
        const idp = /^idp_[0-9a-f]{32}$/.test(idpId) ? await load(idpId) : undefined;
        if (!idp) return fail('Unknown sign-in request. Start again from the sign-in page.');
        const cache = new DbCacheProvider(db);
        let profile;
        try {
          ({ profile } = await samlFor(db, config, idp, cache).validatePostResponseAsync({
            SAMLResponse: body.SAMLResponse,
          }));
        } catch (e) {
          const msg = (e as Error).message;
          if (typeof cache.consumedMeta?.link === 'string') link = cache.consumedMeta.link;
          else metrics.failedLogins.inc({ reason: 'saml' });
          const kind = link ? 'user.idp_linked' : 'auth.login';
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'saml' },
            action: cache.consumedMeta?.test ? 'idp.test_login' : kind,
            result: 'failure',
            reason: `SAML response rejected: ${msg}`,
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
          });
          if (cache.consumedMeta?.test) {
            await db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [
              idp.id,
              JSON.stringify({ ok: false, error: msg }),
            ]);
            return reply.redirect(toConsole(config.webOrigin, `/admin/identity-providers/${idp.id}?test=failed`));
          }
          return fail("Your identity provider's response could not be verified. Contact your administrator.");
        }
        const meta = cache.consumedMeta ?? {};
        if (!profile || meta.idpId !== idp.id)
          return fail('Sign-in request mismatch. Start again from the sign-in page.');
        if (!cache.consumed) {
          // A concurrent request answered the same AuthnRequest first: this one is a replay.
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'saml' },
            action: 'auth.login',
            result: 'failure',
            reason: 'SAML response replayed concurrently (InResponseTo already consumed)',
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
          });
          return fail('Sign-in request expired. Start again from the sign-in page.');
        }
        // The response must come back to the browser that started this sign-in (login CSRF).
        const bc = bindingCookie(config.publicUrl);
        const bound = req.cookies[bc.name];
        reply.clearCookie(bc.name, { path: '/', secure: bc.opts.secure });
        if (typeof meta.binding !== 'string' || !bound || sha256(bound) !== meta.binding) {
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'saml' },
            action: meta.test ? 'idp.test_login' : 'auth.login',
            result: 'failure',
            reason: 'SAML response posted by a browser that did not start this sign-in (possible login CSRF)',
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
          });
          return fail('Sign-in request mismatch. Start again from the sign-in page.');
        }
        if (typeof meta.link === 'string') link = meta.link;
        const m = idp.claim_mappings ?? {};
        const mappedEmail = attr(profile, m.email === 'email' ? 'email' : m.email);
        // The fallbacks help to find an address at all, but only the attribute the administrator chose is trusted for linking.
        const emailRaw = mappedEmail ?? profile.email ?? profile.mail ?? profile.nameID;
        const email = String(Array.isArray(emailRaw) ? emailRaw[0] : (emailRaw ?? ''))
          .trim()
          .toLowerCase();
        const nameRaw =
          attr(profile, m.name === 'name' ? 'displayName' : m.name) ??
          attr(profile, 'name') ??
          (profile as Record<string, unknown>).displayName;
        const name = String(Array.isArray(nameRaw) ? nameRaw[0] : (nameRaw ?? email));
        const groupsRaw = attr(profile, m.groups ?? 'groups');
        const extGroups = (Array.isArray(groupsRaw) ? groupsRaw : groupsRaw ? [groupsRaw] : []).map(String);
        const evidence = samlEvidence(profile, m.mfa === 'amr' ? undefined : m.mfa);
        const strength = strengthOf(evidence);
        const mapped = idp.group_mappings.filter((g) => extGroups.includes(g.claim)).map((g) => g.groupId);
        /** Refused after the answer was read: said in the log too, with the reason. */
        const refused = async (msg: string) => {
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'saml' },
            action: meta.test ? 'idp.test_login' : 'auth.login',
            result: 'failure',
            reason: msg,
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
          });
          return fail(msg);
        };
        if (!profile.nameID) return refused('The SAML assertion has no NameID.');
        // A transient NameID is another one at every sign-in: the person would be let in once and never recognized again.
        const transient = String(profile.nameIDFormat ?? '').endsWith(':transient');
        if (transient && !meta.test)
          return refused(
            'Your identity provider sends a temporary name for you (transient NameID). Ask your administrator to switch it to a persistent one.',
          );
        if (meta.test) {
          const result = {
            ok: !!email.includes('@') && !transient,
            nameID: profile.nameID,
            email,
            name,
            groups: extGroups,
            mappedGroups: mapped,
            authStrength: strength,
            ...(idp.trust_email_for_linking
              ? {}
              : {
                  note: 'People who already have an account here are refused at their first sign-in through this provider until they link it under Security, because its email addresses are not trusted (see the settings of this provider). New people get an account.',
                }),
            ...(transient
              ? {
                  error:
                    'The provider sends a transient NameID, which changes at every sign-in. Set it to persistent (or the email address).',
                }
              : email.includes('@')
                ? {}
                : { error: `No email found — map the email attribute (currently "${m.email ?? 'email'}").` }),
          };
          await db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [
            idp.id,
            JSON.stringify(result),
          ]);
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'idp-test' },
            action: 'idp.test_login',
            result: result.ok ? 'success' : 'failure',
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
            details: result,
          });
          return reply.redirect(
            toConsole(config.webOrigin, `/admin/identity-providers/${idp.id}?test=${result.ok ? 'success' : 'failed'}`),
          );
        }
        if (!idp.enabled) return refused('This sign-in option is not enabled.');
        if (!email.includes('@')) return refused('Your identity provider did not send an email address.');
        if (link) {
          try {
            await linkSessionUser(app.deps, {
              idp,
              subject: String(profile.nameID),
              email,
              sessionId: link,
              ip: req.clientIp,
              requestId: req.id,
            });
          } catch (e) {
            const msg = e instanceof AppError ? e.message : 'Unexpected error during sign-in.';
            await audit.record({
              tenantId: idp.tenant_id,
              actor: { type: 'system', label: 'saml' },
              action: 'user.idp_linked',
              result: 'failure',
              reason: msg,
              target: { type: 'identity_provider', id: idp.id, label: idp.name },
              sourceIp: req.clientIp,
              requestId: req.id,
            });
            return fail(msg);
          }
          return reply.redirect(toConsole(config.webOrigin, linkResult()));
        }
        let user;
        try {
          user = await resolveFederatedUser(app.deps, {
            idp,
            subject: String(profile.nameID),
            email,
            name,
            emailVerified: idp.trust_email_for_linking && mappedEmail != null,
            mappedGroups: mapped,
            allowNewUnverified: true,
          });
        } catch (e) {
          const msg = e instanceof AppError ? e.message : 'Sign-in failed.';
          await audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'saml' },
            action: 'auth.login',
            result: 'failure',
            reason: msg,
            target: { type: 'identity_provider', id: idp.id, label: idp.name },
            sourceIp: req.clientIp,
            requestId: req.id,
            details: { email },
          });
          return fail(msg);
        }
        if (user.status !== 'active') {
          await app.deps.audit.record({
            tenantId: idp.tenant_id,
            actor: { type: 'user', id: user.id, label: email },
            action: 'auth.login',
            result: 'failure',
            reason: 'the account is disabled',
            target: { type: 'user', id: user.id, label: email },
            sourceIp: req.clientIp,
            requestId: req.id,
            details: { method: 'saml', idp: idp.name },
          });
          return fail('Your account is disabled.');
        }
        // The provider posts from its own site, so the browser's session cookie (SameSite=Lax) doesn't come along: the sign-in
        // that is being replaced was noted when it started, in the request only this browser can answer.
        await endPreviousSession(db, req, typeof meta.previous === 'string' ? meta.previous : undefined);
        const s = await createUserSession(db, {
          tenantId: idp.tenant_id,
          userId: user.id,
          authStrength: strength,
          state: 'active',
          ip: req.clientIp,
          ua: req.headers['user-agent'],
          ttlMinutes: config.sessionTtlMinutes,
          authenticatedAt: authnInstant(typeof profile.getAssertionXml === 'function' ? profile.getAssertionXml() : ''),
        });
        reply.setCookie(SESSION_COOKIE, s.token, sessionCookieOpts(config, config.sessionTtlMinutes * 60));
        setCsrfCookie(reply, config);
        await db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [user.id]);
        metrics.logins.inc({ method: 'saml' });
        await audit.record({
          tenantId: idp.tenant_id,
          actor: { type: 'user', id: user.id, label: email },
          action: 'auth.login',
          result: 'success',
          target: { type: 'user', id: user.id, label: email },
          sourceIp: req.clientIp,
          requestId: req.id,
          details: { method: 'saml', idp: idp.name, authStrength: strength, groups: mapped },
        });
        await noteSignIn(
          app.deps,
          req,
          reply,
          { tenantId: idp.tenant_id, userId: user.id, email },
          typeof meta.browser === 'string' ? meta.browser : null,
        );
        return reply.redirect(toConsole(config.webOrigin, '/'));
      },
    );
  });
}
