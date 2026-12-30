import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Req } from '../app.ts';
import { notFound } from '../lib/errors.ts';
import { denyInEmergencySession, requireAuth, route } from '../lib/http.ts';
import { oidcStart } from '../services/oidc.ts';
import type { SamlIdpRow } from '../services/saml.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { samlStart, ssoStartTarget } from './saml.ts';

/**
 * "Link my account to single sign-on", from the Security page. Administrators are never linked by email alone (a
 * mistake at the identity provider would hand over the organization), so they prove both sides: this session, with a
 * recent MFA sign-in, and a sign-in at the provider. Starting it is a POST (CSRF-protected): another site can't begin
 * it in someone's browser.
 */
export default async function ssoLinkRoutes(app: FastifyInstance) {
  const { db, config } = app.deps;

  route(
    app,
    {
      method: 'GET',
      url: '/api/auth/sso-link',
      summary: 'Single sign-on providers, and the one my account is linked to',
      tag: 'Auth',
    },
    async (req) => {
      const a = requireAuth(req);
      const linked = await db.one<{ id: string; name: string; enabled: boolean }>(
        `SELECT i.id, i.name, i.enabled FROM users u JOIN identity_providers i ON i.id = u.idp_id AND i.deleted_at IS NULL WHERE u.id = $1 AND u.tenant_id = $2 AND u.external_id IS NOT NULL`,
        [a.userId, a.tenantId],
      );
      const providers = a.breakGlass
        ? []
        : await db.query<{ id: string; name: string }>(
            `SELECT id, name FROM identity_providers WHERE tenant_id = $1 AND enabled AND kind IN ('oidc', 'saml') AND deleted_at IS NULL AND for_guests = (SELECT guest FROM users WHERE id = $2) ORDER BY name`,
            [a.tenantId, a.userId],
          );
      return { linked: linked ?? null, providers };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/sso-link',
      summary: 'Start linking my account to a provider (needs a recent MFA sign-in); returns where to send the browser',
      tag: 'Auth',
      body: z.object({ providerId: z.string().max(64) }),
    },
    async (req, reply, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'link accounts to single sign-on');
      requireRecentStrongAuth(a, 'linking your account');
      const idp = await db.one<SamlIdpRow & { kind: string }>(
        `SELECT * FROM identity_providers WHERE id = $1 AND tenant_id = $2 AND enabled AND kind IN ('oidc', 'saml') AND deleted_at IS NULL`,
        [body.providerId, a.tenantId],
      );
      if (!idp) throw notFound('Identity provider');
      const url =
        idp.kind === 'saml'
          ? await samlStart(app.deps, reply, idp, { link: a.sessionId })
          : await oidcStart(app.deps, req as Req, reply, idp.id, { linkSessionId: a.sessionId });
      return { url: ssoStartTarget(config.webOrigin, url) };
    },
  );
}
