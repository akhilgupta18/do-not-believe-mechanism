import { X509Certificate } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { subjectsPerClient } from '@dnb/shared';
import { z } from 'zod';
import { endAppsOf } from './directory.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route, safeName, denyInEmergencySession } from '../lib/http.ts';
import { assertSeen, fingerprint, seen } from '../lib/seen.ts';
import { keepOneSuperAdmin } from '../services/superAdmins.ts';
import { canVouchForMfa, isSharedIssuer, superAdminHasSso } from '../services/federation.ts';
import { discover, issuerKey, redirectUri } from '../services/oidc.ts';
import { DOMAIN_RE } from '../services/tenant.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { changeLines, secondAdmin } from '../services/secondAdmin.ts';
import { acsUrl, certList, parseIdpMetadata, spEntityId } from '../services/saml.ts';

// Up to 200 characters: the standard Entra ID and ADFS claim names are URLs (…/2005/05/identity/claims/emailaddress has 66).
const mappings = z
  .object({
    email: z.string().max(200),
    name: z.string().max(200),
    groups: z.string().max(200),
    mfa: z.string().max(200),
  })
  .partial();
const groupMappings = z.array(z.object({ claim: z.string().min(1).max(200), groupId: z.string().max(64) })).max(200);

const idpBody = z.object({
  name: safeName(80),
  kind: z.enum(['oidc', 'saml']),
  issuerUrl: z.string().url().max(300).optional(),
  clientId: z.string().max(300).optional(),
  /** null takes it away (a public client, PKCE only). */
  clientSecret: z.string().max(500).nullable().optional(),
  scopes: z.string().max(300).optional(),
  claimMappings: mappings.optional(),
  groupMappings: groupMappings.optional(),
  samlMetadata: z.string().max(200_000).optional(),
  samlSsoUrl: z.string().url().max(500).optional(),
  samlIdpEntityId: z.string().max(500).optional(),
  samlCert: z.string().max(50_000).optional(),
  trustEmailForLinking: z.boolean().optional(),
  /** A partner company's provider: signs in invited guests only. */
  forGuests: z.boolean().optional(),
  /** Everyone who signs in here has used a second factor, although the provider doesn't report it (Google). OIDC only. */
  trustMfa: z.boolean().optional(),
  /** Email domains this provider may create accounts for (services/federation.ts). */
  allowedDomains: z
    .array(z.string().trim().toLowerCase().regex(DOMAIN_RE, 'Enter a domain such as example.com'))
    .max(50)
    .optional(),
});

/** Identity provider configuration + guided-setup helpers. Client secrets are write-only. */
export default async function identityRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const SAFE_COLS = `id, name, kind, enabled, issuer_url, client_id, (client_secret_enc IS NOT NULL) AS has_client_secret, scopes, claim_mappings, group_mappings, allowed_domains, last_test_at, last_test_result, created_at, updated_at,
    saml_sso_url, saml_idp_entity_id, (saml_idp_cert IS NOT NULL) AS has_saml_cert, trust_email_for_linking, trust_mfa, for_guests`;
  /** Everything the edit form shows and saves; not the results of test logins. */
  const idpSeen = (r: Record<string, unknown>) =>
    fingerprint(
      [
        'name',
        'enabled',
        'issuer_url',
        'client_id',
        'scopes',
        'claim_mappings',
        'group_mappings',
        'allowed_domains',
        'saml_sso_url',
        'saml_idp_entity_id',
        'trust_email_for_linking',
        'trust_mfa',
        'for_guests',
      ].map((k) => r[k] ?? null),
    );
  const assertCanVouch = (kind: string, issuer: string | null | undefined) => {
    if (kind !== 'oidc')
      throw new AppError(
        'VALIDATION_FAILED',
        'A SAML provider reports the second factor itself: choose the attribute that says so in the claim mappings.',
      );
    if (!canVouchForMfa(issuer))
      throw new AppError(
        'VALIDATION_FAILED',
        'This address signs in accounts of any company, so nobody can say that they all use a second factor. Use the address of your own tenant.',
      );
  };
  const samlInfo = (r: { id: string; kind: string }) =>
    r.kind === 'saml'
      ? {
          spEntityId: spEntityId(config, r.id),
          acsUrl: acsUrl(config),
          spMetadataUrl: `${config.publicUrl.replace(/\/$/, '')}/api/auth/saml/${r.id}/metadata`,
        }
      : {};

  route(
    app,
    {
      method: 'GET',
      url: '/api/identity-providers',
      summary: 'List identity providers',
      tag: 'Identity',
      permission: 'idp:read',
    },
    async (req) => {
      const a = requirePerm(req, 'idp:read');
      const rows = await db.query<{ id: string; kind: string; issuer_url: string | null; for_guests: boolean }>(
        `SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at`,
        [a.tenantId],
      );
      const verified = !!(await db.one(
        `SELECT 1 FROM tenant_domains WHERE tenant_id = $1 AND verified_at IS NOT NULL LIMIT 1`,
        [a.tenantId],
      ));
      /** What an empty list of allowed domains means here (services/federation.ts, assertDomainAllowed). */
      const limit = (r: (typeof rows)[number]) => {
        if (r.for_guests) return 'needed';
        if (!isSharedIssuer(r.issuer_url)) return 'none';
        return verified ? 'verified' : 'needed';
      };
      return { items: rows.map((r) => ({ ...r, seen: idpSeen(r), sign_up_limit: limit(r), ...samlInfo(r) })) };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/identity-providers/:id',
      summary: 'Identity provider detail',
      tag: 'Identity',
      permission: 'idp:read',
    },
    async (req) => {
      const a = requirePerm(req, 'idp:read');
      const r = await db.one<{ id: string; kind: string; issuer_url: string | null }>(
        `SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!r) throw notFound('Identity provider');
      return {
        ...r,
        seen: idpSeen(r),
        ...samlInfo(r),
        ...(r.issuer_url ? { redirectUri: redirectUri(config.publicUrl, a.tenantId, r.issuer_url) } : {}),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-providers/discover',
      summary: 'Wizard step: validate an issuer URL via OIDC discovery',
      tag: 'Identity',
      permission: 'idp:write',
      body: z.object({ issuerUrl: z.string().max(300) }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'idp:write');
      try {
        const d = await discover(body.issuerUrl.trim(), config.allowPrivateIdpUrls);
        return {
          ok: true,
          issuer: d.issuer,
          authorizationEndpoint: d.authorization_endpoint,
          tokenEndpoint: d.token_endpoint,
          jwksUri: d.jwks_uri,
          algorithms: d.id_token_signing_alg_values_supported ?? [],
          redirectUri: redirectUri(config.publicUrl, a.tenantId, body.issuerUrl),
        };
      } catch (e) {
        return {
          ok: false,
          message:
            e instanceof AppError
              ? e.message
              : "Discovery failed. Check that the URL is your IdP's issuer (it should serve /.well-known/openid-configuration).",
        };
      }
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-providers',
      summary: 'Create an identity provider (disabled until tested; super admin)',
      tag: 'Identity',
      permission: 'idp:write',
      body: idpBody,
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'idp:write');
      denyInEmergencySession(a, 'add identity providers');
      // A new provider decides who it is (issuer or SAML certificate) and can link existing accounts by email
      // (OIDC email_verified, SAML "trust email"): the same power as changing a provider's connection.
      if (!a.roles.includes('super_admin'))
        throw new AppError(
          'FORBIDDEN',
          'Only a super admin can add an identity provider: it can sign people in to existing accounts.',
          { reason: 'SUPER_ADMIN_REQUIRED' },
        );
      requireRecentStrongAuth(a, 'adding an identity provider');
      if (body.kind === 'oidc' && (!body.issuerUrl || !body.clientId))
        throw new AppError('VALIDATION_FAILED', 'Issuer URL and client ID are required for OIDC.', {
          fields: [
            !body.issuerUrl && { path: 'issuerUrl', message: 'Required' },
            !body.clientId && { path: 'clientId', message: 'Required' },
          ].filter(Boolean),
        });
      if (body.kind === 'saml') {
        if (body.samlMetadata && (!body.samlSsoUrl || !body.samlCert)) {
          const m = parseIdpMetadata(body.samlMetadata);
          body.samlSsoUrl ??= m.ssoUrl;
          body.samlIdpEntityId ??= m.entityId;
          body.samlCert ??= m.certs.join('\n\n');
        }
        if (!body.samlSsoUrl || !body.samlCert)
          throw new AppError(
            'VALIDATION_FAILED',
            'SAML needs the IdP SSO URL and signing certificate (or paste the IdP metadata).',
            {
              fields: [
                !body.samlSsoUrl && { path: 'samlSsoUrl', message: 'Required' },
                !body.samlCert && { path: 'samlCert', message: 'Required' },
              ].filter(Boolean),
            },
          );
        if (!/^https:\/\//.test(body.samlSsoUrl) && !config.allowPrivateIdpUrls)
          throw new AppError('VALIDATION_FAILED', 'The SSO URL must use https://', {
            fields: [{ path: 'samlSsoUrl', message: 'Must be https' }],
          });
        certList(body.samlCert);
      }
      if (body.trustMfa) assertCanVouch(body.kind, body.issuerUrl);
      const id = newId('idp');
      await db.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, issuer_url, client_id, client_secret_enc, scopes, claim_mappings, group_mappings, saml_metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,COALESCE($8,'openid email profile groups'),COALESCE($9,'{"email":"email","name":"name","groups":"groups","mfa":"amr"}'::jsonb),COALESCE($10,'[]'::jsonb),$11)`,
        [
          id,
          a.tenantId,
          body.name,
          body.kind,
          body.issuerUrl ?? null,
          body.clientId ?? null,
          body.clientSecret ? await app.deps.keys.encrypt(a.tenantId, 'idp.client_secret', body.clientSecret) : null,
          body.scopes ?? null,
          body.claimMappings
            ? JSON.stringify({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr', ...body.claimMappings })
            : null,
          body.groupMappings ? JSON.stringify(body.groupMappings) : null,
          body.samlMetadata ?? null,
        ],
      );
      if (body.allowedDomains)
        await db.query(`UPDATE identity_providers SET allowed_domains = $2 WHERE id = $1`, [
          id,
          [...new Set(body.allowedDomains)],
        ]);
      if (body.forGuests) await db.query(`UPDATE identity_providers SET for_guests = true WHERE id = $1`, [id]);
      if (body.trustMfa) await db.query(`UPDATE identity_providers SET trust_mfa = true WHERE id = $1`, [id]);
      if (body.trustEmailForLinking)
        await db.query(`UPDATE identity_providers SET trust_email_for_linking = true WHERE id = $1`, [id]);
      if (body.kind === 'saml')
        await db.query(
          `UPDATE identity_providers SET saml_sso_url = $2, saml_idp_entity_id = $3, saml_idp_cert = $4 WHERE id = $1`,
          [id, body.samlSsoUrl, body.samlIdpEntityId ?? null, body.samlCert],
        );
      await audit.record({
        ...auditBase(req),
        action: 'idp.created',
        result: 'success',
        target: { type: 'identity_provider', id, label: body.name },
        details: {
          ...body,
          samlMetadata: body.samlMetadata ? '(metadata)' : undefined,
          clientSecret: body.clientSecret ? 'set' : undefined,
        },
      });
      reply.status(201);
      return {
        id,
        ...(body.issuerUrl ? { redirectUri: redirectUri(config.publicUrl, a.tenantId, body.issuerUrl) } : {}),
        ...samlInfo({ id, kind: body.kind }),
      };
    },
  );

  /** With password sign-in off, the last enabled IdP can't be disabled or deleted (nobody could sign in). */
  const assertNotLastSso = async (tenantId: string, idpId: string) => {
    const t = await db.one<{ local: boolean }>(
      `SELECT COALESCE((settings->>'localLoginEnabled')::boolean, true) AS local FROM tenants WHERE id = $1`,
      [tenantId],
    );
    if (t?.local !== false) return;
    const others = await db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM identity_providers WHERE tenant_id = $1 AND id <> $2 AND enabled AND NOT for_guests AND deleted_at IS NULL`,
      [tenantId, idpId],
    );
    if ((others?.n ?? 0) === 0)
      throw new AppError(
        'CONFLICT',
        'This is the only enabled identity provider and password sign-in is off: nobody could sign in. Turn password sign-in back on first (Settings), or enable another provider.',
      );
    if ((await superAdminHasSso(db, tenantId)) && !(await superAdminHasSso(db, tenantId, idpId)))
      throw new AppError(
        'CONFLICT',
        'Super admins sign in only with this identity provider, and password sign-in is off. Link a super admin to another provider first (Security → Single sign-on), or turn password sign-in back on.',
      );
  };

  /** End the sessions of everyone who signs in with it (a provider someone took over), except the caller's own. */
  const signOutProvider = async (a: { tenantId: string; sessionId: string; userId: string }, idpId: string) => {
    const ended = await db.query<{ id: string }>(
      `UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id <> $3 AND user_id IN (SELECT id FROM users WHERE tenant_id = $1 AND idp_id = $2) RETURNING id`,
      [a.tenantId, idpId, a.sessionId],
    );
    await endAppsOf(db, ended, a.userId, 'identity provider switched off');
    return ended.length;
  };

  /** Switch a provider off, unless it is the only way in for the last super admin. An emergency session may: it is there for a provider someone took over. */
  const switchOff = (
    a: { tenantId: string; breakGlass?: boolean },
    change: (t: Pick<typeof db, 'query'>) => Promise<unknown>,
  ) => (a.breakGlass ? db.tx(change) : keepOneSuperAdmin(db, a.tenantId, change));

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/identity-providers/:id',
      summary: 'Update an identity provider',
      tag: 'Identity',
      permission: 'idp:write',
      body: idpBody.partial().extend({
        enabled: z.boolean().optional(),
        signOut: z.boolean().optional().describe('With enabled: false: also sign out everyone who uses it'),
        seen,
      }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'idp:write');
      // During an emergency a provider may only be switched off (a compromised IdP), never set up or changed.
      if (
        a.breakGlass &&
        !(body.enabled === false && Object.keys(body).every((k) => ['enabled', 'signOut', 'seen'].includes(k)))
      )
        denyInEmergencySession(a, 'change identity providers (switching one off is allowed)');
      if (body.samlMetadata) {
        const m = parseIdpMetadata(body.samlMetadata);
        body.samlSsoUrl ??= m.ssoUrl;
        body.samlIdpEntityId ??= m.entityId;
        body.samlCert ??= m.certs.join('\n\n');
      }
      const cur = await db.one<{
        name: string;
        last_test_result: { ok?: boolean } | null;
        kind: string;
        issuer_url: string | null;
        client_id: string | null;
        enabled: boolean;
        saml_sso_url: string | null;
        saml_idp_entity_id: string | null;
        saml_idp_cert: string | null;
        trust_email_for_linking: boolean | null;
        trust_mfa: boolean;
        for_guests: boolean;
        allowed_domains: string[];
        claim_mappings: Record<string, string> | null;
        group_mappings: unknown[] | null;
        scopes: string | null;
      }>(
        `SELECT name, group_mappings, scopes, last_test_result, kind, issuer_url, client_id, enabled, saml_sso_url, saml_idp_entity_id, saml_idp_cert, trust_email_for_linking, trust_mfa, for_guests, allowed_domains, claim_mappings FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!cur) throw notFound('Identity provider');
      const seenNow = async (t: Pick<typeof db, 'query'>, lock = '') =>
        idpSeen(
          (
            await t.query<Record<string, unknown>>(
              `SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND id = $2 ${lock}`,
              [a.tenantId, req.params.id],
            )
          )[0]!,
        );
      // Read after `cur`: if it changed in between, the check under the lock below notices.
      const atStart = await seenNow(db);
      assertSeen(body.seen, atStart);
      // Changing where/how we connect makes the provider untested again: it is disabled and the old
      // test result cleared, preserving the invariant "enabled ⇒ passed a test login".
      // WHO the provider is (issuer, client id, SAML entity / certificate / SSO URL). Changing it is the
      // power to sign in as anyone linked to this provider, super admins included, so it is super-admin
      // only. A client-secret rotation alone does not change who the IdP is and keeps it enabled.
      const connectionChanged =
        (body.issuerUrl !== undefined && body.issuerUrl !== cur.issuer_url) ||
        (body.clientId !== undefined && body.clientId !== cur.client_id) ||
        (body.samlSsoUrl !== undefined && body.samlSsoUrl !== cur.saml_sso_url) ||
        (body.samlIdpEntityId !== undefined && body.samlIdpEntityId !== (cur.saml_idp_entity_id ?? '')) ||
        // The same certificate in other line breaks is the same certificate (the setup wizard sends everything again).
        (body.samlCert !== undefined &&
          certList(body.samlCert).join() !== (cur.saml_idp_cert ? certList(cur.saml_idp_cert).join() : ''));
      // Who may sign up, and which value counts as someone's email address, decide who gets which account: as much as trusting
      // the provider's email addresses at all.
      const domainsChanged =
        body.allowedDomains !== undefined &&
        [...new Set(body.allowedDomains)].sort((a, b) => a.localeCompare(b)).join() !==
          [...(cur.allowed_domains ?? [])].sort((a, b) => a.localeCompare(b)).join();
      // Claims left out keep their value: filling them with the defaults would change them without anyone asking (or being checked).
      const claims = body.claimMappings && {
        email: 'email',
        name: 'name',
        groups: 'groups',
        mfa: 'amr',
        ...cur.claim_mappings,
        ...body.claimMappings,
      };
      const emailClaimChanged = !!claims && claims.email !== (cur.claim_mappings?.email ?? 'email');
      // The claim that says how someone signed in decides MFA and phishing-resistant access: as much trust as the email claim.
      const mfaClaimChanged = !!claims && claims.mfa !== (cur.claim_mappings?.mfa ?? 'amr');
      const trustChanged =
        (body.trustEmailForLinking !== undefined && body.trustEmailForLinking !== !!cur.trust_email_for_linking) ||
        domainsChanged ||
        emailClaimChanged ||
        mfaClaimChanged ||
        (body.trustMfa !== undefined && body.trustMfa !== cur.trust_mfa) ||
        (body.forGuests !== undefined && body.forGuests !== cur.for_guests);
      // What was said about the old provider says nothing about another one.
      const trustMfa = body.trustMfa ?? (connectionChanged ? false : cur.trust_mfa);
      if (trustMfa) assertCanVouch(cur.kind, body.issuerUrl ?? cur.issuer_url);
      if ((connectionChanged || trustChanged) && !a.roles.includes('super_admin')) {
        throw new AppError(
          'FORBIDDEN',
          'Only a super admin can change which identity provider this connection trusts (issuer, client ID, SAML certificate, its email addresses, its second factor, the email or sign-in-strength claim, or which email domains may sign up). You can still rotate the client secret.',
        );
      }
      // Another issuer (or SAML entity, or a new client ID at Entra ID, which names people per client): its subjects are other people's, even where they look the same. Links of the old one end.
      const anotherIssuer =
        (body.issuerUrl !== undefined && issuerKey(body.issuerUrl) !== issuerKey(cur.issuer_url ?? body.issuerUrl)) ||
        (body.samlIdpEntityId !== undefined &&
          !!cur.saml_idp_entity_id &&
          body.samlIdpEntityId !== cur.saml_idp_entity_id) ||
        (body.clientId !== undefined && body.clientId !== cur.client_id && subjectsPerClient(cur.issuer_url ?? '')) ||
        // SAML without an entity ID: another address together with another certificate is another provider.
        (!cur.saml_idp_entity_id &&
          !!cur.saml_sso_url &&
          body.samlSsoUrl !== undefined &&
          body.samlSsoUrl !== cur.saml_sso_url &&
          body.samlCert !== undefined &&
          body.samlCert !== cur.saml_idp_cert);
      const trustEmail =
        body.trustEmailForLinking ?? (anotherIssuer && cur.trust_email_for_linking ? false : undefined);
      const switchedOn = body.enabled === true && !cur.enabled;
      if (connectionChanged || trustChanged) requireRecentStrongAuth(a, 'changing whom this identity provider trusts');
      if (body.enabled && !connectionChanged && !cur.last_test_result?.ok)
        throw new AppError('VALIDATION_FAILED', 'Run a successful test login before enabling this identity provider.');
      if (connectionChanged || trustChanged || switchedOn) {
        // Whoever decides that can sign in as the second administrator, too. Switching one on is the moment a new provider starts to
        // count, so then the approver sees all of it, not only what this request changes.
        const print = (cert: string | null | undefined) =>
          cert ? certList(cert).map((c) => new X509Certificate(Buffer.from(c, 'base64')).fingerprint256) : null;
        const fields: [string, unknown, unknown][] = [
          ['Name', cur.name, body.name],
          ['Switched on', cur.enabled, body.enabled],
          ['Sign out everyone who uses it', false, body.signOut],
          ['Issuer', cur.issuer_url, body.issuerUrl],
          ['Client ID', cur.client_id, body.clientId],
          ['Sign-in address (SAML)', cur.saml_sso_url, body.samlSsoUrl],
          ['Entity ID (SAML)', cur.saml_idp_entity_id, body.samlIdpEntityId],
          [
            'Signing certificate (SAML)',
            print(cur.saml_idp_cert),
            body.samlCert === undefined ? undefined : print(body.samlCert),
          ],
          ['Trust its email addresses', !!cur.trust_email_for_linking, trustEmail],
          ['Trust its second factor', cur.trust_mfa, trustMfa],
          ['For guests only', cur.for_guests, body.forGuests],
          ['Email domains', cur.allowed_domains, body.allowedDomains],
          ['Claims', cur.claim_mappings, claims],
          ['Groups', cur.group_mappings, body.groupMappings],
          ['Scopes', cur.scopes, body.scopes],
        ];
        const { last_test_result: _t, ...state } = cur;
        await secondAdmin(app.deps, req, {
          kind: 'idp.trust',
          summary: switchedOn
            ? `Let people sign in with the identity provider "${cur.name}"`
            : `Change whom the identity provider "${cur.name}" trusts or who it is`,
          target: { type: 'identity_provider', id: req.params.id, label: cur.name },
          superOnly: true,
          state,
          changes: [
            ...fields.flatMap(([k, was, now]) =>
              switchedOn && k !== 'Switched on' && now === undefined
                ? changeLines(k, null, was || null).map((l) => l.replace(': none → ', ': '))
                : changeLines(k, was, now),
            ),
            ...(body.clientSecret !== undefined
              ? [body.clientSecret === null ? 'No client secret any more' : 'Another client secret']
              : []),
          ],
        });
      }
      // New connection settings switch the provider off until a test login passes: the same as switching it off.
      // An emergency session may switch off the only provider: that is what it is for when someone took the provider over.
      // For guests only: it refuses our own people from then on, which is the same for them.
      if (
        (body.enabled === false || connectionChanged || (body.forGuests && !cur.for_guests)) &&
        cur.enabled &&
        !a.breakGlass
      )
        await assertNotLastSso(a.tenantId, req.params.id!);
      if (body.samlCert) certList(body.samlCert);
      if (body.samlSsoUrl && !/^https:\/\//.test(body.samlSsoUrl) && !config.allowPrivateIdpUrls)
        throw new AppError('VALIDATION_FAILED', 'The SSO URL must use https://', {
          fields: [{ path: 'samlSsoUrl', message: 'Must be https' }],
        });
      if (connectionChanged && body.enabled)
        throw new AppError(
          'VALIDATION_FAILED',
          'Save the new connection settings and run a test login before enabling.',
        );
      let unlinked = 0;
      if (connectionChanged && body.issuerUrl) await discover(body.issuerUrl, config.allowPrivateIdpUrls); // fail fast on a bad issuer
      const secretEnc = body.clientSecret
        ? await app.deps.keys.encrypt(a.tenantId, 'idp.client_secret', body.clientSecret)
        : null;
      // One step, under a lock: asking the issuer can take seconds, and whatever somebody else saved meanwhile must not be undone.
      const write = async (t: Pick<typeof db, 'query'>) => {
        assertSeen(atStart, await seenNow(t, 'FOR UPDATE'));
        if (connectionChanged) {
          await t.query(
            `UPDATE identity_providers SET enabled = false, last_test_result = NULL, last_test_at = NULL WHERE id = $1`,
            [req.params.id],
          );
          if (anotherIssuer)
            unlinked = (
              await t.query(
                `UPDATE users SET idp_id = NULL, external_id = NULL, updated_at = now() WHERE tenant_id = $1 AND idp_id = $2 AND external_id IS NOT NULL RETURNING id`,
                [a.tenantId, req.params.id],
              )
            ).length;
        }
        await t.query(
          `UPDATE identity_providers SET name = COALESCE($3, name), issuer_url = COALESCE($4, issuer_url), client_id = COALESCE($5, client_id),
              client_secret_enc = CASE WHEN $11::boolean THEN NULL ELSE COALESCE($6, client_secret_enc) END, scopes = COALESCE($7, scopes), claim_mappings = COALESCE($8, claim_mappings),
              group_mappings = COALESCE($9, group_mappings), enabled = COALESCE($10, enabled), updated_at = now()
        WHERE tenant_id = $1 AND id = $2`,
          [
            a.tenantId,
            req.params.id,
            body.name ?? null,
            body.issuerUrl ?? null,
            body.clientId ?? null,
            secretEnc,
            body.scopes ?? null,
            claims ? JSON.stringify(claims) : null,
            body.groupMappings ? JSON.stringify(body.groupMappings) : null,
            body.enabled ?? null,
            body.clientSecret === null,
          ],
        );
        if (body.forGuests !== undefined && body.forGuests !== cur.for_guests)
          await t.query(`UPDATE identity_providers SET for_guests = $2 WHERE id = $1`, [req.params.id, body.forGuests]);
        if (trustMfa !== cur.trust_mfa)
          await t.query(`UPDATE identity_providers SET trust_mfa = $2 WHERE id = $1`, [req.params.id, trustMfa]);
        // Taken back: at once, also for the people who are signed in on this word.
        if (cur.trust_mfa && !trustMfa)
          await t.query(
            `UPDATE user_sessions SET auth_strength = 'password', mfa_vouched = false WHERE mfa_vouched AND revoked_at IS NULL AND tenant_id = $1
      AND user_id IN (SELECT u.id FROM users u LEFT JOIN identity_providers i ON i.id = u.idp_id WHERE u.tenant_id = $1 AND i.trust_mfa IS NOT TRUE)`,
            [a.tenantId],
          );
        if (body.allowedDomains !== undefined)
          await t.query(`UPDATE identity_providers SET allowed_domains = $2 WHERE id = $1`, [
            req.params.id,
            [...new Set(body.allowedDomains)],
          ]);
        if (
          body.samlSsoUrl !== undefined ||
          body.samlIdpEntityId !== undefined ||
          body.samlCert !== undefined ||
          trustEmail !== undefined
        ) {
          await t.query(
            `UPDATE identity_providers SET saml_sso_url = COALESCE($2, saml_sso_url), saml_idp_entity_id = COALESCE($3, saml_idp_entity_id), saml_idp_cert = COALESCE($4, saml_idp_cert), trust_email_for_linking = COALESCE($5, trust_email_for_linking) WHERE id = $1`,
            [
              req.params.id,
              body.samlSsoUrl ?? null,
              body.samlIdpEntityId ?? null,
              body.samlCert ?? null,
              trustEmail ?? null,
            ],
          );
        }
        await audit.record(
          {
            ...auditBase(req),
            action: body.enabled === true ? 'idp.enabled' : body.enabled === false ? 'idp.disabled' : 'idp.updated',
            result: 'success',
            target: { type: 'identity_provider', id: req.params.id, label: cur.name },
            details: {
              ...body,
              seen: undefined,
              clientSecret: body.clientSecret ? 'rotated' : body.clientSecret === null ? 'removed' : undefined,
              retestRequired: connectionChanged,
              wasEnabled: cur.enabled,
            },
          },
          t as typeof db,
        );
      };
      const off = body.enabled === false || connectionChanged || (body.forGuests && !cur.for_guests);
      await (off && cur.enabled ? switchOff(a, write) : db.tx(write));
      const signedOut = body.signOut && body.enabled === false ? await signOutProvider(a, req.params.id!) : 0;
      return {
        ok: true,
        retestRequired: connectionChanged,
        disabled: connectionChanged && cur.enabled,
        unlinked,
        signedOut,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/identity-providers/:id/test',
      summary: 'Start a test login (opens the IdP; no session is created)',
      tag: 'Identity',
      permission: 'idp:write',
    },
    async (req) => {
      const a = requirePerm(req, 'idp:write');
      // startedAt is the database's clock, like last_test_at: a newer result belongs to this test, whatever the browser's clock says.
      const r = await db.one<{
        issuer_url: string | null;
        kind: string;
        saml_sso_url: string | null;
        started_at: Date;
      }>(
        `SELECT issuer_url, kind, saml_sso_url, now() AS started_at FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!r) throw notFound('Identity provider');
      const startedAt = new Date(r.started_at).toISOString();
      if (r.kind === 'saml') {
        if (!r.saml_sso_url) throw new AppError('VALIDATION_FAILED', 'Add the IdP SSO URL and certificate first.');
        return { testUrl: `/api/auth/saml/${req.params.id}/start?test=1`, startedAt };
      }
      if (r.kind !== 'oidc' || !r.issuer_url)
        throw new AppError('VALIDATION_FAILED', 'Test login is available for OIDC and SAML providers.');
      await discover(r.issuer_url, config.allowPrivateIdpUrls);
      return { testUrl: `/api/auth/oidc/${req.params.id}/start?test=1`, startedAt };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/identity-providers/:id',
      summary: 'Delete an identity provider',
      tag: 'Identity',
      permission: 'idp:write',
      query: z.object({ signOut: z.enum(['true', 'false']).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'idp:write');
      // There is no undo, and everyone's link to it is gone: more than switching it off, which stays possible at any time.
      denyInEmergencySession(a, 'delete identity providers (switching one off is allowed)');
      requireRecentStrongAuth(a, 'deleting an identity provider');
      await assertNotLastSso(a.tenantId, req.params.id!);
      const r = await keepOneSuperAdmin(db, a.tenantId, (t) =>
        t.one<{ name: string }>(
          `UPDATE identity_providers SET deleted_at = now(), enabled = false, client_secret_enc = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
          [a.tenantId, req.params.id],
        ),
      );
      if (!r) throw notFound('Identity provider');
      // Its word about second factors ends with it, and its sessions too if asked.
      await db.query(
        `UPDATE user_sessions SET auth_strength = 'password', mfa_vouched = false WHERE tenant_id = $1 AND mfa_vouched AND revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE idp_id = $2)`,
        [a.tenantId, req.params.id],
      );
      const signedOut = query.signOut === 'true' ? await signOutProvider(a, req.params.id!) : 0;
      // Whoever has the provider has its token for creating accounts, too.
      const tokens = await db.query<{ name: string }>(
        `UPDATE scim_tokens SET revoked_at = now() WHERE tenant_id = $1 AND idp_id = $2 AND revoked_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      await audit.record({
        ...auditBase(req),
        action: 'idp.deleted',
        result: 'success',
        target: { type: 'identity_provider', id: req.params.id, label: r.name },
        details: { signedOut, scimTokensRevoked: tokens.map((x) => x.name) },
      });
      return { ok: true, signedOut, scimTokensRevoked: tokens.length };
    },
  );
}
