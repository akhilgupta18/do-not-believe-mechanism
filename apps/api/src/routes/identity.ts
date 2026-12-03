import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route, safeName } from '../lib/http.ts';
import { superAdminHasSso } from '../services/federation.ts';
import { discover, redirectUri } from '../services/oidc.ts';
import { acsUrl, certList, parseIdpMetadata, spEntityId } from '../services/saml.ts';

const mappings = z.object({ email: z.string().max(60), name: z.string().max(60), groups: z.string().max(60), mfa: z.string().max(60) }).partial();
const groupMappings = z.array(z.object({ claim: z.string().min(1).max(200), groupId: z.string().max(64) })).max(200);

const idpBody = z.object({
  name: safeName(80),
  kind: z.enum(['oidc', 'saml']),
  issuerUrl: z.string().url().max(300).optional(),
  clientId: z.string().max(300).optional(),
  clientSecret: z.string().max(500).optional(),
  scopes: z.string().max(300).optional(),
  claimMappings: mappings.optional(),
  groupMappings: groupMappings.optional(),
  samlMetadata: z.string().max(200_000).optional(),
  samlSsoUrl: z.string().url().max(500).optional(),
  samlIdpEntityId: z.string().max(500).optional(),
  samlCert: z.string().max(50_000).optional(),
  trustEmailForLinking: z.boolean().optional(),
});

/** Identity provider configuration + guided-setup helpers. Client secrets are write-only. */
export default async function identityRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const SAFE_COLS = `id, name, kind, enabled, issuer_url, client_id, (client_secret_enc IS NOT NULL) AS has_client_secret, scopes, claim_mappings, group_mappings, last_test_at, last_test_result, created_at, updated_at,
    saml_sso_url, saml_idp_entity_id, (saml_idp_cert IS NOT NULL) AS has_saml_cert, trust_email_for_linking`;
  const samlInfo = (r: { id: string; kind: string }) => r.kind === 'saml' ? { spEntityId: spEntityId(config, r.id), acsUrl: acsUrl(config), spMetadataUrl: `${config.publicUrl.replace(/\/$/, '')}/api/auth/saml/${r.id}/metadata` } : {};

  route(app, { method: 'GET', url: '/api/identity-providers', summary: 'List identity providers', tag: 'Identity', permission: 'idp:read' }, async (req) => {
    const a = requirePerm(req, 'idp:read');
    const rows = await db.query<{ id: string; kind: string }>(`SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at`, [a.tenantId]);
    return { items: rows.map((r) => ({ ...r, ...samlInfo(r) })), redirectUri: redirectUri(config.publicUrl) };
  });

  route(app, { method: 'GET', url: '/api/identity-providers/:id', summary: 'Identity provider detail', tag: 'Identity', permission: 'idp:read' }, async (req) => {
    const a = requirePerm(req, 'idp:read');
    const r = await db.one(`SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    return { ...r, ...samlInfo(r as { id: string; kind: string }), redirectUri: redirectUri(config.publicUrl) };
  });

  route(app, { method: 'POST', url: '/api/identity-providers/discover', summary: 'Wizard step: validate an issuer URL via OIDC discovery', tag: 'Identity', permission: 'idp:write', body: z.object({ issuerUrl: z.string().max(300) }) }, async (req, _r, { body }) => {
    requirePerm(req, 'idp:write');
    try {
      const d = await discover(body.issuerUrl.trim(), config.allowPrivateIdpUrls);
      return { ok: true, issuer: d.issuer, authorizationEndpoint: d.authorization_endpoint, tokenEndpoint: d.token_endpoint, jwksUri: d.jwks_uri, algorithms: d.id_token_signing_alg_values_supported ?? [], redirectUri: redirectUri(config.publicUrl) };
    } catch (e) {
      return { ok: false, message: e instanceof AppError ? e.message : 'Discovery failed. Check that the URL is your IdP\'s issuer (it should serve /.well-known/openid-configuration).' };
    }
  });

  route(app, { method: 'POST', url: '/api/identity-providers', summary: 'Create an identity provider (disabled until tested)', tag: 'Identity', permission: 'idp:write', body: idpBody }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'idp:write');
    if (body.kind === 'oidc' && (!body.issuerUrl || !body.clientId)) throw new AppError('VALIDATION_FAILED', 'Issuer URL and client ID are required for OIDC.', { fields: [!body.issuerUrl && { path: 'issuerUrl', message: 'Required' }, !body.clientId && { path: 'clientId', message: 'Required' }].filter(Boolean) });
    if (body.kind === 'saml') {
      if (body.samlMetadata && (!body.samlSsoUrl || !body.samlCert)) {
        const m = parseIdpMetadata(body.samlMetadata);
        body.samlSsoUrl ??= m.ssoUrl; body.samlIdpEntityId ??= m.entityId; body.samlCert ??= m.certs.join('\n\n');
      }
      if (!body.samlSsoUrl || !body.samlCert) throw new AppError('VALIDATION_FAILED', 'SAML needs the IdP SSO URL and signing certificate (or paste the IdP metadata).', { fields: [!body.samlSsoUrl && { path: 'samlSsoUrl', message: 'Required' }, !body.samlCert && { path: 'samlCert', message: 'Required' }].filter(Boolean) });
      if (!/^https:\/\//.test(body.samlSsoUrl) && !config.allowPrivateIdpUrls) throw new AppError('VALIDATION_FAILED', 'The SSO URL must use https://', { fields: [{ path: 'samlSsoUrl', message: 'Must be https' }] });
      certList(body.samlCert);
    }
    const id = newId('idp');
    await db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, issuer_url, client_id, client_secret_enc, scopes, claim_mappings, group_mappings, saml_metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,COALESCE($8,'openid email profile groups'),COALESCE($9,'{"email":"email","name":"name","groups":"groups","mfa":"amr"}'::jsonb),COALESCE($10,'[]'::jsonb),$11)`,
      [id, a.tenantId, body.name, body.kind, body.issuerUrl ?? null, body.clientId ?? null, body.clientSecret ? await app.deps.keys.encrypt(a.tenantId, 'idp.client_secret', body.clientSecret) : null, body.scopes ?? null,
       body.claimMappings ? JSON.stringify({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr', ...body.claimMappings }) : null, body.groupMappings ? JSON.stringify(body.groupMappings) : null, body.samlMetadata ?? null]);
    if (body.kind === 'saml') await db.query(`UPDATE identity_providers SET saml_sso_url = $2, saml_idp_entity_id = $3, saml_idp_cert = $4, trust_email_for_linking = $5 WHERE id = $1`, [id, body.samlSsoUrl, body.samlIdpEntityId ?? null, body.samlCert, body.trustEmailForLinking ?? false]);
    await audit.record({ ...auditBase(req), action: 'idp.created', result: 'success', target: { type: 'identity_provider', id, label: body.name }, details: { ...body, samlMetadata: body.samlMetadata ? '(metadata)' : undefined, clientSecret: body.clientSecret ? 'set' : undefined } });
    reply.status(201);
    return { id, redirectUri: redirectUri(config.publicUrl), ...samlInfo({ id, kind: body.kind }) };
  });

  /** With password sign-in off, the last enabled IdP can't be disabled or deleted (nobody could sign in). */
  const assertNotLastSso = async (tenantId: string, idpId: string) => {
    const t = await db.one<{ local: boolean }>(`SELECT COALESCE((settings->>'localLoginEnabled')::boolean, true) AS local FROM tenants WHERE id = $1`, [tenantId]);
    if (t?.local !== false) return;
    const others = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM identity_providers WHERE tenant_id = $1 AND id <> $2 AND enabled AND deleted_at IS NULL`, [tenantId, idpId]);
    if ((others?.n ?? 0) === 0) throw new AppError('CONFLICT', 'This is the only enabled identity provider and password sign-in is off: nobody could sign in. Turn password sign-in back on first (Settings), or enable another provider.');
    if (await superAdminHasSso(db, tenantId) && !await superAdminHasSso(db, tenantId, idpId)) throw new AppError('CONFLICT', 'Super admins sign in only with this identity provider, and password sign-in is off. Link a super admin to another provider first (Security → Single sign-on), or turn password sign-in back on.');
  };

  route(app, { method: 'PATCH', url: '/api/identity-providers/:id', summary: 'Update an identity provider', tag: 'Identity', permission: 'idp:write', body: idpBody.partial().extend({ enabled: z.boolean().optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'idp:write');
    const cur = await db.one<{ name: string; last_test_result: { ok?: boolean } | null; kind: string; issuer_url: string | null; client_id: string | null; enabled: boolean; saml_sso_url: string | null; saml_idp_entity_id: string | null; saml_idp_cert: string | null }>(
      `SELECT name, last_test_result, kind, issuer_url, client_id, enabled, saml_sso_url, saml_idp_entity_id, saml_idp_cert FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!cur) throw notFound('Identity provider');
    // Changing where/how we connect makes the provider untested again: it is disabled and the old
    // test result cleared, preserving the invariant "enabled ⇒ passed a test login".
    // WHO the provider is (issuer, client id, SAML entity / certificate / SSO URL). Changing it is the
    // power to sign in as anyone linked to this provider, super admins included, so it is super-admin
    // only. A client-secret rotation alone does not change who the IdP is and keeps it enabled.
    const connectionChanged = (body.issuerUrl !== undefined && body.issuerUrl !== cur.issuer_url) || (body.clientId !== undefined && body.clientId !== cur.client_id)
      || (body.samlSsoUrl !== undefined && body.samlSsoUrl !== cur.saml_sso_url) || (body.samlIdpEntityId !== undefined && body.samlIdpEntityId !== (cur.saml_idp_entity_id ?? ''))
      // The same certificate in other line breaks is the same certificate (the setup wizard sends everything again).
      || (body.samlCert !== undefined && certList(body.samlCert).join() !== (cur.saml_idp_cert ? certList(cur.saml_idp_cert).join() : ''));
    if (connectionChanged && !a.roles.includes('super_admin')) {
      throw new AppError('FORBIDDEN', 'Only a super admin can change which identity provider this connection trusts (issuer, client ID or SAML certificate). You can still rotate the client secret.');
    }
    if (body.enabled === false && cur.enabled) await assertNotLastSso(a.tenantId, req.params.id!);
    if (body.samlCert) certList(body.samlCert);
    if (body.samlSsoUrl && !/^https:\/\//.test(body.samlSsoUrl) && !config.allowPrivateIdpUrls) throw new AppError('VALIDATION_FAILED', 'The SSO URL must use https://', { fields: [{ path: 'samlSsoUrl', message: 'Must be https' }] });
    if (connectionChanged && body.enabled) throw new AppError('VALIDATION_FAILED', 'Save the new connection settings and run a test login before enabling.');
    if (connectionChanged) {
      if (body.issuerUrl) await discover(body.issuerUrl, config.allowPrivateIdpUrls); // fail fast on a bad issuer
      await db.query(`UPDATE identity_providers SET enabled = false, last_test_result = NULL, last_test_at = NULL WHERE id = $1`, [req.params.id]);
    }
    if (body.enabled && !cur.last_test_result?.ok) throw new AppError('VALIDATION_FAILED', 'Run a successful test login before enabling this identity provider.');
    await db.query(
      `UPDATE identity_providers SET name = COALESCE($3, name), issuer_url = COALESCE($4, issuer_url), client_id = COALESCE($5, client_id),
              client_secret_enc = COALESCE($6, client_secret_enc), scopes = COALESCE($7, scopes), claim_mappings = COALESCE($8, claim_mappings),
              group_mappings = COALESCE($9, group_mappings), enabled = COALESCE($10, enabled), updated_at = now()
        WHERE tenant_id = $1 AND id = $2`,
      [a.tenantId, req.params.id, body.name ?? null, body.issuerUrl ?? null, body.clientId ?? null, body.clientSecret ? await app.deps.keys.encrypt(a.tenantId, 'idp.client_secret', body.clientSecret) : null,
       body.scopes ?? null, body.claimMappings ? JSON.stringify({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr', ...body.claimMappings }) : null,
       body.groupMappings ? JSON.stringify(body.groupMappings) : null, body.enabled ?? null]);
    if (body.samlSsoUrl !== undefined || body.samlIdpEntityId !== undefined || body.samlCert !== undefined || body.trustEmailForLinking !== undefined) {
      await db.query(`UPDATE identity_providers SET saml_sso_url = COALESCE($2, saml_sso_url), saml_idp_entity_id = COALESCE($3, saml_idp_entity_id), saml_idp_cert = COALESCE($4, saml_idp_cert), trust_email_for_linking = COALESCE($5, trust_email_for_linking) WHERE id = $1`,
        [req.params.id, body.samlSsoUrl ?? null, body.samlIdpEntityId ?? null, body.samlCert ?? null, body.trustEmailForLinking ?? null]);
    }
    await audit.record({ ...auditBase(req), action: body.enabled === true ? 'idp.enabled' : body.enabled === false ? 'idp.disabled' : 'idp.updated', result: 'success', target: { type: 'identity_provider', id: req.params.id, label: cur.name }, details: { ...body, clientSecret: body.clientSecret ? 'rotated' : undefined, retestRequired: connectionChanged, wasEnabled: cur.enabled } });
    return { ok: true, retestRequired: connectionChanged, disabled: connectionChanged && cur.enabled };
  });

  route(app, { method: 'POST', url: '/api/identity-providers/:id/test', summary: 'Start a test login (opens the IdP; no session is created)', tag: 'Identity', permission: 'idp:write' }, async (req) => {
    const a = requirePerm(req, 'idp:write');
    const r = await db.one<{ issuer_url: string | null; kind: string; saml_sso_url: string | null }>(`SELECT issuer_url, kind, saml_sso_url FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    if (r.kind === 'saml') {
      if (!r.saml_sso_url) throw new AppError('VALIDATION_FAILED', 'Add the IdP SSO URL and certificate first.');
      return { testUrl: `/api/auth/saml/${req.params.id}/start?test=1` };
    }
    if (r.kind !== 'oidc' || !r.issuer_url) throw new AppError('VALIDATION_FAILED', 'Test login is available for OIDC and SAML providers.');
    await discover(r.issuer_url, config.allowPrivateIdpUrls);
    return { testUrl: `/api/auth/oidc/${req.params.id}/start?test=1` };
  });

  route(app, { method: 'DELETE', url: '/api/identity-providers/:id', summary: 'Delete an identity provider', tag: 'Identity', permission: 'idp:write' }, async (req) => {
    const a = requirePerm(req, 'idp:write');
    await assertNotLastSso(a.tenantId, req.params.id!);
    const r = await db.one<{ name: string }>(`UPDATE identity_providers SET deleted_at = now(), enabled = false, client_secret_enc = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    await audit.record({ ...auditBase(req), action: 'idp.deleted', result: 'success', target: { type: 'identity_provider', id: req.params.id, label: r.name } });
    return { ok: true };
  });
}
