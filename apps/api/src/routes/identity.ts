import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { encrypt, newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route } from '../lib/http.ts';
import { discover, redirectUri } from '../services/oidc.ts';

const mappings = z.object({ email: z.string().max(60), name: z.string().max(60), groups: z.string().max(60), mfa: z.string().max(60) }).partial();
const groupMappings = z.array(z.object({ claim: z.string().min(1).max(200), groupId: z.string().max(64) })).max(200);

const idpBody = z.object({
  name: z.string().trim().min(1).max(80),
  kind: z.enum(['oidc', 'saml']),
  issuerUrl: z.string().url().max(300).optional(),
  clientId: z.string().max(300).optional(),
  clientSecret: z.string().max(500).optional(),
  scopes: z.string().max(300).optional(),
  claimMappings: mappings.optional(),
  groupMappings: groupMappings.optional(),
  samlMetadata: z.string().max(200_000).optional(),
});

/** Identity provider configuration + guided-setup helpers. Client secrets are write-only. */
export default async function identityRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const SAFE_COLS = `id, name, kind, enabled, issuer_url, client_id, (client_secret_enc IS NOT NULL) AS has_client_secret, scopes, claim_mappings, group_mappings, last_test_at, last_test_result, created_at, updated_at`;

  route(app, { method: 'GET', url: '/api/identity-providers', summary: 'List identity providers', tag: 'Identity', permission: 'idp:read' }, async (req) => {
    const a = requirePerm(req, 'idp:read');
    return { items: await db.query(`SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at`, [a.tenantId]), redirectUri: redirectUri(config.publicUrl) };
  });

  route(app, { method: 'GET', url: '/api/identity-providers/:id', summary: 'Identity provider detail', tag: 'Identity', permission: 'idp:read' }, async (req) => {
    const a = requirePerm(req, 'idp:read');
    const r = await db.one(`SELECT ${SAFE_COLS} FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    return { ...r, redirectUri: redirectUri(config.publicUrl) };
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
    const id = newId('idp');
    await db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, issuer_url, client_id, client_secret_enc, scopes, claim_mappings, group_mappings, saml_metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,COALESCE($8,'openid email profile groups'),COALESCE($9,'{"email":"email","name":"name","groups":"groups","mfa":"amr"}'::jsonb),COALESCE($10,'[]'::jsonb),$11)`,
      [id, a.tenantId, body.name, body.kind, body.issuerUrl ?? null, body.clientId ?? null, body.clientSecret ? encrypt(body.clientSecret, config.encryptionKey) : null, body.scopes ?? null,
       body.claimMappings ? JSON.stringify({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr', ...body.claimMappings }) : null, body.groupMappings ? JSON.stringify(body.groupMappings) : null, body.samlMetadata ?? null]);
    await audit.record({ ...auditBase(req), action: 'idp.created', result: 'success', target: { type: 'identity_provider', id, label: body.name }, details: { ...body, clientSecret: body.clientSecret ? 'set' : undefined } });
    reply.status(201);
    return { id, redirectUri: redirectUri(config.publicUrl) };
  });

  route(app, { method: 'PATCH', url: '/api/identity-providers/:id', summary: 'Update an identity provider', tag: 'Identity', permission: 'idp:write', body: idpBody.partial().extend({ enabled: z.boolean().optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'idp:write');
    const cur = await db.one<{ name: string; last_test_result: { ok?: boolean } | null; kind: string }>(`SELECT name, last_test_result, kind FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!cur) throw notFound('Identity provider');
    if (body.enabled && cur.kind === 'saml') throw new AppError('VALIDATION_FAILED', 'SAML sign-in is not available yet. The configuration is saved and will be used once SAML support ships.');
    if (body.enabled && !cur.last_test_result?.ok) throw new AppError('VALIDATION_FAILED', 'Run a successful test login before enabling this identity provider.');
    await db.query(
      `UPDATE identity_providers SET name = COALESCE($3, name), issuer_url = COALESCE($4, issuer_url), client_id = COALESCE($5, client_id),
              client_secret_enc = COALESCE($6, client_secret_enc), scopes = COALESCE($7, scopes), claim_mappings = COALESCE($8, claim_mappings),
              group_mappings = COALESCE($9, group_mappings), enabled = COALESCE($10, enabled), updated_at = now()
        WHERE tenant_id = $1 AND id = $2`,
      [a.tenantId, req.params.id, body.name ?? null, body.issuerUrl ?? null, body.clientId ?? null, body.clientSecret ? encrypt(body.clientSecret, config.encryptionKey) : null,
       body.scopes ?? null, body.claimMappings ? JSON.stringify({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr', ...body.claimMappings }) : null,
       body.groupMappings ? JSON.stringify(body.groupMappings) : null, body.enabled ?? null]);
    await audit.record({ ...auditBase(req), action: body.enabled === true ? 'idp.enabled' : body.enabled === false ? 'idp.disabled' : 'idp.updated', result: 'success', target: { type: 'identity_provider', id: req.params.id, label: cur.name }, details: { ...body, clientSecret: body.clientSecret ? 'rotated' : undefined } });
    return { ok: true };
  });

  route(app, { method: 'POST', url: '/api/identity-providers/:id/test', summary: 'Start a test login (opens the IdP; no session is created)', tag: 'Identity', permission: 'idp:write' }, async (req) => {
    const a = requirePerm(req, 'idp:write');
    const r = await db.one<{ issuer_url: string | null; kind: string }>(`SELECT issuer_url, kind FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    if (r.kind !== 'oidc' || !r.issuer_url) throw new AppError('VALIDATION_FAILED', 'Test login is available for OIDC providers.');
    await discover(r.issuer_url, config.allowPrivateIdpUrls);
    return { testUrl: `/api/auth/oidc/${req.params.id}/start?test=1` };
  });

  route(app, { method: 'DELETE', url: '/api/identity-providers/:id', summary: 'Delete an identity provider', tag: 'Identity', permission: 'idp:write' }, async (req) => {
    const a = requirePerm(req, 'idp:write');
    const r = await db.one<{ name: string }>(`UPDATE identity_providers SET deleted_at = now(), enabled = false, client_secret_enc = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Identity provider');
    await audit.record({ ...auditBase(req), action: 'idp.deleted', result: 'success', target: { type: 'identity_provider', id: req.params.id, label: r.name } });
    return { ok: true };
  });
}
