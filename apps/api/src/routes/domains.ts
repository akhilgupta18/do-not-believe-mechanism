import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { Resolver } from 'node:dns/promises';
import { newToken } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route } from '../lib/http.ts';
import { DOMAIN_RE } from '../services/tenant.ts';
import { asSystem } from '../db/scope.ts';

/** TXT lookup, replaceable in tests. */
export const txtLookup = {
  resolve: async (name: string): Promise<string[]> => {
    const r = new Resolver({ timeout: 4000, tries: 2 });
    try { return (await r.resolveTxt(name)).map((parts) => parts.join('')); } catch { return []; }
  },
};

/**
 * Tenant email domains (sign-in routing). An admin claims a domain, publishes
 *   _dnb-verify.<domain>  TXT  "dnb-domain-verification=<token>"
 * and verifies it. Users with that email domain are then routed to this organization at sign-in.
 */
export default async function domainRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;
  const domain = z.string().trim().toLowerCase().regex(DOMAIN_RE, 'Enter a domain such as example.com');

  route(app, { method: 'GET', url: '/api/settings/domains', summary: 'Email domains of this organization', tag: 'Settings', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const rows = await db.query<{ domain: string; verification_token: string; verified_at: string | null }>(`SELECT domain, verification_token, verified_at FROM tenant_domains WHERE tenant_id = $1 ORDER BY domain`, [a.tenantId]);
    return { items: rows.map((r) => ({ domain: r.domain, verified: !!r.verified_at, verifiedAt: r.verified_at, dnsRecord: { name: `_dnb-verify.${r.domain}`, type: 'TXT', value: `dnb-domain-verification=${r.verification_token}` } })) };
  });

  route(app, { method: 'POST', url: '/api/settings/domains', summary: 'Claim an email domain (then publish the TXT record and verify)', tag: 'Settings', permission: 'settings:write', body: z.object({ domain }) }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'settings:write');
    if ((await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM tenant_domains WHERE tenant_id = $1`, [a.tenantId]))!.n >= 50) throw new AppError('CONFLICT', 'An organization can claim at most 50 domains.');
    const token = newToken('dnbdv');
    await db.query(`INSERT INTO tenant_domains (tenant_id, domain, verification_token) VALUES ($1,$2,$3) ON CONFLICT (tenant_id, domain) DO NOTHING`, [a.tenantId, body.domain, token]);
    const row = await db.one<{ verification_token: string }>(`SELECT verification_token FROM tenant_domains WHERE tenant_id = $1 AND domain = $2`, [a.tenantId, body.domain]);
    await audit.record({ ...auditBase(req), action: 'tenant.domain_claimed', result: 'success', target: { type: 'tenant', id: a.tenantId, label: body.domain } });
    reply.status(201);
    return { domain: body.domain, verified: false, dnsRecord: { name: `_dnb-verify.${body.domain}`, type: 'TXT', value: `dnb-domain-verification=${row!.verification_token}` } };
  });

  route(app, { method: 'POST', url: '/api/settings/domains/:domain/verify', summary: 'Verify a claimed domain via its DNS TXT record', tag: 'Settings', permission: 'settings:write',
    rateLimit: { max: 20, timeWindow: '1 minute' } }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    const d = String(req.params.domain ?? '').toLowerCase();
    const row = await db.one<{ verification_token: string; verified_at: string | null }>(`SELECT verification_token, verified_at FROM tenant_domains WHERE tenant_id = $1 AND domain = $2`, [a.tenantId, d]);
    if (!row) throw notFound('Domain');
    if (row.verified_at) return { domain: d, verified: true };
    const records = await txtLookup.resolve(`_dnb-verify.${d}`);
    if (!records.includes(`dnb-domain-verification=${row.verification_token}`)) {
      await audit.record({ ...auditBase(req), action: 'tenant.domain_verification_failed', result: 'failure', target: { type: 'tenant', id: a.tenantId, label: d } });
      throw new AppError('VALIDATION_FAILED', `We could not find the TXT record at _dnb-verify.${d} yet. DNS changes can take a few minutes to appear.`);
    }
    // Deliberate cross-tenant check: a domain can be verified by one organization only.
    if (await asSystem(() => db.one(`SELECT 1 FROM tenant_domains WHERE domain = $1 AND verified_at IS NOT NULL AND tenant_id <> $2`, [d, a.tenantId]))) {
      throw new AppError('CONFLICT', `${d} is already verified by another organization. Contact support if you own this domain.`);
    }
    await db.query(`UPDATE tenant_domains SET verified_at = now(), verified_by = $3 WHERE tenant_id = $1 AND domain = $2`, [a.tenantId, d, a.userId]);
    await audit.record({ ...auditBase(req), action: 'tenant.domain_verified', result: 'success', target: { type: 'tenant', id: a.tenantId, label: d } });
    return { domain: d, verified: true };
  });

  route(app, { method: 'DELETE', url: '/api/settings/domains/:domain', summary: 'Remove an email domain', tag: 'Settings', permission: 'settings:write' }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    const d = String(req.params.domain ?? '').toLowerCase();
    const r = await db.one(`DELETE FROM tenant_domains WHERE tenant_id = $1 AND domain = $2 RETURNING domain`, [a.tenantId, d]);
    if (!r) throw notFound('Domain');
    await audit.record({ ...auditBase(req), action: 'tenant.domain_removed', result: 'success', target: { type: 'tenant', id: a.tenantId, label: d } });
    return { ok: true };
  });

  // ---- Encryption (tenant view) ---------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/settings/encryption', summary: 'This organization\'s data encryption key (version, age, provider)', tag: 'Settings', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const k = await db.query<{ version: number; status: string; created_at: string }>(`SELECT version, status, created_at FROM data_keys WHERE tenant_id = $1 ORDER BY version DESC`, [a.tenantId]);
    const active = k.find((x) => x.status === 'active');
    return { provider: app.deps.keys.provider.name, activeVersion: active?.version ?? null, activeSince: active?.created_at ?? null, history: k };
  });

  route(app, { method: 'POST', url: '/api/settings/encryption/rotate', summary: 'Rotate this organization\'s data key and re-encrypt its secrets', tag: 'Settings', permission: 'settings:write', rateLimit: { max: 5, timeWindow: '1 minute' } }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    const r = await app.deps.keys.rotateTenant(a.tenantId);
    await audit.record({ ...auditBase(req), action: 'tenant.key_rotated', result: 'success', target: { type: 'tenant', id: a.tenantId }, details: r });
    return r;
  });
}
