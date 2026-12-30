import { clearCaCache } from '../services/deviceCa.ts';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { newId, newToken, safeEqual, sha256 } from '../lib/crypto.ts';
import { getCa } from '../services/deviceCa.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { route, safeName, isReservedEmail } from '../lib/http.ts';
import { inviteUrl } from '../config.ts';
import { tellConnectorsGone } from '../services/streams.ts';
import { KeyDestroyedError } from '../services/keys.ts';
import { createTenant, DOMAIN_RE, RESERVED_SLUGS, SLUG_RE } from '../services/tenant.ts';

/**
 * Platform operator API (the SaaS provider, not a tenant): provision tenants, plans and quotas,
 * suspend/reactivate, verify email domains, recover a tenant's admin access.
 *
 * Authenticated with `Authorization: Bearer $DNB_PLATFORM_TOKEN` (≥ 32 chars, constant-time compare).
 * Not registered at all when the token is unset. Every action is written to the affected tenant's
 * audit log as `platform operator`, so tenants can see what their provider did.
 */
const quotas = z
  .object({
    maxUsers: z.number().int().min(1).max(10_000_000).optional(),
    maxApps: z.number().int().min(1).max(1_000_000).optional(),
    maxConnectors: z.number().int().min(1).max(100_000).optional(),
    maxDevices: z.number().int().min(1).max(10_000_000).optional(),
    requestsPerMinute: z.number().int().min(60).max(100_000_000).optional(),
    mbitPerSecond: z.number().int().min(1).max(1_000_000).optional(),
  })
  .strict();
/** In a change: limits left out stay as they are, null removes one. */
const quotaChanges = z
  .object({
    maxUsers: z.number().int().min(1).max(10_000_000).nullable().optional(),
    maxApps: z.number().int().min(1).max(1_000_000).nullable().optional(),
    maxConnectors: z.number().int().min(1).max(100_000).nullable().optional(),
    maxDevices: z.number().int().min(1).max(10_000_000).nullable().optional(),
    requestsPerMinute: z.number().int().min(60).max(100_000_000).nullable().optional(),
    mbitPerSecond: z.number().int().min(1).max(1_000_000).nullable().optional(),
  })
  .strict();
const slug = z
  .string()
  .trim()
  .toLowerCase()
  .regex(SLUG_RE, 'Use 3-40 lowercase letters, digits and hyphens')
  .refine((s) => !RESERVED_SLUGS.has(s), 'This name is reserved');
const domain = z.string().trim().toLowerCase().regex(DOMAIN_RE, 'Enter a domain such as example.com');

export default async function platformRoutes(app: FastifyInstance) {
  const { db, audit, config, streams } = app.deps;
  const token = process.env.DNB_PLATFORM_TOKEN ?? '';
  if (!token) return;
  if (token.length < 32) throw new Error('DNB_PLATFORM_TOKEN must be at least 32 characters');
  /** Held by a second operator: destroying an organization's keys then takes both. */
  const approver = process.env.DNB_PLATFORM_APPROVER_TOKEN ?? '';
  if (approver && (approver.length < 32 || approver === token))
    throw new Error('DNB_PLATFORM_APPROVER_TOKEN must be at least 32 characters and different from DNB_PLATFORM_TOKEN');

  const operator = (req: FastifyRequest) => {
    const h = req.headers.authorization ?? '';
    if (!safeEqual(h, `Bearer ${token}`)) throw new AppError('UNAUTHENTICATED', 'Platform operator token required.');
  };
  const actor = { type: 'system' as const, label: 'platform operator' };
  const rl = { max: config.env === 'test' ? 10_000 : 120, timeWindow: '1 minute' };
  const load = (id: string) =>
    db.one<{
      id: string;
      name: string;
      slug: string;
      status: string;
      plan: string;
      quotas: unknown;
      suspended_reason: string | null;
      created_at: string;
    }>(`SELECT id, name, slug, status, plan, quotas, suspended_reason, created_at FROM tenants WHERE id = $1`, [id]);

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/tenants',
      summary: 'Create a tenant with a super-admin invitation',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
      body: z.object({
        name: safeName(120),
        slug,
        adminEmail: z.string().email().max(254),
        plan: safeName(40).optional(),
        quotas: quotas.optional(),
        domains: z.array(domain).max(20).optional(),
        domainsVerified: z.boolean().default(false),
      }),
    },
    async (req, reply, { body }) => {
      operator(req);
      if (await db.one(`SELECT 1 FROM tenants WHERE slug = $1`, [body.slug]))
        throw new AppError('CONFLICT', 'That organization name is taken.', {
          fields: [{ path: 'slug', message: 'Already in use' }],
        });
      for (const d of body.domains ?? []) {
        if (
          body.domainsVerified &&
          (await db.one(`SELECT 1 FROM tenant_domains WHERE domain = $1 AND verified_at IS NOT NULL`, [d]))
        )
          throw new AppError('CONFLICT', `${d} is already verified by another organization.`);
      }
      // All of it or nothing: with half an organization left behind, its one invitation would be lost and its name taken.
      const t = await db.tx(async (x) => {
        const t = await createTenant(x, {
          name: body.name,
          slug: body.slug,
          adminEmail: body.adminEmail,
          plan: body.plan,
          quotas: body.quotas,
          actor: 'platform operator',
        });
        for (const d of new Set(body.domains)) {
          await x.query(
            `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1,$2,$3,$4,$5)`,
            [
              t.tenantId,
              d,
              newToken('dnbdv'),
              body.domainsVerified ? new Date() : null,
              body.domainsVerified ? 'platform operator' : null,
            ],
          );
        }
        return t;
      });
      reply.status(201);
      return {
        id: t.tenantId,
        slug: body.slug,
        adminInviteUrl: inviteUrl(config, t.inviteToken),
        loginUrl: `${config.webOrigin}/login?org=${body.slug}`,
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/platform/v1/tenants',
      summary: 'List tenants with usage',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
    },
    async (req) => {
      operator(req);
      return {
        items: await db.query(`
        SELECT t.id, t.name, t.slug, t.status, t.plan, t.quotas, t.created_at,
               (SELECT count(*)::int FROM users u WHERE u.tenant_id = t.id AND u.deleted_at IS NULL AND u.kind = 'person') AS users,
               (SELECT count(*)::int FROM applications a WHERE a.tenant_id = t.id AND a.deleted_at IS NULL AND a.status <> 'decommissioned') AS apps,
               (SELECT count(*)::int FROM connectors c WHERE c.tenant_id = t.id AND c.deleted_at IS NULL) AS connectors,
               (SELECT count(*)::int FROM devices d WHERE d.tenant_id = t.id AND d.deleted_at IS NULL AND d.lost_at IS NULL) AS devices,
               COALESCE((SELECT json_agg(json_build_object('domain', d.domain, 'verified', d.verified_at IS NOT NULL)) FROM tenant_domains d WHERE d.tenant_id = t.id), '[]') AS domains
          FROM tenants t ORDER BY t.created_at`),
      };
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/platform/v1/tenants/:id',
      summary: 'Change plan, quotas or status (suspend / reactivate)',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
      body: z.object({
        name: safeName(120).optional(),
        plan: safeName(40).optional(),
        quotas: quotaChanges.optional(),
        status: z.enum(['active', 'suspended']).optional(),
        reason: safeName(300).optional(),
        fourEyes: z
          .literal(false)
          .optional()
          .describe(
            'Switch off "a second administrator approves risky changes", when the organization has nobody left who could',
          ),
      }),
    },
    async (req, _r, { body }) => {
      operator(req);
      const before = await load(req.params.id!);
      if (!before) throw notFound('Tenant');
      // One transaction, and whatever the status was before: a suspension that broke off half-way is completed by repeating it.
      let revoked = 0;
      let kicked = 0;
      await db.tx(async (t) => {
        await t.query(
          `UPDATE tenants SET name = COALESCE($2, name), plan = COALESCE($3, plan), quotas = jsonb_strip_nulls(COALESCE(quotas, '{}'::jsonb) || COALESCE($4::jsonb, '{}'::jsonb)), status = COALESCE($5, status),
                      suspended_reason = CASE WHEN $5 = 'suspended' THEN $6 WHEN $5 = 'active' THEN NULL ELSE suspended_reason END, updated_at = now() WHERE id = $1`,
          [
            before.id,
            body.name ?? null,
            body.plan ?? null,
            body.quotas ? JSON.stringify(body.quotas) : null,
            body.status ?? null,
            body.reason ?? null,
          ],
        );
        if (body.fourEyes === false)
          await t.query(
            `UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || '{"fourEyes": false}'::jsonb WHERE id = $1`,
            [before.id],
          );
        if (body.status === 'suspended') {
          // Immediate effect: every console/app session ends, connectors are cut off (their credential is
          // refused while suspended, so they cannot reconnect).
          revoked = (
            await t.query(
              `UPDATE user_sessions SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL RETURNING id`,
              [before.id],
            )
          ).length;
          await t.query(
            `UPDATE access_sessions SET terminated_at = now(), terminated_by = 'platform', termination_reason = 'organization suspended' WHERE tenant_id = $1 AND terminated_at IS NULL`,
            [before.id],
          );
        }
      });
      if (body.status === 'suspended') {
        const theirs = await db.query<{ id: string }>(
          `SELECT id FROM connectors WHERE tenant_id = $1 AND deleted_at IS NULL`,
          [before.id],
        );
        for (const c of theirs) if (streams.kick(c.id, 'organization suspended')) kicked++;
        await tellConnectorsGone(
          db,
          theirs.map((c) => c.id),
        );
      }
      app.deps.tenantLimiter.forget(before.id);
      await audit.record({
        tenantId: before.id,
        actor,
        action:
          body.status === 'suspended'
            ? 'tenant.suspended'
            : body.status === 'active' && before.status === 'suspended'
              ? 'tenant.reactivated'
              : 'tenant.updated',
        result: 'success',
        target: { type: 'tenant', id: before.id, label: before.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        reason: body.reason,
        details: { plan: body.plan, quotas: body.quotas, sessionsRevoked: revoked, connectorsDisconnected: kicked },
      });
      if (body.fourEyes === false)
        await audit.record({
          tenantId: before.id,
          actor,
          action: 'settings.protection_loosened',
          result: 'success',
          target: { type: 'tenant', id: before.id, label: before.name },
          sourceIp: req.clientIp,
          requestId: req.id,
          reason: 'Loosened: a second administrator for risky changes.',
        });
      return { ...(await load(before.id)), sessionsRevoked: revoked, connectorsDisconnected: kicked };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/tenants/:id/domains',
      summary: 'Add an email domain to a tenant (optionally pre-verified by the operator)',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
      body: z.object({ domain, verified: z.boolean().default(false) }),
    },
    async (req, reply, { body }) => {
      operator(req);
      const t = await load(req.params.id!);
      if (!t) throw notFound('Tenant');
      if (
        body.verified &&
        (await db.one(
          `SELECT 1 FROM tenant_domains WHERE domain = $1 AND verified_at IS NOT NULL AND tenant_id <> $2`,
          [body.domain, t.id],
        ))
      )
        throw new AppError('CONFLICT', `${body.domain} is already verified by another organization.`);
      await db.query(
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1,$2,$3,$4,$5)
                    ON CONFLICT (tenant_id, domain) DO UPDATE SET verified_at = COALESCE(tenant_domains.verified_at, EXCLUDED.verified_at), verified_by = COALESCE(tenant_domains.verified_by, EXCLUDED.verified_by)`,
        [
          t.id,
          body.domain,
          newToken('dnbdv'),
          body.verified ? new Date() : null,
          body.verified ? 'platform operator' : null,
        ],
      );
      await audit.record({
        tenantId: t.id,
        actor,
        action: 'tenant.domain_added',
        result: 'success',
        target: { type: 'tenant', id: t.id, label: body.domain },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: { verified: body.verified },
      });
      reply.status(201);
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/tenants/:id/admin-invite',
      summary: 'Recover access: issue a new super-admin invitation',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
      body: z.object({ email: z.string().email().max(254) }),
    },
    async (req, reply, { body }) => {
      operator(req);
      const t = await load(req.params.id!);
      if (!t) throw notFound('Tenant');
      const inv = newToken('inv');
      const email = body.email.toLowerCase();
      if (isReservedEmail(email))
        throw new AppError('VALIDATION_FAILED', 'That email domain is reserved for emergency accounts.');
      const existing = await db.one<{ id: string; status: string; guest: boolean }>(
        `SELECT id, status, guest FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND deleted_at IS NULL`,
        [t.id, email],
      );
      if (existing?.guest)
        throw new AppError(
          'CONFLICT',
          "This person is a guest there, and guests can't be administrators. Use another address.",
        );
      if (existing && existing.status !== 'invited')
        throw new AppError(
          'CONFLICT',
          'That user already has an active account; ask a tenant admin to restore their access.',
        );
      const userId = existing?.id ?? newId('usr');
      await db.tx(async (x) => {
        if (existing)
          await x.query(
            `UPDATE users SET invite_token_hash = $2, invite_expires_at = now() + interval '72 hours' WHERE id = $1`,
            [userId, sha256(inv)],
          );
        else
          await x.query(
            `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$3,'invited',$4, now() + interval '72 hours')`,
            [userId, t.id, email, sha256(inv)],
          );
        for (const r of ['user', 'super_admin'])
          await x.query(
            `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'platform operator') ON CONFLICT DO NOTHING`,
            [t.id, userId, r],
          );
      });
      await audit.record({
        tenantId: t.id,
        actor,
        action: 'tenant.admin_invited',
        result: 'success',
        target: { type: 'user', id: userId, label: email },
        sourceIp: req.clientIp,
        requestId: req.id,
        reason: 'Admin access recovery by the platform operator',
      });
      reply.status(201);
      return { inviteUrl: inviteUrl(config, inv) };
    },
  );

  // ---- Key management ------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/platform/v1/keys',
      summary: 'Key management status: KEK provider, data keys',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
    },
    async (req) => {
      operator(req);
      return app.deps.keys.status();
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/keys/rotate-kek',
      summary: 'Re-wrap every data key with the current KEK',
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
    },
    async (req) => {
      operator(req);
      const r = await app.deps.keys.rotateKek();
      const lost = new Map(r.unreadable.map((x) => [x.scope, x.reason]));
      // Every organization's keys were re-wrapped: each one's log says so (their provider acted on their data keys).
      for (const t of await db.query<{ id: string }>(`SELECT id FROM tenants ORDER BY id`)) {
        await audit.record({
          tenantId: t.id,
          actor,
          action: 'platform.kek_rotated',
          result: lost.has(t.id) ? 'failure' : 'success',
          reason: lost.get(t.id),
          target: { type: 'tenant', id: t.id },
          sourceIp: req.clientIp,
          requestId: req.id,
          details: { kekId: r.kekId },
        });
      }
      await app.deps.installation.record({
        actor,
        action: 'platform.kek_rotated',
        result: lost.size ? 'failure' : 'success',
        target: { type: 'installation' },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: r,
      });
      return r;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/tenants/:id/rotate-key',
      summary: "Rotate a tenant's data key and re-encrypt its secrets",
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
    },
    async (req) => {
      operator(req);
      const t = await load(req.params.id!);
      if (!t) throw notFound('Tenant');
      const r = await app.deps.keys.rotateTenant(t.id).catch((e: unknown) => {
        if (e instanceof KeyDestroyedError)
          throw new AppError('CONFLICT', 'The keys of this organization were destroyed. There is nothing to rotate.');
        throw e;
      });
      await audit.record({
        tenantId: t.id,
        actor,
        action: 'tenant.key_rotated',
        result: r.unreadable ? 'failure' : 'success',
        ...(r.unreadable
          ? { reason: `${r.unreadable} secret(s) could not be read with any key and were left as they are.` }
          : {}),
        target: { type: 'tenant', id: t.id, label: t.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: r,
      });
      return r;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/platform/v1/tenants/:id/crypto-shred',
      summary:
        "Destroy a SUSPENDED tenant's data keys: all its secrets become permanently unreadable (with DNB_PLATFORM_APPROVER_TOKEN set: asked for with one token, confirmed within a day with the other)",
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
      body: z.object({ confirmSlug: z.string().max(40) }),
    },
    async (req, _r, { body }) => {
      const confirms = !!approver && safeEqual(req.headers.authorization ?? '', `Bearer ${approver}`);
      if (!confirms) operator(req);
      const t = await load(req.params.id!);
      if (!t) throw notFound('Tenant');
      if (t.status !== 'suspended')
        throw new AppError('CONFLICT', 'Suspend the tenant first; crypto-shredding is irreversible.');
      if (body.confirmSlug !== t.slug)
        throw new AppError('VALIDATION_FAILED', 'Type the tenant slug to confirm.', {
          fields: [{ path: 'confirmSlug', message: 'Does not match' }],
        });
      if (approver && !confirms) {
        const id = newId('apr');
        await db.tx(async (x) => {
          await x.query(
            `UPDATE admin_approvals SET status = 'cancelled', decided_at = now(), note = 'Replaced by a newer request' WHERE tenant_id = $1 AND kind = 'tenant.crypto_shred' AND status = 'pending'`,
            [t.id],
          );
          await x.query(
            `INSERT INTO admin_approvals (id, tenant_id, kind, summary, super_only, route, state, source_ip, expires_at) VALUES ($1,$2,'tenant.crypto_shred','Destroy all data keys',true,'','{}',$3, now() + interval '24 hours')`,
            [id, t.id, req.clientIp],
          );
          await audit.record(
            {
              tenantId: t.id,
              actor,
              action: 'approval.requested',
              result: 'info',
              target: { type: 'tenant', id: t.id, label: t.name },
              sourceIp: req.clientIp,
              requestId: req.id,
              reason: 'Destroy all data keys of this organization',
              details: { approvalId: id, kind: 'tenant.crypto_shred' },
            },
            x,
          );
        });
        throw new AppError(
          'APPROVAL_REQUIRED',
          'Nothing was destroyed yet. Another operator has to send the same request within 24 hours, with DNB_PLATFORM_APPROVER_TOKEN.',
          { approvalId: id },
        );
      }
      const agreed = approver
        ? await db.one<{ id: string }>(
            `UPDATE admin_approvals SET status = 'done', decided_at = now() WHERE tenant_id = $1 AND kind = 'tenant.crypto_shred' AND status = 'pending' AND expires_at > now() RETURNING id`,
            [t.id],
          )
        : undefined;
      if (approver && !agreed) {
        throw new AppError(
          'CONFLICT',
          'Nobody asked for this in the last 24 hours. The first operator sends the request with DNB_PLATFORM_TOKEN.',
        );
      }
      const destroyed = await app.deps.keys.cryptoShred(t.id);
      clearCaCache(t.id); // its device CA key must not stay usable from memory
      await audit.record({
        tenantId: t.id,
        // Two tokens, two people: the log says which one did what.
        actor: agreed ? { type: 'system', id: 'platform-approver', label: 'platform approver' } : actor,
        action: 'tenant.crypto_shredded',
        result: 'success',
        target: { type: 'tenant', id: t.id, label: t.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: { dataKeysDestroyed: destroyed, ...(agreed ? { approvalId: agreed.id } : {}) },
      });
      return { dataKeysDestroyed: destroyed };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/platform/v1/device-cas.pem',
      summary: "Bundle of all tenants' device CA certificates (for the ingress client-certificate CA list)",
      tag: 'Platform',
      auth: 'none',
      rateLimit: rl,
    },
    async (req, reply) => {
      operator(req);
      // An authority is otherwise made with the first computer or connector: a list without it would refuse them later.
      for (const t of await db.query<{ id: string }>(
        `SELECT id FROM tenants t WHERE status = 'active' AND NOT EXISTS (SELECT 1 FROM tenant_device_cas c WHERE c.tenant_id = t.id)`,
      )) {
        // One whose keys were destroyed can't have one any more: that must not cost the others the list.
        try {
          await getCa(db, app.deps.keys, t.id);
        } catch (err) {
          req.log.warn({ err, tenant: t.id }, 'no device authority could be made for this organization');
        }
      }
      const rows = await db.query<{ cert_pem: string }>(`SELECT cert_pem FROM tenant_device_cas ORDER BY tenant_id`);
      return reply.type('application/x-pem-file').send(rows.map((r) => r.cert_pem.trim()).join('\n') + '\n');
    },
  );
}
