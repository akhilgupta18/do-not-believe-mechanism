import { ALWAYS, type Held } from '../services/cluster.ts';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { Resolver } from 'node:dns/promises';
import { newToken } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route } from '../lib/http.ts';
import { DOMAIN_RE } from '../services/tenant.ts';
import { asSystem } from '../db/scope.ts';
import type { AppDeps } from '../app.ts';

/** TXT lookup, replaceable in tests. */
export const txtLookup = {
  /** DNS servers to ask (host:port); unset: the system's. */
  servers: undefined as string[] | undefined,
  /** The TXT strings. With `strict`, null when DNS could not answer (a timeout, a failing server), as opposed to an
   *  answer that there is no such record ([]): a daily check must not count an outage as a removed record. */
  resolve: async (name: string, o: { strict?: boolean } = {}): Promise<string[] | null> => {
    const r = new Resolver({ timeout: 4000, tries: 2 });
    if (txtLookup.servers) r.setServers(txtLookup.servers);
    try {
      return (await r.resolveTxt(name)).map((parts) => parts.join(''));
    } catch (e) {
      return o.strict && !['ENOTFOUND', 'ENODATA'].includes((e as { code?: string }).code ?? '') ? null : [];
    }
  },
};

/** How long the TXT record may be gone before the domain stops counting as verified (DNS outages, a moved zone). */
export const DOMAIN_GRACE_DAYS = 7;

/**
 * Verified domains are checked again every day. A record that is gone is reported at once (audit, so alerts), and after
 * DOMAIN_GRACE_DAYS the domain is no longer verified: an expired domain someone else registered must not keep routing
 * its addresses' sign-ins to this organization. Domains the platform operator verified (and the demo's seeded one) have
 * no record: left alone. DNS that does not answer counts for nothing, until it has not answered for DOMAIN_GRACE_DAYS.
 */
export async function domainRecheckSweep(
  d: Pick<AppDeps, 'db' | 'audit'>,
  limit = 200,
  held: Held = ALWAYS,
): Promise<number> {
  const due = await d.db.query<{
    tenant_id: string;
    domain: string;
    verification_token: string;
    missing_since: Date | null;
    silent: boolean;
  }>(
    `SELECT tenant_id, domain, verification_token, missing_since,
            COALESCE(last_checked_at, verified_at) < now() - make_interval(days => $2) AS silent FROM tenant_domains
      WHERE verified_at IS NOT NULL AND verified_by IS DISTINCT FROM 'platform operator' AND verified_by IS DISTINCT FROM 'seed' AND (last_checked_at IS NULL OR last_checked_at < now() - interval '1 day')
      ORDER BY last_checked_at NULLS FIRST LIMIT $1`,
    [limit, DOMAIN_GRACE_DAYS],
  );
  const actor = { type: 'system' as const, label: 'domain-check' };
  for (const r of due) {
    if (!held()) break;
    const txt = await txtLookup.resolve(`_dnb-verify.${r.domain}`, { strict: true });
    // No answer from DNS: asked again within the hour, nothing counted. But not for ever: whoever holds a lapsed domain
    // controls its DNS and could keep it failing; no answer for the whole grace period counts as a missing record.
    if (txt === null && !r.silent) continue;
    const found = !!txt?.includes(`dnb-domain-verification=${r.verification_token}`);
    if (found) {
      await d.db.query(
        `UPDATE tenant_domains SET last_checked_at = now(), missing_since = NULL WHERE tenant_id = $1 AND domain = $2`,
        [r.tenant_id, r.domain],
      );
      continue;
    }
    // Only one copy of DNB gets an answer here, also when two look at the same moment: that one says it.
    const first = await d.db.one(
      `UPDATE tenant_domains SET missing_since = now() WHERE tenant_id = $1 AND domain = $2 AND missing_since IS NULL RETURNING domain`,
      [r.tenant_id, r.domain],
    );
    const row = await d.db.one<{ expired: boolean }>(
      `UPDATE tenant_domains SET last_checked_at = now(), missing_since = COALESCE(missing_since, now()) WHERE tenant_id = $1 AND domain = $2
      RETURNING missing_since < now() - make_interval(days => $3) AS expired`,
      [r.tenant_id, r.domain, DOMAIN_GRACE_DAYS],
    );
    if (!row) continue;
    if (row.expired) {
      const mine = await d.db.one(
        `UPDATE tenant_domains SET verified_at = NULL, verified_by = NULL WHERE tenant_id = $1 AND domain = $2 AND verified_at IS NOT NULL RETURNING domain`,
        [r.tenant_id, r.domain],
      );
      if (!mine) continue;
      await d.audit.record({
        tenantId: r.tenant_id,
        actor,
        action: 'tenant.domain_unverified',
        result: 'failure',
        target: { type: 'tenant', id: r.tenant_id, label: r.domain },
        reason: `The TXT record _dnb-verify.${r.domain} has been missing for ${DOMAIN_GRACE_DAYS} days: people with this domain are no longer sent to this organization at sign-in. Publish the record and verify again.`,
      });
    } else if (first) {
      await d.audit.record({
        tenantId: r.tenant_id,
        actor,
        action: 'tenant.domain_record_missing',
        result: 'failure',
        target: { type: 'tenant', id: r.tenant_id, label: r.domain },
        reason: `The TXT record _dnb-verify.${r.domain} is missing. Unless it is back within ${DOMAIN_GRACE_DAYS} days, the domain stops counting as verified.`,
      });
    }
  }
  return due.length;
}

/**
 * Tenant email domains (sign-in routing). An admin claims a domain, publishes
 *   _dnb-verify.<domain>  TXT  "dnb-domain-verification=<token>"
 * and verifies it. Users with that email domain are then routed to this organization at sign-in.
 */
export default async function domainRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;
  const domain = z.string().trim().toLowerCase().regex(DOMAIN_RE, 'Enter a domain such as example.com');

  route(
    app,
    {
      method: 'GET',
      url: '/api/settings/domains',
      summary: 'Email domains of this organization',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const rows = await db.query<{
        domain: string;
        verification_token: string;
        verified_at: string | null;
        missing_since: Date | null;
        by_hand: boolean;
      }>(
        `SELECT domain, verification_token, verified_at, missing_since, COALESCE(verified_by IN ('platform operator', 'seed'), false) AS by_hand FROM tenant_domains WHERE tenant_id = $1 ORDER BY domain`,
        [a.tenantId],
      );
      return {
        items: rows.map((r) => ({
          domain: r.domain,
          verified: !!r.verified_at,
          verifiedAt: r.verified_at,
          recordNeeded: !r.by_hand,
          missingSince: r.verified_at ? r.missing_since : null,
          unverifiedAt:
            r.verified_at && r.missing_since
              ? new Date(new Date(r.missing_since).getTime() + DOMAIN_GRACE_DAYS * 86_400_000).toISOString()
              : null,
          dnsRecord: {
            name: `_dnb-verify.${r.domain}`,
            type: 'TXT',
            value: `dnb-domain-verification=${r.verification_token}`,
          },
        })),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/domains',
      summary: 'Claim an email domain (then publish the TXT record and verify)',
      tag: 'Settings',
      permission: 'settings:write',
      body: z.object({ domain }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'settings:write');
      if (
        (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM tenant_domains WHERE tenant_id = $1`, [
          a.tenantId,
        ]))!.n >= 50
      )
        throw new AppError('CONFLICT', 'An organization can claim at most 50 domains.');
      const token = newToken('dnbdv');
      const added = await db.one(
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token) VALUES ($1,$2,$3) ON CONFLICT (tenant_id, domain) DO NOTHING RETURNING 1`,
        [a.tenantId, body.domain, token],
      );
      const row = await db.one<{ verification_token: string; verified_at: string | null }>(
        `SELECT verification_token, verified_at FROM tenant_domains WHERE tenant_id = $1 AND domain = $2`,
        [a.tenantId, body.domain],
      );
      // Claimed before: the real state, and no second "claimed" event for a claim that didn't happen.
      if (added)
        await audit.record({
          ...auditBase(req),
          action: 'tenant.domain_claimed',
          result: 'success',
          target: { type: 'tenant', id: a.tenantId, label: body.domain },
        });
      reply.status(added ? 201 : 200);
      return {
        domain: body.domain,
        verified: !!row!.verified_at,
        verifiedAt: row!.verified_at,
        dnsRecord: {
          name: `_dnb-verify.${body.domain}`,
          type: 'TXT',
          value: `dnb-domain-verification=${row!.verification_token}`,
        },
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/domains/:domain/verify',
      summary: 'Verify a claimed domain via its DNS TXT record',
      tag: 'Settings',
      permission: 'settings:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      const d = String(req.params.domain ?? '').toLowerCase();
      const row = await db.one<{ verification_token: string; verified_at: string | null }>(
        `SELECT verification_token, verified_at FROM tenant_domains WHERE tenant_id = $1 AND domain = $2`,
        [a.tenantId, d],
      );
      if (!row) throw notFound('Domain');
      if (row.verified_at) return { domain: d, verified: true };
      const records = (await txtLookup.resolve(`_dnb-verify.${d}`)) ?? [];
      if (!records.includes(`dnb-domain-verification=${row.verification_token}`)) {
        await audit.record({
          ...auditBase(req),
          action: 'tenant.domain_verification_failed',
          result: 'failure',
          target: { type: 'tenant', id: a.tenantId, label: d },
        });
        throw new AppError(
          'VALIDATION_FAILED',
          `We could not find the TXT record at _dnb-verify.${d} yet. DNS changes can take a few minutes to appear.`,
        );
      }
      // Deliberate cross-tenant check: a domain can be verified by one organization only.
      if (
        await asSystem(() =>
          db.one(`SELECT 1 FROM tenant_domains WHERE domain = $1 AND verified_at IS NOT NULL AND tenant_id <> $2`, [
            d,
            a.tenantId,
          ]),
        )
      ) {
        throw new AppError(
          'CONFLICT',
          `${d} is already verified by another organization. Contact support if you own this domain.`,
        );
      }
      await db.query(
        `UPDATE tenant_domains SET verified_at = now(), verified_by = $3, last_checked_at = now(), missing_since = NULL WHERE tenant_id = $1 AND domain = $2`,
        [a.tenantId, d, a.userId],
      );
      await audit.record({
        ...auditBase(req),
        action: 'tenant.domain_verified',
        result: 'success',
        target: { type: 'tenant', id: a.tenantId, label: d },
      });
      return { domain: d, verified: true };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/settings/domains/:domain',
      summary: 'Remove an email domain',
      tag: 'Settings',
      permission: 'settings:write',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      const d = String(req.params.domain ?? '').toLowerCase();
      const r = await db.one(`DELETE FROM tenant_domains WHERE tenant_id = $1 AND domain = $2 RETURNING domain`, [
        a.tenantId,
        d,
      ]);
      if (!r) throw notFound('Domain');
      await audit.record({
        ...auditBase(req),
        action: 'tenant.domain_removed',
        result: 'success',
        target: { type: 'tenant', id: a.tenantId, label: d },
      });
      return { ok: true };
    },
  );

  // ---- Encryption (tenant view) ---------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/settings/encryption',
      summary: "This organization's data encryption key (version, age, provider)",
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const k = await db.query<{ version: number; status: string; created_at: string }>(
        `SELECT version, status, created_at FROM data_keys WHERE tenant_id = $1 ORDER BY version DESC`,
        [a.tenantId],
      );
      const active = k.find((x) => x.status === 'active');
      return {
        provider: app.deps.keys.provider.name,
        activeVersion: active?.version ?? null,
        activeSince: active?.created_at ?? null,
        history: k,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/encryption/rotate',
      summary: "Rotate this organization's data key and re-encrypt its secrets",
      tag: 'Settings',
      permission: 'settings:write',
      rateLimit: { max: 5, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      const r = await app.deps.keys.rotateTenant(a.tenantId);
      // Recorded in every case: a new key exists even if some old secret could not be read.
      await audit.record({
        ...auditBase(req),
        action: 'tenant.key_rotated',
        result: r.unreadable ? 'failure' : 'success',
        target: { type: 'tenant', id: a.tenantId },
        details: r,
        reason: r.unreadable
          ? `${r.unreadable} secret(s) could not be decrypted and were left as they are; ${r.reencrypted} others now use the new key.`
          : undefined,
      });
      return r;
    },
  );
}
