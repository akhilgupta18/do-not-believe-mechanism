import type { SharedRateLimiter } from './rateLimit.ts';
import {
  DEFAULT_DEEPER,
  DEFAULT_GUARDRAILS,
  DEFAULT_POSTURE_PROFILE,
  type PostureProfile,
  type SensitivityGuardrails,
} from '@dnb/policy';
import { isReservedEmail } from '../lib/http.ts';
import type { Db } from '../db/index.ts';
import { AuditLog } from '../lib/audit.ts';
import { authCache } from './authCache.ts';
import { asSystem } from '../db/scope.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';

export interface TenantSettings {
  guardrails: SensitivityGuardrails;
  posture: PostureProfile;
  enforceGuardrails: boolean;
  supportContact: string;
  localLoginEnabled: boolean;
  /** Hours after a reset or recovery of sign-in factors during which high and critical apps stay closed (0 = off). */
  recoveryCooloffHours: number;
  /** Compare sign-ins and downloads with what the person usually does (services/unusual.ts). */
  unusualActivity: boolean;
  /** Risky changes by one administrator wait until another one approves them (services/secondAdmin.ts). */
  fourEyes: boolean;
  /** Every request of people to apps is written down (services/requestLog.ts), and kept this many days. */
  requestLog: boolean;
  requestLogDays: number;
  /** Opening pages about people is written to the audit log (services/viewLog.ts). */
  readAudit: boolean;
}

export const DEFAULT_SETTINGS: TenantSettings = {
  guardrails: DEFAULT_GUARDRAILS,
  posture: DEFAULT_POSTURE_PROFILE,
  enforceGuardrails: true,
  supportContact: 'your IT help desk',
  localLoginEnabled: true,
  recoveryCooloffHours: 24,
  unusualActivity: true,
  fourEyes: false,
  requestLog: false,
  requestLogDays: 30,
  readAudit: false,
};

export async function getSettings(db: Db, tenantId: string): Promise<TenantSettings> {
  return authCache(db).get(
    `set:${tenantId}`,
    () => getSettingsFresh(db, tenantId),
    () => tenantId,
  );
}
export async function getSettingsFresh(db: Db, tenantId: string): Promise<TenantSettings> {
  const t = await db.one<{ settings: Partial<TenantSettings> }>('SELECT settings FROM tenants WHERE id = $1', [
    tenantId,
  ]);
  const s = t?.settings ?? {};
  return {
    ...DEFAULT_SETTINGS,
    ...s,
    posture: {
      ...DEFAULT_POSTURE_PROFILE,
      ...(s.posture ?? {}),
      minOsVersions: { ...DEFAULT_POSTURE_PROFILE.minOsVersions, ...(s.posture?.minOsVersions ?? {}) },
      deeper: { ...DEFAULT_DEEPER, ...(s.posture?.deeper ?? {}) },
    },
    guardrails: { ...DEFAULT_GUARDRAILS, ...(s.guardrails ?? {}) },
  };
}

export async function defaultTenantId(db: Db): Promise<string | undefined> {
  return (await db.one<{ id: string }>('SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1'))?.id;
}

// ---- Multi-tenancy ------------------------------------------------------------------------------

export interface Quotas {
  maxUsers?: number;
  maxApps?: number;
  maxConnectors?: number;
  maxDevices?: number;
  requestsPerMinute?: number;
  /** Of all its people and agents together, through one copy of DNB. */
  mbitPerSecond?: number;
}
export interface TenantRef {
  id: string;
  name: string;
  slug: string;
  status: 'active' | 'suspended';
}

/** Organization slugs: also used in sign-in links (`/login?org=<slug>`). */
export const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])$/;
export const RESERVED_SLUGS = new Set([
  'admin',
  'api',
  'app',
  'apps',
  'auth',
  'console',
  'internal',
  'login',
  'platform',
  'portal',
  'root',
  'support',
  'system',
  'www',
]);
/** Email/DNS domain (at least one dot, no IP literals, LDH labels). */
export const DOMAIN_RE = /^(?=.{4,253}$)(?!\d+\.\d+\.\d+\.\d+$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/**
 * Which tenant does a sign-in belong to?
 *  1. an explicit organization slug (`/login?org=acme`, or typed by the user)
 *  2. the most specific VERIFIED email domain (alice@eu.acme.example → eu.acme.example, then acme.example)
 *  3. single-tenant deployments: the only tenant
 * Otherwise undefined: the user must name their organization (no cross-tenant user enumeration).
 */
/** Does this person see installation-wide state (backups, the running version)? Super admins of the organization that
 *  runs the installation only: in a hosted install, customers' super admins don't. */
export async function seesInstallation(
  db: Db,
  operatorTenant: string | null,
  a: { tenantId: string; roles: string[] },
): Promise<boolean> {
  return a.roles.includes('super_admin') && (await installationTenantId(db, operatorTenant)) === a.tenantId;
}
/** The organization that runs the installation: DNB_OPERATOR_TENANT, or the first one created. */
export async function installationTenantId(db: Db, operatorTenant: string | null): Promise<string | null> {
  // Across organizations on purpose (system scope): in the caller's own scope "the first organization" would always be
  // the caller's, and every organization's super admins would see installation-wide state.
  const op = await asSystem(() =>
    operatorTenant
      ? db.one<{ id: string }>(`SELECT id FROM tenants WHERE slug = $1`, [operatorTenant])
      : db.one<{ id: string }>(`SELECT id FROM tenants ORDER BY created_at, id LIMIT 1`),
  );
  return op?.id ?? null;
}

export async function resolveLoginTenant(
  db: Db,
  hint: { slug?: string | null; email?: string | null },
): Promise<TenantRef | undefined> {
  if (hint.slug)
    return db.one<TenantRef>(`SELECT id, name, slug, status FROM tenants WHERE slug = $1`, [
      hint.slug.trim().toLowerCase(),
    ]);
  const domain = hint.email?.split('@')[1]?.trim().toLowerCase();
  if (domain) {
    const labels = domain.split('.');
    const candidates = labels.slice(0, -1).map((_, i) => labels.slice(i).join('.'));
    const hit = await db.one<TenantRef>(
      `SELECT t.id, t.name, t.slug, t.status FROM tenant_domains d JOIN tenants t ON t.id = d.tenant_id
        WHERE d.domain = ANY($1::text[]) AND d.verified_at IS NOT NULL ORDER BY length(d.domain) DESC LIMIT 1`,
      [candidates],
    );
    if (hit) return hit;
  }
  const all = await db.query<TenantRef>(`SELECT id, name, slug, status FROM tenants ORDER BY created_at LIMIT 2`);
  return all.length === 1 ? all[0] : undefined;
}

const QUOTA_KEY = { users: 'maxUsers', apps: 'maxApps', connectors: 'maxConnectors', devices: 'maxDevices' } as const;
const QUOTA_LABEL = { users: 'users', apps: 'applications', connectors: 'connectors', devices: 'devices' } as const;
const QUOTA_COUNT = {
  users: `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person'`,
  apps: `SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`,
  connectors: `SELECT count(*)::int AS n FROM connectors WHERE tenant_id = $1 AND deleted_at IS NULL`,
  devices: `SELECT count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`,
} as const;
export type QuotaKind = keyof typeof QUOTA_KEY;

/** Throws QUOTA_EXCEEDED when adding `adding` more would exceed the tenant's plan limit. */
export async function assertQuota(db: Db, tenantId: string, kind: QuotaKind, adding = 1): Promise<void> {
  // Called in the transaction that adds the row: the organization's row is the lock, so requests at the same moment can't all
  // read the old count. (NO KEY: other rows that refer to the organization can still be added.)
  const t = await db.one<{ quotas: Quotas }>(`SELECT quotas FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, [tenantId]);
  const max = t?.quotas?.[QUOTA_KEY[kind]];
  if (typeof max !== 'number') return;
  const n = (await db.one<{ n: number }>(QUOTA_COUNT[kind], [tenantId]))?.n ?? 0;
  if (n + adding > max) {
    throw new AppError(
      'QUOTA_EXCEEDED',
      `Your plan allows ${max} ${QUOTA_LABEL[kind]} and you have ${n}. Remove unused ones or ask your provider to raise the limit.`,
      { quota: QUOTA_KEY[kind], limit: max, current: n },
    );
  }
}

/** Create a tenant with a super-admin invitation (no password ever exists until the invite is accepted). */
export async function createTenant(
  db: Db,
  p: { name: string; slug: string; adminEmail: string; plan?: string; quotas?: Quotas; actor: string },
) {
  if (isReservedEmail(p.adminEmail))
    throw new AppError('VALIDATION_FAILED', 'That email domain is reserved for emergency accounts.');
  const tenantId = newId('tnt');
  const userId = newId('usr');
  const token = newToken('inv');
  await db.tx(async (t) => {
    await t.query(`INSERT INTO tenants (id, name, slug, plan, quotas) VALUES ($1,$2,$3,$4,$5)`, [
      tenantId,
      p.name,
      p.slug,
      p.plan ?? 'standard',
      JSON.stringify(p.quotas ?? {}),
    ]);
    await t.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$3,'invited',$4, now() + interval '72 hours')`,
      [userId, tenantId, p.adminEmail.toLowerCase(), sha256(token)],
    );
    for (const r of ['user', 'super_admin'])
      await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,$4)`, [
        tenantId,
        userId,
        r,
        p.actor,
      ]);
    await new AuditLog(t).record(
      {
        tenantId,
        actor: { type: 'system', label: p.actor },
        action: 'tenant.created',
        result: 'success',
        target: { type: 'user', id: userId, label: p.adminEmail },
        details: { slug: p.slug, plan: p.plan ?? 'standard' },
      },
      t,
    );
  });
  return { tenantId, userId, inviteToken: token };
}

/**
 * Per-tenant request budget (plan quota `requestsPerMinute`), counted cluster-wide
 * (services/rateLimit.ts), so one noisy tenant cannot starve the others. Quotas are cached for 30 s; suspension is enforced elsewhere
 * immediately (sessions are resolved with a join on tenants.status).
 */
export class TenantLimiter {
  private quotas = new Map<string, { at: number; rpm?: number; mbit?: number }>();
  private db: Db;
  private shared: Pick<SharedRateLimiter, 'take' | 'left'>;
  private agentTotal: number;
  constructor(db: Db, shared: Pick<SharedRateLimiter, 'take' | 'left'>, agentTotal = 0) {
    this.db = db;
    this.shared = shared;
    this.agentTotal = agentTotal;
  }
  private async look(tenantId: string) {
    let q = this.quotas.get(tenantId);
    if (!q || Date.now() - q.at > 30_000) {
      const r = await this.db.one<{ quotas: Quotas }>(`SELECT quotas FROM tenants WHERE id = $1`, [tenantId]);
      q = { at: Date.now(), rpm: r?.quotas?.requestsPerMinute, mbit: r?.quotas?.mbitPerSecond };
      this.quotas.set(tenantId, q);
    }
    return q;
  }
  private asking = new Set<string>();
  /** Asked for every piece that goes through: answers with what is known, and looks again beside it. */
  mbit(tenantId: string): number | undefined {
    const q = this.quotas.get(tenantId);
    if ((!q || Date.now() - q.at > 30_000) && !this.asking.has(tenantId)) {
      this.asking.add(tenantId);
      void asSystem(() => this.look(tenantId))
        .catch(() => undefined)
        .finally(() => this.asking.delete(tenantId));
    }
    return q?.mbit;
  }
  /**
   * AI agents get their own total and at most half of the organization's budget: however many of them run wild, people
   * keep working, and an administrator can still reach the kill switch.
   * `charge` false: only looks whether something is left.
   */
  async check(tenantId: string, who: 'person' | 'agent' = 'person', charge = true): Promise<void> {
    const ok = (key: string, limit: number) => (charge ? this.shared.take(key, limit) : this.shared.left(key, limit));
    const q = await this.look(tenantId);
    const plan = typeof q.rpm === 'number' && q.rpm > 0 ? q.rpm : undefined;
    if (who === 'agent') {
      const limits = [
        this.agentTotal > 0 ? this.agentTotal : Infinity,
        plan ? Math.max(1, Math.floor(plan / 2)) : Infinity,
      ];
      const most = Math.min(...limits);
      if (most !== Infinity && !ok(`ta:${tenantId}`, most))
        throw new AppError(
          'RATE_LIMITED',
          'The AI agents of your organization have reached their shared request limit. Try again in a moment.',
        );
    }
    if (!plan) return;
    if (!ok(`t:${tenantId}`, plan))
      throw new AppError('RATE_LIMITED', 'Your organization has reached its request limit. Try again in a moment.');
  }
  forget(tenantId: string) {
    this.quotas.delete(tenantId);
  }
}
