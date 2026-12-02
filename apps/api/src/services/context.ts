import type { AccessAction, AccessContext, Policy } from '@dnb/policy';
import type { AuthStrength, PostureStatus, Sensitivity } from '@dnb/shared';
import type { Db } from '../db/index.ts';
import { evaluatePosture } from '@dnb/policy';
import { mtlsFlag, rowToFacts } from './posture.ts';
import { getSettings } from './tenant.ts';
import { authCache } from './authCache.ts';

export interface PolicyRow {
  id: string; name: string; description: string; enabled: boolean; mode: 'enforce' | 'monitor'; effect: 'allow' | 'deny';
  priority: number; subjects: Policy['subjects']; actions: AccessAction[] | null; conditions: Policy['conditions'];
  obligations: Policy['obligations']; version: number; status: string; created_by: string | null; created_at: string; updated_at: string;
}

export function rowToPolicy(r: PolicyRow, targets: Policy['targets']): Policy {
  return {
    id: r.id, name: r.name, description: r.description, enabled: r.enabled, mode: r.mode, effect: r.effect, priority: r.priority,
    subjects: r.subjects, targets, actions: r.actions ?? undefined, conditions: r.conditions ?? {}, obligations: r.obligations ?? {},
  };
}

export async function loadTargets(db: Db, tenantId: string): Promise<Map<string, Policy['targets']>> {
  const rows = await db.query<{ policy_id: string; target_kind: string; target_value: string }>(
    'SELECT policy_id, target_kind, target_value FROM policy_bindings WHERE tenant_id = $1', [tenantId]);
  const m = new Map<string, Policy['targets']>();
  for (const r of rows) {
    const t = m.get(r.policy_id) ?? {};
    if (r.target_kind === 'all') t.all = true;
    if (r.target_kind === 'application') (t.applications ??= []).push(r.target_value);
    if (r.target_kind === 'sensitivity') (t.sensitivities ??= []).push(r.target_value as Sensitivity);
    m.set(r.policy_id, t);
  }
  return m;
}

/** Active (approved, not deleted) policies for a tenant. */
export async function loadPolicies(db: Db, tenantId: string): Promise<Policy[]> {
  return authCache(db).get(`pol:${tenantId}`, () => loadPoliciesFresh(db, tenantId), () => tenantId);
}
async function loadPoliciesFresh(db: Db, tenantId: string): Promise<Policy[]> {
  const rows = await db.query<PolicyRow>(`SELECT * FROM policies WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'active'`, [tenantId]);
  const targets = await loadTargets(db, tenantId);
  return rows.map((r) => rowToPolicy(r, targets.get(r.id) ?? {}));
}

const SEVERITY_WEIGHT: Record<string, number> = { low: 10, medium: 25, high: 50, critical: 80 };

/** Risk score 0-100 from open risk signals for the user and their device. */
export async function riskScore(db: Db, tenantId: string, userId: string, deviceId?: string | null): Promise<{ score: number; signals: { kind: string; severity: string }[] }> {
  return authCache(db).get(`risk:${tenantId}:${userId}:${deviceId ?? ''}`, () => riskScoreFresh(db, tenantId, userId, deviceId), () => tenantId);
}
async function riskScoreFresh(db: Db, tenantId: string, userId: string, deviceId?: string | null): Promise<{ score: number; signals: { kind: string; severity: string }[] }> {
  const rows = await db.query<{ kind: string; severity: string }>(
    `SELECT kind, severity FROM risk_signals WHERE tenant_id = $1 AND status = 'open' AND (user_id = $2 OR ($3::text IS NOT NULL AND device_id = $3))`,
    [tenantId, userId, deviceId ?? null]);
  const score = Math.min(100, rows.reduce((a, r) => a + (SEVERITY_WEIGHT[r.severity] ?? 0), 0));
  return { score, signals: rows };
}

export interface UserFacts { id: string; email: string; display_name: string; status: string; groups: string[]; groupNames: Record<string, string>; roles: string[] }

export async function loadUserFacts(db: Db, tenantId: string, userId: string): Promise<UserFacts | undefined> {
  return authCache(db).get(`uf:${tenantId}:${userId}`, () => loadUserFactsFresh(db, tenantId, userId), () => tenantId);
}
async function loadUserFactsFresh(db: Db, tenantId: string, userId: string): Promise<UserFacts | undefined> {
  const u = await db.one<{ id: string; email: string; display_name: string; status: string }>(
    'SELECT id, email, display_name, status FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL', [tenantId, userId]);
  if (!u) return undefined;
  const groups = await db.query<{ id: string; name: string }>(
    `SELECT g.id, g.name FROM group_memberships m JOIN groups g ON g.id = m.group_id WHERE m.user_id = $1 AND g.deleted_at IS NULL`, [userId]);
  const roles = await db.query<{ role_key: string }>('SELECT role_key FROM role_assignments WHERE user_id = $1', [userId]);
  return { ...u, groups: groups.map((g) => g.id), groupNames: Object.fromEntries(groups.map((g) => [g.id, g.name])), roles: roles.map((r) => r.role_key) };
}

export interface AppFacts {
  id: string; name: string; sensitivity: Sensitivity; status: string; app_type: string; public_alias: string; internal_host: string;
  internal_port: number; protocol: string; connector_group_id: string | null; owner_user_id: string | null; health_status: string;
  emergency_eligible?: boolean; emergency_until?: string | Date | null;
}

/** Emergency mode is on: eligible, and its end time not reached (expiry needs no job; the sweep only tidies up). */
export const emergencyActive = (a: Pick<AppFacts, 'emergency_eligible' | 'emergency_until'>, now = Date.now()): boolean =>
  !!a.emergency_eligible && !!a.emergency_until && new Date(a.emergency_until).getTime() > now;

/** Cached; a connector status change (trigger on connectors) invalidates the tenant's entries. */
export async function connectorGroupHealthy(db: Db, groupId: string | null): Promise<boolean> {
  if (!groupId) return false;
  const r = await authCache(db).get(`cgh:${groupId}`, async () => {
    const g = await db.one<{ tenant_id: string; n: number }>(`SELECT g.tenant_id, (SELECT count(*)::int FROM connectors c WHERE c.connector_group_id = g.id AND c.status = 'healthy' AND c.deleted_at IS NULL) AS n FROM connector_groups g WHERE g.id = $1`, [groupId]);
    return g ? { tenant: g.tenant_id, ok: g.n > 0 } : undefined;
  }, (v) => v.tenant);
  return !!r?.ok;
}

export interface DeviceRow {
  id: string; user_id: string; name: string; managed: boolean; os_type: string; os_version: string; disk_encrypted: boolean;
  edr_running: boolean; firewall_enabled: boolean; posture_status: PostureStatus; failed_checks: string[]; last_checkin_at: string | null; ownership: string;
  cert_fingerprint?: string | null; cert_not_after?: string | Date | null; cert_last_seen_at?: string | Date | null; mdm_compliant?: boolean | null;
}

/**
 * Posture is re-evaluated at decision time against the *current* profile and clock, so stale
 * check-ins (checkin_fresh) and tightened profiles take effect immediately, not at next check-in.
 */
async function livePosture(db: Db, tenantId: string, d: DeviceRow) {
  const settings = await getSettings(db, tenantId);
  const res = evaluatePosture(rowToFacts(d, { mtlsEnforced: mtlsFlag.value, maxCheckinAgeMinutes: settings.posture.maxCheckinAgeMinutes }), settings.posture);
  return { id: d.id, registered: true, managed: d.managed, posture: res.status, failedChecks: res.failed };
}

export async function buildAccessContext(db: Db, p: {
  tenantId: string; user: UserFacts; app: AppFacts; device: DeviceRow | null | undefined; authStrength: AuthStrength;
  sessionStartedAt: string; ip: string; country?: string; action?: AccessAction; riskOverride?: number; breakGlass?: boolean;
}): Promise<{ ctx: AccessContext; risk: { score: number; signals: { kind: string; severity: string }[] } }> {
  const risk = p.riskOverride !== undefined ? { score: p.riskOverride, signals: [] } : await riskScore(db, p.tenantId, p.user.id, p.device?.id);
  const ctx: AccessContext = {
    user: { id: p.user.id, email: p.user.email, displayName: p.user.display_name, groups: p.user.groups, groupNames: p.user.groupNames, roles: p.user.roles, disabled: p.user.status !== 'active' },
    authStrength: p.authStrength,
    sessionStartedAt: p.sessionStartedAt,
    device: p.device ? await livePosture(db, p.tenantId, p.device) : null,
    network: { ip: p.ip, country: p.country },
    riskScore: risk.score,
    application: { id: p.app.id, name: p.app.name, sensitivity: p.app.sensitivity, published: p.app.status === 'published', connectorHealthy: await connectorGroupHealthy(db, p.app.connector_group_id), type: p.app.app_type, emergencyMode: emergencyActive(p.app) },
    action: p.action ?? 'connect',
    breakGlass: !!p.breakGlass,
  };
  return { ctx, risk };
}
