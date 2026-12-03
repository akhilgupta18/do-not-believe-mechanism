import { entitled, evaluateAgent, type AccessAction, type Decision } from '@dnb/policy';
import type { AppDeps } from '../app.ts';
import { envNumber } from '../config.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { newId, newToken, safeEqual, sha256 } from '../lib/crypto.ts';
import { connectorGroupHealthy, loadPolicies, loadUserFacts, type AppFacts } from './context.ts';

/**
 * Machine / AI-agent identity.
 *
 *  - Credentials: OAuth 2.0 client credentials (client_id `zag_…`, secret `zas_…`, stored hashed).
 *  - Access tokens: opaque `dnba_…`, short-lived (agent's token TTL, default 15 min), stored hashed and
 *    checked on every request, so disabling an agent, revoking a credential or a delegation, or the
 *    tenant-wide kill switch takes effect on the very next request.
 *  - Delegated tokens carry a user delegation: the agent acts on behalf of that user, bounded by the
 *    delegation and by the user's own current entitlement (see packages/policy/src/agents.ts).
 */
export const AGENT_TOKEN_PREFIX = 'dnba_';

export interface AgentPrincipal {
  tokenId: string; tenantId: string; agentId: string; agentName: string; agentKind: string; disabled: boolean;
  tenantAgentsSuspended: boolean;
  delegation: { id: string; userId: string; userEmail: string; userName: string; userActive: boolean; applications: string[]; actions: AccessAction[] } | null;
}

/** Client authentication (cross-tenant lookup by client id → system scope). */
export async function authenticateClient(db: Db, clientId: string, secret: string) {
  return asSystem(async () => {
    const c = await db.one<{ id: string; tenant_id: string; agent_id: string; secret_hash: string; name: string; status: string; token_ttl_seconds: number }>(
      `SELECT c.id, c.tenant_id, c.agent_id, c.secret_hash, a.name, a.status, a.token_ttl_seconds
         FROM agent_credentials c JOIN agents a ON a.id = c.agent_id AND a.deleted_at IS NULL
         JOIN tenants t ON t.id = c.tenant_id AND t.status = 'active'
        WHERE c.client_id = $1 AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now())`, [clientId]);
    // Hash anyway so unknown client ids cost the same as known ones.
    const ok = safeEqual(sha256(secret), c?.secret_hash ?? sha256('dnb-no-such-client'));
    return c && ok ? c : undefined;
  });
}

export async function issueToken(db: Db, p: { tenantId: string; agentId: string; credentialId: string; delegationId?: string | null; ttlSeconds: number; ip: string }) {
  const token = newToken('dnba');
  const id = newId('atk');
  await db.query(`INSERT INTO agent_tokens (id, tenant_id, agent_id, credential_id, delegation_id, token_hash, source_ip, expires_at)
                  VALUES ($1,$2,$3,$4,$5,$6,$7, now() + make_interval(secs => $8))`, [id, p.tenantId, p.agentId, p.credentialId, p.delegationId ?? null, sha256(token), p.ip, p.ttlSeconds]);
  await db.query(`UPDATE agent_credentials SET last_used_at = now() WHERE id = $1`, [p.credentialId]);
  return { token, id };
}

/** Resolve a bearer access token (cross-tenant lookup → system scope). Undefined = invalid. */
export async function resolveAgentToken(db: Db, token: string): Promise<AgentPrincipal | undefined> {
  if (!token.startsWith(AGENT_TOKEN_PREFIX)) return undefined;
  const r = await asSystem(() => db.one<{
    token_id: string; tenant_id: string; agent_id: string; name: string; kind: string; status: string; suspended: boolean;
    delegation_id: string | null; d_user: string | null; d_apps: string[] | null; d_actions: AccessAction[] | null; d_valid: boolean | null;
    u_email: string | null; u_name: string | null; u_status: string | null; u_deleted: string | null;
  }>(
    `SELECT t.id AS token_id, t.tenant_id, t.agent_id, a.name, a.kind, a.status,
            COALESCE((tn.settings->>'agentsSuspended')::boolean, false) AS suspended,
            t.delegation_id, d.user_id AS d_user, d.applications AS d_apps, d.actions AS d_actions,
            (d.revoked_at IS NULL AND d.expires_at > now()) AS d_valid, u.email AS u_email, u.display_name AS u_name, u.status AS u_status, u.deleted_at AS u_deleted
       FROM agent_tokens t
       JOIN agents a ON a.id = t.agent_id AND a.deleted_at IS NULL
       JOIN agent_credentials c ON c.id = t.credential_id AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now())
       JOIN tenants tn ON tn.id = t.tenant_id AND tn.status = 'active'
       LEFT JOIN agent_delegations d ON d.id = t.delegation_id
       LEFT JOIN users u ON u.id = d.user_id
      WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()`, [sha256(token)]));
  if (!r) return undefined;
  if (r.delegation_id && !r.d_valid) return undefined; // delegation revoked or expired → its tokens die with it
  return {
    tokenId: r.token_id, tenantId: r.tenant_id, agentId: r.agent_id, agentName: r.name, agentKind: r.kind, disabled: r.status !== 'active',
    tenantAgentsSuspended: r.suspended,
    delegation: r.delegation_id ? { id: r.delegation_id, userId: r.d_user!, userEmail: r.u_email ?? '', userName: r.u_name ?? '', userActive: r.u_status === 'active' && !r.u_deleted, applications: r.d_apps ?? [], actions: r.d_actions ?? [] } : null,
  };
}

/** Policy decision for an agent request (tenant scope must already be set to p.tenantId). */
export async function decideAgent(d: AppDeps, p: AgentPrincipal, app: AppFacts, action: AccessAction, ip: string, request?: { method: string; path: string }): Promise<Decision> {
  const policies = await loadPolicies(d.db, p.tenantId);
  let delegation = null;
  if (p.delegation) {
    const u = await loadUserFacts(d.db, p.tenantId, p.delegation.userId);
    const userCtx = u ? { id: u.id, email: u.email, displayName: u.display_name, groups: u.groups, groupNames: u.groupNames, roles: u.roles, disabled: u.status !== 'active' } : null;
    const appFacts = { id: app.id, name: app.name, sensitivity: app.sensitivity, published: app.status === 'published', connectorHealthy: true, type: app.app_type };
    delegation = { ...p.delegation, userActive: p.delegation.userActive && !!userCtx && !userCtx.disabled, userEntitled: !!userCtx && entitled(policies, userCtx, appFacts, action) };
  }
  return evaluateAgent(policies, {
    agent: { id: p.agentId, name: p.agentName, disabled: p.disabled }, tenantAgentsSuspended: p.tenantAgentsSuspended,
    application: { id: app.id, name: app.name, sensitivity: app.sensitivity, published: app.status === 'published', connectorHealthy: await connectorGroupHealthy(d.db, app.connector_group_id), type: app.app_type },
    action, request, network: { ip }, delegation,
  });
}

/**
 * Cut agents off on EVERY replica now (live TCP tunnels are held by whichever replica accepted them):
 * a NOTIFY on `dnb_agent_kill` that each replica's AgentGuard listens to. Payloads stay below the
 * NOTIFY size limit by chunking.
 */
export const AGENT_KILL_CHANNEL = 'dnb_agent_kill';
export async function broadcastAgentKill(db: Db, agentIds: string[]): Promise<void> {
  for (let i = 0; i < agentIds.length; i += 100) {
    await asSystem(() => db.query(`SELECT pg_notify('${AGENT_KILL_CHANNEL}', $1)`, [agentIds.slice(i, i + 100).join(',')]));
  }
}

/** Codes that reflect the agent's own behaviour (counted towards automatic suspension). */
const BEHAVIOURAL = new Set(['NOT_ENTITLED', 'EXPLICIT_DENY', 'API_NOT_ALLOWED', 'IP_NOT_ALLOWED', 'DELEGATION_SCOPE', 'DELEGATION_REQUIRED', 'DELEGATOR_NOT_ENTITLED', 'SENSITIVITY_GUARDRAIL', 'RATE_LIMITED',
  'UNKNOWN_APP', 'AMBIGUOUS_REQUEST', 'INVALID_DELEGATION']);   // looking around: app names that don't exist, odd paths, guessed delegations
/** Refusals of one agent that are written to the audit log, per minute: a flood must not fill the database. */
export const LOGGED_REFUSALS_PER_MINUTE = 60;
/** While many agents misbehave together, this many refusals suspend an agent. */
export const SWARM_DENY_THRESHOLD = 5;
const WINDOW_MS = 5 * 60_000; const SWARM_MS = 15 * 60_000;

/**
 * Per-replica runtime safeguards: per-agent request budget (policy obligation `requestsPerMinute`)
 * and automatic suspension of an agent that keeps hitting policy denials (prompt-injected or
 * misbehaving AI agents probing for access): N behavioural denials in 5 minutes → agent disabled,
 * all its tokens revoked, high-severity risk signal, audit event.
 *
 * A swarm: many agents of one organization that each stay below that number. The refusals of all agents together are
 * counted too; beyond `DNB_AGENT_SWARM_THRESHOLD` administrators are alerted, and for 15 minutes each agent that goes on
 * is suspended after a few refusals. Agents that do only what they may are not affected.
 */
export class AgentGuard {
  private denials = new Map<string, number[]>();
  readonly threshold = envNumber('DNB_AGENT_DENY_THRESHOLD', 20, { min: 1 });
  readonly swarmThreshold = envNumber('DNB_AGENT_SWARM_THRESHOLD', 100, { min: 1 });
  private tenants = new Map<string, { recent: { at: number; agent: string }[]; until: number }>();
  private live = new Map<string, Set<() => void>>();
  private d: Pick<AppDeps, 'db' | 'audit'>;
  constructor(d: Pick<AppDeps, 'db' | 'audit'>) { this.d = d; }

  /** Per-agent budget (policy obligation), counted cluster-wide. */
  take(agentId: string, rpm?: number): boolean {
    if (!rpm || rpm <= 0) return true;
    return this.shared ? this.shared.take(`a:${agentId}`, rpm) : true;
  }
  shared?: { take(key: string, limit: number): boolean };

  /** Register a long-lived connection (TCP tunnel) to be closed the moment the agent is cut off. */
  track(agentId: string, close: () => void): () => void {
    const s = this.live.get(agentId) ?? new Set(); s.add(close); this.live.set(agentId, s);
    return () => { s.delete(close); if (!s.size && this.live.get(agentId) === s) this.live.delete(agentId); };
  }
  /** Number of agents with live connections on this replica (diagnostics, tests). */
  get trackedAgents() { return this.live.size; }
  closeAll(agentIds?: string[]) {
    for (const [id, s] of this.live) if (!agentIds || agentIds.includes(id)) { for (const f of [...s]) f(); s.clear(); }
  }

  /** Count a refusal towards the organization's total; true while it has a swarm. */
  private async swarm(tenantId: string, agentId: string, now: number): Promise<boolean> {
    const t = this.tenants.get(tenantId) ?? { recent: [], until: 0 }; this.tenants.set(tenantId, t);
    if (now < t.until) return true;
    t.recent = t.recent.filter((x) => now - x.at < WINDOW_MS); t.recent.push({ at: now, agent: agentId });
    if (t.recent.length < this.swarmThreshold) return false;
    const agents = new Set(t.recent.map((x) => x.agent)).size;
    if (agents < 2) { t.recent.shift(); return false; }   // one agent alone has its own limit
    const count = t.recent.length; t.recent = []; t.until = now + SWARM_MS;   // set before the first await: one alert per swarm
    const reason = `${count} refused requests by ${agents} agents within 5 minutes: they may be controlled together. For 15 minutes, agents that go on are suspended after ${SWARM_DENY_THRESHOLD} refusals. To stop all agents now, use the kill switch on the Agents page.`;
    await this.d.db.query(`INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source) VALUES ($1,$2,'agent_swarm','critical',$3,'platform')`, [newId('risk'), tenantId, reason]);
    await this.d.audit.record({ tenantId, actor: { type: 'system', label: 'agent safeguard' }, action: 'agent.swarm_detected', result: 'info', target: { type: 'tenant', id: tenantId, label: `${agents} agents` }, reason, details: { refusals: count, agents } });
    return true;
  }

  async denied(p: Pick<AgentPrincipal, 'agentId' | 'agentName' | 'tenantId'> & { delegation?: { userEmail: string } | null }, code: string): Promise<boolean> {
    if (!BEHAVIOURAL.has(code)) return false;
    const now = Date.now();
    const list = (this.denials.get(p.agentId) ?? []).filter((t) => now - t < WINDOW_MS);
    list.push(now); this.denials.set(p.agentId, list);
    const limit = await this.swarm(p.tenantId, p.agentId, now) ? Math.min(this.threshold, SWARM_DENY_THRESHOLD) : this.threshold;
    if (list.length < limit) return false;
    this.denials.delete(p.agentId);
    const reason = `Automatically suspended: ${list.length} denied requests in 5 minutes (possible prompt injection or misuse).`;
    const done = await this.d.db.one(`UPDATE agents SET status = 'disabled', disabled_reason = $2, updated_at = now() WHERE id = $1 AND status = 'active' RETURNING id`, [p.agentId, reason]);
    if (!done) return false;
    await this.d.db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL`, [p.agentId]);
    // Not on the account of the person it acted for: a hijacked agent could get them locked out of their own apps.
    await this.d.db.query(`INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source) VALUES ($1,$2,'agent_anomaly','high',$3,'platform')`,
      [newId('risk'), p.tenantId, `Agent "${p.agentName}"${p.delegation ? ` (acting for ${p.delegation.userEmail})` : ''}: ${reason}`]);
    await this.d.audit.record({ tenantId: p.tenantId, actor: { type: 'system', label: 'agent safeguard' }, action: 'agent.auto_suspended', result: 'success', target: { type: 'agent', id: p.agentId, label: p.agentName }, reason });
    this.closeAll([p.agentId]);
    await broadcastAgentKill(this.d.db, [p.agentId]);
    return true;
  }
}
