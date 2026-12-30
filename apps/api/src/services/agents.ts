import { entitled, evaluateAgent, type AccessAction, type Decision } from '@dnb/policy';
import { NotTrusted, trustedClaims, type Trust } from './workloadIdentity.ts';
import type { AppDeps } from '../app.ts';
import { envNumber } from '../config.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { newId, newToken, safeEqual, sha256 } from '../lib/crypto.ts';
import { DpopError, verifyProof } from '../lib/dpop.ts';
import { connectorGroupHealthy, loadPolicies, loadUserFacts, type AppFacts } from './context.ts';

/**
 * Machine / AI-agent identity.
 *
 *  - Credentials: OAuth 2.0 client credentials (client_id `zag_…`, secret `zas_…`, stored hashed).
 *  - Access tokens: opaque `dnba_…`, short-lived (agent's token TTL, default 15 min), stored hashed and
 *    checked on every request, so disabling an agent, revoking a credential or a delegation, or the
 *    tenant-wide kill switch takes effect on the very next request.
 *  - Bound tokens (DPoP, RFC 9449): the agent signs every request with its own key; a token that was copied is useless
 *    without it. Agents with `require_dpop` get no other kind.
 *  - Delegated tokens carry a user delegation: the agent acts on behalf of that user, bounded by the
 *    delegation and by the user's own current entitlement (see packages/policy/src/agents.ts).
 */
export const AGENT_TOKEN_PREFIX = 'dnba_';

export interface AgentPrincipal {
  tokenId: string;
  tenantId: string;
  agentId: string;
  agentName: string;
  agentKind: string;
  disabled: boolean;
  tenantAgentsSuspended: boolean;
  /** Thumbprint of the key the token is bound to; null = a bearer token. */
  jkt: string | null;
  delegation: {
    id: string;
    userId: string;
    userEmail: string;
    userName: string;
    userActive: boolean;
    applications: string[];
    actions: AccessAction[];
    ask: boolean;
  } | null;
}

const clientOf = (db: Db, clientId: string) =>
  asSystem(() =>
    db.one<{
      id: string;
      tenant_id: string;
      agent_id: string;
      secret_hash: string | null;
      trust: Trust | null;
      name: string;
      status: string;
      token_ttl_seconds: number;
      require_dpop: boolean;
    }>(
      `SELECT c.id, c.tenant_id, c.agent_id, c.secret_hash, c.trust, a.name, a.status, a.token_ttl_seconds, a.require_dpop
     FROM agent_credentials c JOIN agents a ON a.id = c.agent_id AND a.deleted_at IS NULL
     JOIN tenants t ON t.id = c.tenant_id AND t.status = 'active'
    WHERE c.client_id = $1 AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now())`,
      [clientId],
    ),
  );

/** Client authentication (cross-tenant lookup by client id → system scope). */
export async function authenticateClient(db: Db, clientId: string, secret: string) {
  const c = await clientOf(db, clientId);
  // Hash anyway so unknown client ids cost the same as known ones. One that trusts a platform has no secret at all.
  const ok = safeEqual(sha256(secret), c?.secret_hash ?? sha256('dnb-no-such-client'));
  return c?.secret_hash && ok ? { ...c, claims: undefined, why: undefined } : undefined;
}
/** The same for a service that shows what its platform signed for it. `why`: this credential exists, but not for this token. */
export async function authenticateWorkload(
  db: Db,
  clientId: string,
  token: string,
  o: { audiences: string[]; allowPrivate: boolean },
) {
  const c = await clientOf(db, clientId);
  if (!c?.trust) return undefined;
  try {
    return { ...c, claims: await trustedClaims(c.trust, token, o), why: undefined };
  } catch (e) {
    if (!(e instanceof NotTrusted)) throw e;
    return { ...c, claims: undefined, why: e.message };
  }
}

export async function issueToken(
  db: Db,
  p: {
    tenantId: string;
    agentId: string;
    credentialId: string;
    delegationId?: string | null;
    ttlSeconds: number;
    ip: string;
    jkt?: string | null;
  },
) {
  const token = newToken('dnba');
  const id = newId('atk');
  await db.query(
    `INSERT INTO agent_tokens (id, tenant_id, agent_id, credential_id, delegation_id, token_hash, source_ip, expires_at, jkt)
                  VALUES ($1,$2,$3,$4,$5,$6,$7, now() + make_interval(secs => $8), $9)`,
    [
      id,
      p.tenantId,
      p.agentId,
      p.credentialId,
      p.delegationId ?? null,
      sha256(token),
      p.ip,
      p.ttlSeconds,
      p.jkt ?? null,
    ],
  );
  await db.query(`UPDATE agent_credentials SET last_used_at = now() WHERE id = $1`, [p.credentialId]);
  return { token, id };
}

/** Resolve an access token (cross-tenant lookup → system scope). Undefined = invalid. A bound one still needs its proof (proofProblem). */
export async function resolveAgentToken(db: Db, token: string): Promise<AgentPrincipal | undefined> {
  if (!token.startsWith(AGENT_TOKEN_PREFIX)) return undefined;
  const r = await asSystem(() =>
    db.one<{
      token_id: string;
      tenant_id: string;
      agent_id: string;
      name: string;
      kind: string;
      status: string;
      suspended: boolean;
      jkt: string | null;
      delegation_id: string | null;
      d_user: string | null;
      d_apps: string[] | null;
      d_actions: AccessAction[] | null;
      d_valid: boolean | null;
      d_ask: boolean | null;
      u_email: string | null;
      u_name: string | null;
      u_status: string | null;
      u_deleted: string | null;
    }>(
      `SELECT t.id AS token_id, t.tenant_id, t.agent_id, a.name, a.kind, a.status,
            COALESCE((tn.settings->>'agentsSuspended')::boolean, false) AS suspended,
            t.jkt, t.delegation_id, d.user_id AS d_user, d.applications AS d_apps, d.actions AS d_actions, d.ask AS d_ask,
            (d.revoked_at IS NULL AND d.expires_at > now()) AS d_valid, u.email AS u_email, u.display_name AS u_name, u.status AS u_status, u.deleted_at AS u_deleted
       FROM agent_tokens t
       JOIN agents a ON a.id = t.agent_id AND a.deleted_at IS NULL
       JOIN agent_credentials c ON c.id = t.credential_id AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now())
       JOIN tenants tn ON tn.id = t.tenant_id AND tn.status = 'active'
       LEFT JOIN agent_delegations d ON d.id = t.delegation_id
       LEFT JOIN users u ON u.id = d.user_id
      WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now() AND (t.jkt IS NOT NULL OR NOT a.require_dpop)`,
      [sha256(token)],
    ),
  );
  if (!r) return undefined;
  if (r.delegation_id && !r.d_valid) return undefined; // delegation revoked or expired → its tokens die with it
  return {
    tokenId: r.token_id,
    tenantId: r.tenant_id,
    agentId: r.agent_id,
    agentName: r.name,
    agentKind: r.kind,
    disabled: r.status !== 'active',
    tenantAgentsSuspended: r.suspended,
    jkt: r.jkt,
    delegation: r.delegation_id
      ? {
          id: r.delegation_id,
          userId: r.d_user!,
          userEmail: r.u_email ?? '',
          userName: r.u_name ?? '',
          userActive: r.u_status === 'active' && !r.u_deleted,
          applications: r.d_apps ?? [],
          actions: r.d_actions ?? [],
          ask: r.d_ask === true,
        }
      : null,
  };
}

/** "Bearer <token>" or "DPoP <token>". */
export const agentCredential = (h: unknown): { scheme: 'bearer' | 'dpop'; token: string } | undefined => {
  const m = typeof h === 'string' ? /^(Bearer|DPoP) +(\S+)$/i.exec(h) : null;
  return m ? { scheme: m[1]!.toLowerCase() as 'bearer' | 'dpop', token: m[2]! } : undefined;
};
/** Longer than a proof can be accepted (lib/dpop.ts), with room for clocks that differ. */
const PROOF_KEPT_MS = 5 * 60_000;
const cleaned = new Map<string, number>();
/** Proofs this replica knows to be used: one that is sent again and again costs neither a query nor anyone's budget. */
const used = new Map<string, number>();
const MAX_REMEMBERED = 100_000;
export const forgetUsedProofs = () => used.clear();
const proofId = (p: { jkt: string; jti: string }) => sha256(`${p.jkt}.${p.jti}`);
function remember(id: string) {
  if (used.size >= MAX_REMEMBERED) {
    const now = Date.now();
    for (const [k, until] of used) {
      if (until > now && used.size < MAX_REMEMBERED) break;
      used.delete(k);
    }
  } // oldest first
  used.set(id, Date.now() + PROOF_KEPT_MS);
}
/** True the first time a proof is seen, on whichever replica. */
async function firstUse(db: Db, tenantId: string, id: string): Promise<boolean> {
  if (Date.now() - (cleaned.get(tenantId) ?? 0) > 60_000) {
    cleaned.set(tenantId, Date.now());
    await db.query(`DELETE FROM dpop_proofs WHERE tenant_id = $1 AND expires_at < now()`, [tenantId]);
  }
  const first = !!(await db.one(
    `INSERT INTO dpop_proofs (tenant_id, id, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3)) ON CONFLICT DO NOTHING RETURNING id`,
    [tenantId, id, PROOF_KEPT_MS / 1000],
  ));
  remember(id);
  return first;
}
const USED = 'This DPoP proof was used before: sign a new one for every request.';
/** At the token endpoint: the key to bind the new token to, or what is wrong with the proof (tenant scope must be set). */
export async function keyToBind(
  db: Db,
  tenantId: string,
  proof: string,
  o: { method: string; urls: string[] },
): Promise<{ jkt: string } | { problem: string }> {
  try {
    const p = verifyProof(proof, o);
    const id = proofId(p);
    return !used.has(id) && (await firstUse(db, tenantId, id)) ? { jkt: p.jkt } : { problem: USED };
  } catch (e) {
    if (e instanceof DpopError) return { problem: e.message };
    throw e;
  }
}
/** A device agent: this request was signed with the key of its certificate, just now and for the first time. */
export async function deviceProof(
  db: Db,
  tenantId: string,
  proof: unknown,
  o: { method: string; path: string; token: string; jkt: string | null },
): Promise<{ problem: string } | { csr?: string }> {
  if (typeof proof !== 'string' || !o.jkt) return { problem: 'no signed proof' };
  try {
    const p = verifyProof(proof, { ...o, urls: [] });
    const id = proofId(p);
    return !used.has(id) && (await firstUse(db, tenantId, id)) ? { csr: p.csr } : { problem: USED };
  } catch (e) {
    if (e instanceof DpopError) return { problem: e.message };
    throw e;
  }
}
/**
 * May this token be used for this request? Null = yes; otherwise the reason. Asked before anything is counted against the
 * agent: whoever only has a copy of its token must not be able to get the agent itself suspended, or use up its budget.
 * `budget` is the organization's; it throws when that is used up. With `false` it only looks: before the proof is written to the
 * database, so that a runaway agent can't flood the table. It is charged once the proof is claimed: of many copies sent at the
 * same moment, to whichever replicas, one is let in and one is paid for. A proof whose charge fails then stays used (it ends by
 * itself, as every other one): the next try needs a new one anyway.
 * (Tenant scope must be set to p.tenantId.)
 */
export async function proofProblem(
  db: Db,
  p: AgentPrincipal,
  o: {
    scheme: 'bearer' | 'dpop';
    token: string;
    proof: unknown;
    method: string;
    urls: string[];
    budget: (charge: boolean) => Promise<void>;
  },
): Promise<string | null> {
  if (!p.jkt) return o.scheme === 'bearer' ? null : 'This token is not bound to a key: send it as "Bearer".';
  if (o.scheme !== 'dpop' || typeof o.proof !== 'string')
    return 'This token is bound to a key: send it as "DPoP <token>", with a signed proof in the DPoP header.';
  let id: string;
  try {
    id = proofId(verifyProof(o.proof, { method: o.method, urls: o.urls, token: o.token, jkt: p.jkt }));
  } catch (e) {
    if (e instanceof DpopError) return e.message;
    throw e;
  }
  if (used.has(id)) return USED;
  remember(id); // before the first await: a copy that is already here stops at the line above
  let first: boolean;
  try {
    await o.budget(false);
    first = await firstUse(db, p.tenantId, id);
  } catch (e) {
    used.delete(id); // not claimed: the same proof may be tried again
    throw e;
  }
  if (!first) return USED;
  await o.budget(true);
  return null;
}

/** Policy decision for an agent request (tenant scope must already be set to p.tenantId). */
export async function decideAgent(
  d: AppDeps,
  p: AgentPrincipal,
  app: AppFacts,
  action: AccessAction,
  ip: string,
  request?: { method: string; path: string },
): Promise<Decision> {
  const policies = await loadPolicies(d.db, p.tenantId);
  let delegation = null;
  if (p.delegation) {
    const u = await loadUserFacts(d.db, p.tenantId, p.delegation.userId);
    const userCtx = u
      ? {
          id: u.id,
          email: u.email,
          displayName: u.display_name,
          groups: u.groups,
          groupNames: u.groupNames,
          roles: u.roles,
          removedApps: u.removedApps,
          ...(u.guest ? { guest: u.guest } : {}),
          disabled: u.status !== 'active',
        }
      : null;
    const appFacts = {
      id: app.id,
      name: app.name,
      sensitivity: app.sensitivity,
      published: app.status === 'published',
      connectorHealthy: true,
      type: app.app_type,
    };
    delegation = {
      ...p.delegation,
      userActive: p.delegation.userActive && !!userCtx && !userCtx.disabled,
      userEntitled: !!userCtx && entitled(policies, userCtx, appFacts, action),
      ...(u?.recovery_until ? { recoveryUntil: new Date(u.recovery_until).toISOString() } : {}),
    };
  }
  return evaluateAgent(policies, {
    agent: { id: p.agentId, name: p.agentName, disabled: p.disabled },
    tenantAgentsSuspended: p.tenantAgentsSuspended,
    application: {
      id: app.id,
      name: app.name,
      sensitivity: app.sensitivity,
      published: app.status === 'published',
      connectorHealthy: await connectorGroupHealthy(d.db, app.connector_group_id),
      type: app.app_type,
      mcp: !!app.mcp,
    },
    action,
    request,
    network: { ip },
    delegation,
  });
}

/** Monitor-mode policies that would have decided otherwise, as for people; at most once a minute per agent, app and policy (agents ask often). */
export async function recordAgentMonitor(
  d: AppDeps,
  p: AgentPrincipal,
  app: { id: string; name: string },
  decision: Decision,
  requestId: string,
): Promise<void> {
  for (const m of decision.monitor) {
    if (m.wouldDecide === decision.outcome || !d.limiter.take(`mon:${p.agentId}:${app.id}:${m.policyId}`, 1)) continue;
    await d.audit.record({
      tenantId: p.tenantId,
      actor: { type: 'system', label: 'policy-engine' },
      action: 'policy.monitor_mismatch',
      target: { type: 'policy', id: m.policyId, label: m.policyName },
      result: 'info',
      requestId,
      reason: `Monitor-mode policy would have decided ${m.wouldDecide} (enforced: ${decision.outcome}) for the agent ${p.agentName} → ${app.name}`,
    });
  }
}

/**
 * Cut agents off on EVERY replica now (live TCP tunnels are held by whichever replica accepted them):
 * a NOTIFY on `dnb_agent_kill` that each replica's AgentGuard listens to. Payloads stay below the
 * NOTIFY size limit by chunking.
 */
export const AGENT_KILL_CHANNEL = 'dnb_agent_kill';
export async function broadcastAgentKill(db: Db, agentIds: string[]): Promise<void> {
  for (let i = 0; i < agentIds.length; i += 100) {
    await asSystem(() =>
      db.query(`SELECT pg_notify('${AGENT_KILL_CHANNEL}', $1)`, [agentIds.slice(i, i + 100).join(',')]),
    );
  }
}

/**
 * Codes that reflect the agent's own behaviour (counted towards automatic suspension). Not what happened to one of the people it
 * acts for (DELEGATOR_NOT_ENTITLED, DELEGATOR_INACTIVE): one person losing access must not stop the agent for everybody else.
 */
const BEHAVIOURAL = new Set([
  'APPROVAL_DENIED',
  'APPROVAL_TOO_MANY',
  'NOT_ENTITLED',
  'EXPLICIT_DENY',
  'API_NOT_ALLOWED',
  'IP_NOT_ALLOWED',
  'DELEGATION_SCOPE',
  'DELEGATION_REQUIRED',
  'SENSITIVITY_GUARDRAIL',
  'RATE_LIMITED',
  'UNKNOWN_APP',
  'AMBIGUOUS_REQUEST',
  'INVALID_DELEGATION',
  'MCP_METHOD_DENIED',
  'MCP_TRANSPORT',
  'MCP_INVALID',
]); // looking around: app names that don't exist, odd paths, guessed delegations
/** Refusals of one agent that are written to the audit log, per minute: a flood must not fill the database. */
export const LOGGED_REFUSALS_PER_MINUTE = 60;
/** While many agents misbehave together, this many refusals suspend an agent. */
export const SWARM_DENY_THRESHOLD = 5;
const WINDOW_MS = 5 * 60_000;
const SWARM_MS = 15 * 60_000;

/**
 * Runtime safeguards, counted together for all copies of DNB: per-agent request budget (policy obligation `requestsPerMinute`)
 * and automatic suspension of an agent that keeps hitting policy denials (prompt-injected or
 * misbehaving AI agents probing for access): N behavioural denials in 5 minutes → agent disabled,
 * all its tokens revoked, high-severity risk signal, audit event.
 *
 * A swarm: many agents of one organization that each stay below that number. The refusals of all agents together are
 * counted too; beyond `DNB_AGENT_SWARM_THRESHOLD` administrators are alerted, and for 15 minutes each agent that goes on
 * is suspended after a few refusals. Agents that do only what they may are not affected.
 */
export class AgentGuard {
  readonly threshold = envNumber('DNB_AGENT_DENY_THRESHOLD', 20, { min: 1 });
  readonly swarmThreshold = envNumber('DNB_AGENT_SWARM_THRESHOLD', 100, { min: 1 });
  private live = new Map<string, Set<() => void>>();
  private d: Pick<AppDeps, 'db' | 'audit'>;
  constructor(d: Pick<AppDeps, 'db' | 'audit'>) {
    this.d = d;
  }

  /** Per-agent budget (policy obligation), counted cluster-wide. */
  take(agentId: string, rpm?: number): boolean {
    if (!rpm || rpm <= 0) return true;
    return this.shared ? this.shared.take(`a:${agentId}`, rpm) : true;
  }
  shared?: { take(key: string, limit: number): boolean };

  /** Register a long-lived connection (TCP tunnel) to be closed the moment the agent is cut off. */
  track(agentId: string, close: () => void): () => void {
    const s = this.live.get(agentId) ?? new Set();
    s.add(close);
    this.live.set(agentId, s);
    return () => {
      s.delete(close);
      if (!s.size && this.live.get(agentId) === s) this.live.delete(agentId);
    };
  }
  /** Number of agents with live connections on this replica (diagnostics, tests). */
  get trackedAgents() {
    return this.live.size;
  }
  closeAll(agentIds?: string[]) {
    for (const [id, s] of this.live)
      if (!agentIds || agentIds.includes(id)) {
        for (const f of [...s]) f();
        s.clear();
      }
  }

  /**
   * Count a refusal towards the organization's total; true while it has a swarm. All copies of DNB count in the database, and
   * only one of them raises the alert: the one that wrote the end time.
   */
  private async swarm(tenantId: string): Promise<boolean> {
    const { db } = this.d;
    const s = await db.one<{ on: boolean; n: number; agents: number }>(
      `SELECT coalesce(w.until > now(), false) AS on, count(r.id)::int AS n, count(DISTINCT r.agent_id)::int AS agents
         FROM tenants t LEFT JOIN agent_swarms w ON w.tenant_id = t.id
         LEFT JOIN agent_refusals r ON r.tenant_id = t.id AND r.at > greatest(now() - $2 * interval '1 millisecond', coalesce(w.until, '-infinity'))
        WHERE t.id = $1 GROUP BY w.until`,
      [tenantId, WINDOW_MS],
    );
    if (!s) return false;
    if (s.on) return true;
    if (s.n < this.swarmThreshold || s.agents < 2) return false; // one agent alone has its own limit
    const first = await db.one(
      `INSERT INTO agent_swarms (tenant_id, until) VALUES ($1, now() + $2 * interval '1 millisecond')
       ON CONFLICT (tenant_id) DO UPDATE SET until = EXCLUDED.until WHERE agent_swarms.until <= now() RETURNING tenant_id`,
      [tenantId, SWARM_MS],
    );
    if (!first) return true;
    const reason = `${s.n} refused requests by ${s.agents} agents within 5 minutes: they may be controlled together. For 15 minutes, agents that go on are suspended after ${SWARM_DENY_THRESHOLD} refusals. To stop all agents now, use the kill switch on the Agents page.`;
    await db.query(
      `INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source) VALUES ($1,$2,'agent_swarm','critical',$3,'platform')`,
      [newId('risk'), tenantId, reason],
    );
    await this.d.audit.record({
      tenantId,
      actor: { type: 'system', label: 'agent safeguard' },
      action: 'agent.swarm_detected',
      result: 'info',
      target: { type: 'tenant', id: tenantId, label: `${s.agents} agents` },
      reason,
      details: { refusals: s.n, agents: s.agents },
    });
    return true;
  }

  async denied(
    p: Pick<AgentPrincipal, 'agentId' | 'agentName' | 'tenantId'> & { delegation?: { userEmail: string } | null },
    code: string,
  ): Promise<boolean> {
    if (!BEHAVIOURAL.has(code)) return false;
    const { db } = this.d;
    // Written first, counted afterwards: of refusals at the same moment on several copies, the last count sees them all.
    await db.query(`INSERT INTO agent_refusals (tenant_id, agent_id) VALUES ($1, $2)`, [p.tenantId, p.agentId]);
    const { n } = (await db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM agent_refusals WHERE agent_id = $1 AND NOT settled AND at > now() - $2 * interval '1 millisecond'`,
      [p.agentId, WINDOW_MS],
    ))!;
    const limit = (await this.swarm(p.tenantId)) ? Math.min(this.threshold, SWARM_DENY_THRESHOLD) : this.threshold;
    if (n < limit) return false;
    await db.query(`UPDATE agent_refusals SET settled = true WHERE agent_id = $1 AND NOT settled`, [p.agentId]);
    const reason = `Automatically suspended: ${n} denied requests in 5 minutes (possible prompt injection or misuse).`;
    return this.suspend(p, reason);
  }

  /** Stops the agent now, everywhere: its tokens, its connections, and new ones until an administrator enables it again. */
  async suspend(
    p: Pick<AgentPrincipal, 'agentId' | 'agentName' | 'tenantId'> & { delegation?: { userEmail: string } | null },
    reason: string,
  ): Promise<boolean> {
    const done = await this.d.db.one(
      `UPDATE agents SET status = 'disabled', disabled_reason = $2, updated_at = now() WHERE id = $1 AND status = 'active' RETURNING id`,
      [p.agentId, reason],
    );
    if (!done) return false;
    await this.d.db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL`, [
      p.agentId,
    ]);
    // Not on the account of the person it acted for: a hijacked agent could get them locked out of their own apps.
    await this.d.db.query(
      `INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source) VALUES ($1,$2,'agent_anomaly','high',$3,'platform')`,
      [
        newId('risk'),
        p.tenantId,
        `Agent "${p.agentName}"${p.delegation ? ` (acting for ${p.delegation.userEmail})` : ''}: ${reason}`,
      ],
    );
    await this.d.audit.record({
      tenantId: p.tenantId,
      actor: { type: 'system', label: 'agent safeguard' },
      action: 'agent.auto_suspended',
      result: 'success',
      target: { type: 'agent', id: p.agentId, label: p.agentName },
      reason,
    });
    this.closeAll([p.agentId]);
    await broadcastAgentKill(this.d.db, [p.agentId]);
    return true;
  }
}
