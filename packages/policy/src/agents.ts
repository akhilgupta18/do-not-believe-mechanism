import type {
  AccessAction,
  AccessContext,
  Decision,
  DecisionOutcome,
  Policy,
  PolicyObligations,
  PolicyTrace,
  ReasonCode,
  ConditionResult,
} from './types.ts';
import { actionMatches, byPriority, localTime } from './evaluator.ts';
import { ipInCidr } from './cidr.ts';

/**
 * Access decisions for NON-HUMAN principals (service accounts, AI agents).
 *
 * Agents only ever match policies that name them (`subjects.agents` / `subjects.allAgents`); policies
 * for people never apply to agents and vice versa. Device, MFA and session conditions do not exist for
 * agents; instead agent policies can constrain the API surface (HTTP methods + path prefixes), source
 * IP ranges, time windows, and whether a user's delegation is required.
 *
 * Delegated access ("agent X acting for Alice") is the INTERSECTION of
 *   1. an agent policy allowing X on the app/action,
 *   2. Alice's delegation (apps, actions, expiry, not revoked),
 *   3. Alice's own current entitlement by policy (she can't delegate what she doesn't have).
 *
 * Guardrails: critical-sensitivity apps are reachable by agents only through a policy naming the app
 * explicitly (never via "all apps" or "all critical apps"). Deny always wins.
 */
export interface AgentContext {
  agent: { id: string; name: string; disabled?: boolean };
  tenantAgentsSuspended?: boolean;
  application: AccessContext['application'];
  action: AccessAction;
  request?: { method: string; path: string };
  network: { ip: string };
  delegation?: {
    userId: string;
    userEmail: string;
    userActive: boolean;
    userEntitled: boolean;
    applications: string[];
    actions: AccessAction[];
    /** The person wants to be asked before each change. */ ask?: boolean;
    /** The person's waiting period after a reset (ISO time). */ recoveryUntil?: string;
  } | null;
  now?: Date;
}

const AGENT_READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function agentSubject(p: Policy, id: string) {
  return !!p.subjects.allAgents || !!p.subjects.agents?.includes(id);
}
function agentTarget(p: Policy, ctx: AgentContext) {
  const t = p.targets;
  // "Only these tools" can be kept on an MCP server alone. Anywhere else such a policy allows nothing, not everything.
  if (p.effect === 'allow' && p.obligations?.mcp && !ctx.application.mcp) return false;
  if (t.applications?.includes(ctx.application.id)) return true;
  // Guardrail: broad ALLOW targets never reach critical apps for agents. Deny policies always reach
  // them ("deny all agents → all apps" must also fence off payroll).
  if (ctx.application.sensitivity === 'critical' && p.effect !== 'deny') return false;
  return !!t.all || !!t.sensitivities?.includes(ctx.application.sensitivity);
}
const actionOk = (p: Policy, ctx: AgentContext) => actionMatches(p, ctx); // the same for people and agents

/**
 * Canonical form of a request path for policy matching, or null when it is AMBIGUOUS (servers could
 * interpret it differently from the policy): backslashes, encoded slash / backslash / NUL, empty
 * segments (`//`), or dot segments (`.`/`..`, also percent-encoded). Percent-encoded characters that mean the
 * same in a path as they do unencoded are decoded (`%61` → `a`, `%3A` → `:`) so encodings cannot dodge a rule.
 */
export function canonicalAgentPath(raw: string): string | null {
  const path = raw.split('?')[0]!;
  if (!path.startsWith('/') || path.includes('\\')) return null;
  const decoded = path.replace(/%([0-9A-Fa-f]{2})/g, (_m, hex: string) => {
    const ch = String.fromCharCode(Number.parseInt(hex, 16));
    return /[A-Za-z0-9\-._~!$&'()*+,:@=]/.test(ch) ? ch : `%${hex.toUpperCase()}`;
  });
  if (/%2F|%5C|%00/i.test(decoded) || decoded.includes('//')) return null;
  // Path parameters (`..;/`, `/admin;x=1` — Tomcat/Jetty/Spring strip them), fragments, double
  // encoding (%25xx) and overlong UTF-8 (%C0/%C1) are read differently by different servers: refuse.
  if (/[;#]/.test(decoded) || /%3B|%23|%25|%C0|%C1/i.test(decoded)) return null;
  if (decoded.split('/').some((seg) => seg === '.' || seg === '..')) return null;
  return readable(decoded) === null ? null : decoded;
}
/** Encoded letters outside ASCII as text (`%C3%BC` → `ü`), one spelling per letter; null if it isn't UTF-8 (each server guesses). */
function readable(path: string): string | null {
  try {
    return decodeURIComponent(path).normalize('NFC');
  } catch {
    return null;
  }
}

/** An allow rule covers its own path and what is below it, however either is encoded (`/büro` and `/b%C3%BCro` are one path). */
const prefixMatch = (rawPath: string, rawPre: string) => {
  const path = readable(rawPath) ?? rawPath;
  return samePrefix(path, readable(canonicalAgentPath(rawPre) ?? rawPre) ?? rawPre);
};
const samePrefix = (path: string, pre: string) =>
  path === pre || path.startsWith(pre.endsWith('/') ? pre : `${pre}/`) || (pre.endsWith('/') && path.startsWith(pre));
/**
 * Deny rules are written the way people think of a path, so they match more: case-insensitively, by plain prefix
 * (a deny on /admin also covers /admin.json and /administrator), and in the same canonical form as the request
 * (a rule written /%61dmin is /admin). Blocking a little too much is the safe side for a deny.
 */
const denyMatch = (path: string, pre: string) => {
  const fold = (p: string) => (readable(p) ?? p).toLowerCase();
  const rule = fold(canonicalAgentPath(pre.startsWith('/') ? pre : `/${pre}`) ?? pre);
  return fold(path).startsWith(rule.endsWith('/') && rule.length > 1 ? rule.slice(0, -1) : rule);
};

function conditions(p: Policy, ctx: AgentContext, now: Date): ConditionResult[] {
  const c = p.conditions;
  const out: ConditionResult[] = [];
  const deny = p.effect === 'deny';
  if (c.apiRules) {
    if (!ctx.request) {
      // API rules describe HTTP access: they never authorize a raw TCP tunnel (fail closed). For a
      // deny policy the rule is treated as matching (deny wins).
      out.push({
        condition: 'apiRules',
        passed: deny,
        code: 'API_NOT_ALLOWED',
        message: 'This agent policy only covers HTTP API calls, not TCP connections.',
      });
    } else {
      const m = ctx.request.method.toUpperCase();
      const canon = canonicalAgentPath(ctx.request.path);
      // Allow rules match exactly (case-sensitive); deny rules match case-insensitively, and an
      // ambiguous path always matches a deny (never lets a request slip past a deny rule).
      const methods = c.apiRules.methods?.map((x) => x.toUpperCase());
      const methodOk = !methods?.length || methods.includes(m);
      const pathOk =
        !c.apiRules.pathPrefixes?.length ||
        (canon === null
          ? deny
          : c.apiRules.pathPrefixes.some((pre) => (deny ? denyMatch(canon, pre) : prefixMatch(canon, pre))));
      const passed = canon === null ? deny : methodOk && pathOk;
      const shown = canon ?? ctx.request.path.split('?')[0]!;
      out.push({
        condition: 'apiRules',
        passed,
        code: 'API_NOT_ALLOWED',
        message:
          canon === null
            ? `${m} ${shown} is an ambiguous path (encoded separators or dot segments) and is refused.`
            : passed
              ? `${m} ${canon} is within the allowed API surface.`
              : `${m} ${canon} is outside the API surface this agent may use.`,
        remediation: "Ask a security admin to extend the agent policy's allowed methods or paths.",
      });
    }
  }
  if (c.sourceIpRanges?.length) {
    const ok = c.sourceIpRanges.some((r) => ipInCidr(ctx.network.ip, r));
    out.push({
      condition: 'sourceIpRanges',
      passed: ok,
      code: 'IP_NOT_ALLOWED',
      message: ok ? 'Source address allowed.' : `Requests from ${ctx.network.ip} are not allowed for this agent.`,
      remediation: 'Run the agent from an allowed network.',
    });
  }
  if (c.timeWindow) {
    const { day, hour } = localTime(now, c.timeWindow.timezone);
    const ok = c.timeWindow.days.includes(day) && hour >= c.timeWindow.startHour && hour < c.timeWindow.endHour;
    out.push({
      condition: 'timeWindow',
      passed: ok,
      code: 'OUTSIDE_TIME_WINDOW',
      message: ok ? 'Within the allowed time window.' : 'Outside the allowed time window for this agent.',
    });
  }
  if (c.delegatedOnly) {
    const ok = !!ctx.delegation;
    out.push({
      condition: 'delegatedOnly',
      passed: ok,
      code: 'DELEGATION_REQUIRED',
      message: ok
        ? `Acting on behalf of ${ctx.delegation!.userEmail}.`
        : 'This agent may only act on behalf of a user who delegated access to it.',
      remediation: 'Have a user delegate access to this agent from their portal.',
    });
  }
  return out;
}

function decision(
  outcome: DecisionOutcome,
  code: ReasonCode,
  reasons: string[],
  remediation: string[],
  trace: PolicyTrace[],
  matched: Policy | null,
  start: number,
  now: Date,
): Decision {
  return {
    outcome,
    code,
    matchedPolicyId: matched?.id ?? null,
    reasons,
    remediation,
    obligations: (matched?.obligations ?? {}) as PolicyObligations,
    trace,
    monitor: [],
    evaluatedAt: now.toISOString(),
    durationMs: +(performance.now() - start).toFixed(3),
  };
}

/** What monitor-mode policies would have decided on this request (log-only), read like the enforced ones below. */
function monitored(policies: Policy[], ctx: AgentContext, now: Date): Decision['monitor'] {
  return policies
    .filter(
      (p) =>
        p.enabled && p.mode === 'monitor' && agentSubject(p, ctx.agent.id) && agentTarget(p, ctx) && actionOk(p, ctx),
    )
    .flatMap((p) => {
      const conds = conditions(p, ctx, now);
      const reqs = conds.filter((c) => c.condition !== 'apiRules');
      const covered = conds.every((c) => c.condition !== 'apiRules' || c.passed);
      if (p.effect === 'deny')
        return covered && (reqs.length === 0 || reqs.some((c) => !c.passed))
          ? [{ policyId: p.id, policyName: p.name, wouldDecide: 'DENY' as const }]
          : [];
      const refusesWrite = !!p.obligations?.readOnly && ctx.action === 'write';
      return [
        {
          policyId: p.id,
          policyName: p.name,
          wouldDecide:
            conds.every((c) => c.passed) && !refusesWrite
              ? p.obligations?.readOnly
                ? ('ALLOW_READ_ONLY' as const)
                : ('ALLOW' as const)
              : ('DENY' as const),
        },
      ];
    });
}

export function evaluateAgent(policies: Policy[], ctx: AgentContext): Decision {
  const d = decideForAgent(policies, ctx);
  const now = ctx.now ?? new Date();
  // Nobody learns anything from "would have refused" while the app is down or the agent is switched off.
  return ['AGENTS_SUSPENDED', 'AGENT_DISABLED', 'APP_NOT_PUBLISHED', 'CONNECTOR_UNAVAILABLE'].includes(d.code)
    ? d
    : { ...d, monitor: monitored(policies, ctx, now) };
}

function decideForAgent(policies: Policy[], ctx: AgentContext): Decision {
  const start = performance.now();
  const now = ctx.now ?? new Date();
  const pre = (code: ReasonCode, msg: string, rem: string[] = []) =>
    decision('DENY', code, [msg], rem, [], null, start, now);
  if (ctx.tenantAgentsSuspended)
    return pre('AGENTS_SUSPENDED', 'All agent access is suspended for this organization (kill switch).', [
      'A security admin can lift the kill switch.',
    ]);
  if (ctx.agent.disabled)
    return pre('AGENT_DISABLED', `The agent "${ctx.agent.name}" is disabled.`, ['A security admin can re-enable it.']);
  // Not entitled at all comes first: otherwise "not published" and "unreachable" would tell a hijacked agent which
  // apps exist without counting toward its suspension (those two aren't the agent's fault).
  const mayReach = policies.some(
    (p) =>
      p.enabled && p.mode === 'enforce' && p.effect === 'allow' && agentSubject(p, ctx.agent.id) && agentTarget(p, ctx),
  );
  if (!mayReach) {
    const critical =
      ctx.application.sensitivity === 'critical' &&
      policies.some(
        (p) =>
          p.enabled &&
          p.mode === 'enforce' &&
          p.effect === 'allow' &&
          agentSubject(p, ctx.agent.id) &&
          (p.targets.all || p.targets.sensitivities?.includes('critical')),
      );
    return critical
      ? pre(
          'SENSITIVITY_GUARDRAIL',
          `${ctx.application.name} is critical: agents need a policy that names it explicitly.`,
          ['Ask a security admin for an agent policy that targets this application by name.'],
        )
      : pre('NOT_ENTITLED', `No policy allows the agent "${ctx.agent.name}" to access ${ctx.application.name}.`, [
          'Ask a security admin to create an agent policy.',
        ]);
  }
  if (!ctx.application.published) return pre('APP_NOT_PUBLISHED', `${ctx.application.name} is not published.`);
  if (!ctx.application.connectorHealthy)
    return pre('CONNECTOR_UNAVAILABLE', `${ctx.application.name} is unreachable right now (no healthy connector).`);
  const d = ctx.delegation;
  if (d) {
    if (!d.userActive)
      return pre('DELEGATOR_INACTIVE', `${d.userEmail} is no longer active, so their delegation is void.`);
    // The person's waiting period after a reset applies to agents acting for them too.
    if (
      (ctx.application.sensitivity === 'high' || ctx.application.sensitivity === 'critical') &&
      d.recoveryUntil &&
      new Date(d.recoveryUntil) > now
    ) {
      return pre(
        'RECENT_RECOVERY',
        `${d.userEmail}'s sign-in was reset recently, so agents acting for them can't open ${ctx.application.name} until ${new Date(d.recoveryUntil).toISOString().slice(0, 16).replace('T', ' ')} UTC.`,
      );
    }
    if (!d.applications.includes(ctx.application.id))
      return pre('DELEGATION_SCOPE', `${d.userEmail} did not delegate access to ${ctx.application.name}.`, [
        `Ask ${d.userEmail} to include it in the delegation.`,
      ]);
    if (!d.actions.includes(ctx.action))
      return pre('DELEGATION_SCOPE', `${d.userEmail} did not delegate "${ctx.action}" access.`);
    if (!d.userEntitled)
      return pre(
        'DELEGATOR_NOT_ENTITLED',
        `${d.userEmail} is not entitled to ${ctx.application.name} themselves, so they cannot delegate it.`,
      );
  }

  const relevant = policies.filter((p) => p.enabled && p.mode === 'enforce' && agentSubject(p, ctx.agent.id));
  const trace: PolicyTrace[] = [];
  let firstAllow: { p: Policy; failed: ConditionResult[] } | null = null;
  let allow: Policy | null = null;
  for (const p of [...relevant].sort(byPriority)) {
    const targetMatched = agentTarget(p, ctx) && actionOk(p, ctx);
    const conds = targetMatched ? conditions(p, ctx, now) : [];
    const satisfied = targetMatched && conds.every((c) => c.passed);
    trace.push({
      policyId: p.id,
      policyName: p.name,
      mode: p.mode,
      effect: p.effect,
      subjectMatched: true,
      targetMatched,
      conditions: conds,
      satisfied,
    });
    if (p.effect === 'deny' && targetMatched) {
      // Same meaning as for people: "deny, unless all requirements are met". API rules are the deny's
      // SCOPE (which calls it covers); source ranges, time window and delegation are requirements.
      const scope = conds.filter((c) => c.condition === 'apiRules');
      const reqs = conds.filter((c) => c.condition !== 'apiRules');
      if (scope.every((c) => c.passed) && (reqs.length === 0 || reqs.some((c) => !c.passed))) {
        const why = reqs.find((c) => !c.passed);
        return decision(
          'DENY',
          'EXPLICIT_DENY',
          [`Blocked by policy "${p.name}".`, ...(why ? [why.message] : [])],
          why?.remediation ? [why.remediation] : [],
          trace,
          p,
          start,
          now,
        );
      }
    }
    if (p.effect === 'allow' && targetMatched) {
      if (satisfied && !allow) allow = p;
      else if (!satisfied && !firstAllow) firstAllow = { p, failed: conds.filter((c) => !c.passed) };
    }
  }
  if (allow) {
    const ro = !!allow.obligations?.readOnly;
    if (ro && ctx.action === 'write')
      return decision(
        'DENY',
        'API_NOT_ALLOWED',
        [`Policy "${allow.name}" grants read-only access.`],
        [],
        trace,
        allow,
        start,
        now,
      );
    if (ro && ctx.application.type && ctx.application.type !== 'web')
      return decision(
        'DENY',
        'API_NOT_ALLOWED',
        [`Policy "${allow.name}" grants read-only access, which cannot be enforced on a raw TCP connection.`],
        [],
        trace,
        allow,
        start,
        now,
      );
    // Someone has to be asked, and has to be able to see what they are asked about.
    const asks = allow.obligations?.approval === 'writes' || !!d?.ask;
    if (asks && !d && ctx.action !== 'read')
      return decision(
        'DENY',
        'DELEGATION_REQUIRED',
        [`Policy "${allow.name}" wants a person to approve every change, so the agent has to act for one.`],
        ['Have a user delegate access to this agent from their portal.'],
        trace,
        allow,
        start,
        now,
      );
    if (asks && ctx.application.type && ctx.application.type !== 'web')
      return decision(
        'DENY',
        'API_NOT_ALLOWED',
        ['Every change has to be approved by a person, which is not possible on a raw TCP connection.'],
        [],
        trace,
        allow,
        start,
        now,
      );
    const who = d ? ` on behalf of ${d.userEmail}` : '';
    return decision(
      ro ? 'ALLOW_READ_ONLY' : 'ALLOW',
      'ALLOWED',
      [`Allowed by policy "${allow.name}"${who}.`],
      [],
      trace,
      allow,
      start,
      now,
    );
  }
  if (firstAllow) {
    const f = firstAllow.failed[0]!;
    return decision(
      'DENY',
      f.code,
      firstAllow.failed.map((x) => x.message),
      firstAllow.failed.map((x) => x.remediation).filter((x): x is string => !!x),
      trace,
      null,
      start,
      now,
    );
  }
  const critical =
    ctx.application.sensitivity === 'critical' &&
    relevant.some((p) => p.effect === 'allow' && (p.targets.all || p.targets.sensitivities?.includes('critical')));
  return critical
    ? decision(
        'DENY',
        'SENSITIVITY_GUARDRAIL',
        [`${ctx.application.name} is critical: agents need a policy that names it explicitly.`],
        ['Ask a security admin for an agent policy that targets this application by name.'],
        trace,
        null,
        start,
        now,
      )
    : decision(
        'DENY',
        'NOT_ENTITLED',
        [`No policy allows the agent "${ctx.agent.name}" to access ${ctx.application.name}.`],
        ['Ask a security admin to create an agent policy.'],
        trace,
        null,
        start,
        now,
      );
}

/** HTTP method → policy action for agents: only GET/HEAD/OPTIONS are reads; everything else (incl. WebDAV) is a write. */
export const agentAction = (method: string): AccessAction =>
  AGENT_READ_METHODS.has(method.toUpperCase()) ? 'read' : 'write';
