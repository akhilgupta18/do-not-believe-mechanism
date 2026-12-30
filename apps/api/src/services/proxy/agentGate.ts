/** AI agents at the door of an app: their token and its proof, their policy, and the person who approves. */
import {
  agentCredential,
  AGENT_TOKEN_PREFIX,
  type AgentPrincipal,
  proofProblem,
  LOGGED_REFUSALS_PER_MINUTE,
  resolveAgentToken,
  decideAgent,
  recordAgentMonitor,
} from '../agents.ts';
import { type McpRules, type RpcMessage, canonicalAgentPath, agentAction, decideMcp } from '@dnb/policy';
import { type Shown, askPerson } from '../agentApprovals.ts';
import type { AppDeps } from '../../app.ts';
import { type AppFacts, loadUserFacts } from '../context.ts';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { aliasFromHost, appOrigin } from '../../config.ts';
import { AppError } from '../../lib/errors.ts';
import { scopeToTenant } from '../../db/scope.ts';
import { DPOP_ALGS } from '../../lib/dpop.ts';
import { overridesMethod, METHOD_OVERRIDE_REFUSED } from './body.ts';
import { redactQuery } from './rules.ts';
import { passesToApp } from './signIn.ts';
import { isGranted } from '../access.ts';
import { shapeOf } from '../agentHabits.ts';

/** Who a proxied request runs as (person or agent), for identity headers and the signature. */
export interface Identity {
  principalType: 'user' | 'agent';
  userId: string;
  email: string;
  displayName: string;
  groupIds: string;
  groupNames: string;
  authStrength: string;
  access: string;
  sessionId: string;
  agentId: string;
  agentName: string;
  isolated: boolean;
  forwardAuthorization: boolean;
  usedProof?: boolean;
}

export type AgentCredential = NonNullable<ReturnType<typeof agentCredential>>;

/** Authenticate + authorize one agent request (per request: method and raw path are policy inputs). */
/** On an MCP server: the tool rules of the policy that allowed the agent in, and what the gateway may ask or record. */
export interface McpGate {
  rules: McpRules;
  /** May this agent (and the person it acts for) write? Tools that aren't read-only need it. */
  mayWrite: () => Promise<boolean>;
  /** After waiting for a person: does all of it still hold for this message? Otherwise why not. */
  stillAllowed: (m: RpcMessage) => Promise<string | null>;
  /** Refused: logged (bounded), counted towards suspension; true if the agent is suspended now. */
  refused: (code: string, message: string, details: Record<string, unknown>) => Promise<boolean>;
  called: (details: Record<string, unknown>) => Promise<void>;
}

/** The person has to be asked before a change: asks, waits, checks everything again. `null`: go ahead. */
export type AskFirst = (
  shown: Shown,
  approved: (id: string) => Promise<void>,
  /** What has to be asked again after the wait, beside the access itself. */
  still: () => Promise<string | null>,
  /** No longer an open request of this agent: a suspension it causes must not cut off its own answer. */ over: () => void,
) => Promise<{ code: string; message: string; id?: string } | null>;

/** An app with its secret for signed headers, as the proxy keeps it. */
export type WebApp = AppFacts & { signing_secret_enc: string | null; tenant_id: string };

export function agentGates(d: AppDeps, loadApp: (alias: string) => Promise<WebApp | undefined>) {
  const { db, audit, config } = d;

  const secure = config.publicUrl.startsWith('https://');

  const agentSeen = new Map<string, number>();

  const agentCredentialOf = (req: FastifyRequest): AgentCredential | undefined => {
    const own = agentCredential(req.headers.authorization);
    return (
      agentCredential(req.headers['proxy-authorization']) ??
      (own?.token.startsWith(AGENT_TOKEN_PREFIX) ? own : undefined)
    );
  };

  /** A token bound to a key, sent without a valid proof: most likely a copy. Said and logged, not counted against the agent. */
  const agentProofProblem = async (
    req: FastifyRequest,
    p: AgentPrincipal,
    c: AgentCredential,
    path: string,
  ): Promise<string | null> => {
    // The app's public address, and the one this request names: a proxy in front may leave out the port.
    const alias = aliasFromHost(config, req.headers.host);
    const problem = await proofProblem(db, p, {
      ...c,
      proof: req.headers.dpop,
      method: req.method,
      budget: (charge) => d.tenantLimiter.check(p.tenantId, 'agent', charge),
      urls: [
        `${secure ? 'https' : 'http'}://${req.headers.host ?? ''}${path}`,
        ...(alias ? [`${appOrigin(config, alias)}${path}`] : []),
      ],
    });
    // Counted apart from the agent's own refusals ("ad:"): a flood with a copied token must not push those out of the log.
    if (problem && d.limiter.take(`adp:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE)) {
      await audit.record({
        tenantId: p.tenantId,
        actor: { type: 'agent', id: p.agentId, label: p.agentName },
        sourceIp: req.clientIp,
        requestId: req.id,
        action: 'agent.request',
        result: 'denied',
        reason: problem,
        details: { method: req.method, code: 'DPOP_PROOF' },
      });
    }
    return problem;
  };

  /** An agent looking around (names that don't exist, odd paths) counts towards its suspension like a refusal. */
  const strayAgent = async (req: FastifyRequest, p: AgentPrincipal, code: string, reason: string) => {
    if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE)) {
      await audit.record({
        tenantId: p.tenantId,
        actor: { type: 'agent', id: p.agentId, label: p.agentName },
        sourceIp: req.clientIp,
        requestId: req.id,
        action: 'agent.request',
        result: 'denied',
        reason,
        details: { method: req.method, code },
      });
    }
    await d.agentGuard.denied(p, code);
  };

  const agentGate = async (
    req: FastifyRequest,
    reply: FastifyReply,
    ap: AppFacts & { tenant_id: string },
    cred: AgentCredential,
    path: string,
  ): Promise<
    | { idn: Identity; recheck: () => Promise<string | null>; mcp?: McpGate; askFirst?: AskFirst }
    | { reply: FastifyReply }
  > => {
    const { token } = cred;
    const p = await resolveAgentToken(db, token);
    const overBudget = (e: unknown) =>
      e instanceof AppError && e.code === 'RATE_LIMITED'
        ? reply.status(429).send({ error: { code: 'RATE_LIMITED', message: e.message, requestId: req.id } })
        : undefined;
    if (p) {
      scopeToTenant(p.tenantId);
      let problem: string | null;
      try {
        problem = await agentProofProblem(req, p, cred, path);
      } catch (e) {
        const over = overBudget(e);
        if (over) return { reply: over };
        throw e;
      }
      if (problem)
        return {
          reply: reply
            .status(401)
            .header('www-authenticate', `DPoP error="invalid_dpop_proof", algs="${DPOP_ALGS.join(' ')}"`)
            .send({
              error: {
                code: 'UNAUTHENTICATED',
                message: problem,
                details: { reason: 'DPOP_PROOF' },
                requestId: req.id,
              },
            }),
        };
    }
    if (!p || p.tenantId !== ap.tenant_id) {
      if (p) {
        await strayAgent(req, p, 'UNKNOWN_APP', "This application is not part of the agent's organization.");
      }
      req.refusal = { code: 'UNAUTHENTICATED', about: { kind: 'agent token' } };
      return {
        reply: reply
          .status(401)
          .header('www-authenticate', 'Bearer realm="dnb-agent", error="invalid_token"')
          .send({
            error: { code: 'UNAUTHENTICATED', message: 'Invalid, expired or revoked agent token.', requestId: req.id },
          }),
      };
    }
    scopeToTenant(p.tenantId);
    // Agents are programs: an ambiguous path (encoded separators, dot segments, `//`) is never needed
    // and could be interpreted differently by the app than by the policy. Refuse it outright.
    if (canonicalAgentPath(path) === null) {
      await strayAgent(req, p, 'AMBIGUOUS_REQUEST', 'Ambiguous request path.');
      return {
        reply: reply.status(400).send({
          error: {
            code: 'VALIDATION_FAILED',
            message:
              'Ambiguous request path (encoded separators, dot segments or empty segments) is not allowed for agents.',
            requestId: req.id,
          },
        }),
      };
    }
    // Policies name HTTP methods. An app that honours an override would run another one than was decided on.
    if (overridesMethod(req.headers, path)) {
      await strayAgent(req, p, 'AMBIGUOUS_REQUEST', 'Method override.');
      return {
        reply: reply
          .status(400)
          .send({ error: { code: 'VALIDATION_FAILED', message: METHOD_OVERRIDE_REFUSED, requestId: req.id } }),
      };
    }
    if (!p.jkt)
      try {
        await d.tenantLimiter.check(p.tenantId, 'agent');
      } catch (e) {
        const over = overBudget(e);
        if (over) return { reply: over };
        throw e;
      } // with a proof: taken there
    // An MCP server takes every message as a POST: whether it writes depends on the tool, decided by the gateway below.
    const action = ap.mcp ? 'read' : agentAction(req.method);
    const decision = await decideAgent(d, p, ap, action, req.clientIp, { method: req.method, path });
    const base = {
      tenantId: p.tenantId,
      actor: { type: 'agent' as const, id: p.agentId, label: p.agentName },
      sourceIp: req.clientIp,
      requestId: req.id,
      target: { type: 'application', id: ap.id, label: ap.name },
    };
    const details = {
      method: req.method,
      path: redactQuery(path).slice(0, 500),
      policy: decision.matchedPolicyId,
      ...(p.delegation ? { onBehalfOf: p.delegation.userEmail, delegationId: p.delegation.id } : {}),
    };
    const deny = async (status: number, code: string, message: string) => {
      if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE))
        await audit.record({
          ...base,
          action: 'agent.request',
          result: 'denied',
          reason: message,
          details: { ...details, code },
        });
      const suspended = await d.agentGuard.denied(p, code);
      return {
        reply: reply.status(status).send({
          error: {
            code: status === 429 ? 'RATE_LIMITED' : status === 503 ? 'CONNECTOR_UNAVAILABLE' : 'ACCESS_DENIED',
            message,
            details: { reason: code, ...(suspended ? { agentSuspended: true } : {}) },
            requestId: req.id,
          },
        }),
      };
    };
    await recordAgentMonitor(d, p, ap, decision, req.id);
    if (!isGranted(decision))
      return deny(decision.code === 'CONNECTOR_UNAVAILABLE' ? 503 : 403, decision.code, decision.reasons.join(' '));
    if (!d.agentGuard.take(p.agentId, decision.obligations.requestsPerMinute ?? config.agentRatePerMinute))
      return deny(429, 'RATE_LIMITED', 'This agent exceeded its request budget. Slow down.');
    // Learned is what goes on to the app: not what a person refuses.
    const learn = () =>
      d.agentHabits.note(p, ap, ap.mcp ? 'MCP' : `${req.method} ${shapeOf(path)}`, !ap.mcp && action === 'write');
    // A change the person still has to approve is logged when they have (with the approval), not before.
    const asks =
      !!p.delegation &&
      (p.delegation.ask || decision.obligations.approval === 'writes') &&
      (action === 'write' || !!ap.mcp);
    if (!asks || ap.mcp || action !== 'write') learn();
    if (!(asks && action === 'write') && ((decision.obligations.logRequests ?? 'all') === 'all' || action === 'write'))
      await audit.record({ ...base, action: 'agent.request', result: 'success', details });
    if (Date.now() - (agentSeen.get(p.agentId) ?? 0) > 60_000) {
      agentSeen.set(p.agentId, Date.now());
      void db.query(`UPDATE agents SET last_used_at = now() WHERE id = $1`, [p.agentId]).catch(() => undefined);
    }
    const facts = p.delegation ? await loadUserFacts(db, p.tenantId, p.delegation.userId) : undefined;
    const isolated = (x: typeof decision) => x.outcome === 'BROWSER_ISOLATION' || !!x.obligations.browserIsolation;
    const decideNow = async (act: typeof action) => {
      const q = await resolveAgentToken(db, token);
      return (
        q &&
        decideAgent(
          d,
          q,
          (await loadApp(ap.public_alias.toLowerCase())) ?? { ...ap, status: 'decommissioned' },
          act,
          req.clientIp,
          { method: req.method, path },
        )
      );
    };
    const recheck = async () => {
      const now = await decideNow(action);
      if (!now) return 'agent token revoked or expired';
      if (isolated(now) && !isolated(decision)) return 'access is limited to the isolated mode now, without downloads';
      return isGranted(now) || now.code === 'CONNECTOR_UNAVAILABLE' ? null : (now.reasons.at(-1) ?? 'policy'); // an outage says nothing about its access
    };
    const mcp: McpGate | undefined = ap.mcp
      ? {
          // No tool rules in the policy that let the agent in: no tools (deny by default).
          rules: decision.obligations.mcp ?? { tools: [] },
          // Write access must come from the policy whose tool rules apply: another policy's says nothing about these tools.
          mayWrite: async () => {
            const w = await decideAgent(d, p, ap, 'write', req.clientIp, { method: req.method, path });
            return isGranted(w) && w.matchedPolicyId === decision.matchedPolicyId;
          },
          stillAllowed: async (m) => {
            const now = await decideNow('read');
            if (!now || !isGranted(now)) return 'policy';
            const tool = decideMcp(now.obligations.mcp ?? { tools: [] }, m);
            if (tool.kind !== 'call') return 'policy';
            if (!tool.check.ok) return tool.check.reason;
            if (tool.check.readOnly) return null;
            const write = await decideNow('write');
            return write && isGranted(write) && write.matchedPolicyId === now.matchedPolicyId
              ? null
              : 'this agent (or the person it acts for) may only read now';
          },
          refused: async (code, message, extra) => {
            if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE))
              await audit.record({
                ...base,
                action: 'agent.mcp_tool_call',
                result: 'denied',
                reason: message,
                details: { ...details, ...extra, code },
              });
            // Ordinary clients ask every server for its lists when they connect: refused, but no sign of misuse.
            if (
              code === 'MCP_METHOD_DENIED' &&
              /^(resources|resources\/templates|prompts)\/list$/.test(String(extra.mcpMethod))
            )
              return false;
            return d.agentGuard.denied(p, code);
          },
          called: async (extra) => {
            d.agentHabits.note(p, ap, `tool ${String(extra.tool ?? '').toLowerCase()}`, !extra.readOnly, false);
            await audit.record({
              ...base,
              action: 'agent.mcp_tool_call',
              result: 'success',
              details: { ...details, ...extra },
            });
          },
        }
      : undefined;
    const refused = async (code: string, message: string, id?: string) => {
      if (d.limiter.take(`ad:${p.agentId}`, LOGGED_REFUSALS_PER_MINUTE))
        await audit.record({
          ...base,
          action: 'agent.request',
          result: 'denied',
          reason: message,
          details: { ...details, code, ...(id ? { approvalId: id } : {}) },
        });
      await d.agentGuard.denied(p, code);
      return { code, message, id };
    };
    const askFirst: AskFirst | undefined = asks
      ? async (shown, approved, still, over) => {
          const refusal = async (...r: Parameters<typeof refused>) => {
            over();
            return refused(...r);
          };
          if (!shown.ok) return refusal('APPROVAL_IMPOSSIBLE', shown.reason);
          const v = await askPerson(d, p, ap, shown, {
            sourceIp: req.clientIp,
            requestId: req.id,
            gone: () => reply.raw.destroyed,
          });
          if (v.kind === 'refuse')
            return v.code === 'APPROVAL_PENDING'
              ? { code: v.code, message: v.message, id: v.id }
              : refusal(v.code, v.message, v.id);
          // Minutes may have passed: is all of it still allowed?
          const why = (await recheck()) ?? (await still());
          if (why !== null) return refusal('APPROVAL_TOO_LATE', `Approved, but no longer allowed: ${why}`, v.id);
          await approved(v.id);
          return null;
        }
      : undefined;
    return {
      recheck,
      mcp,
      askFirst:
        askFirst &&
        (ap.mcp
          ? askFirst
          : (shown, _approved, still, over) =>
              askFirst(
                shown,
                async (approvalId) => {
                  learn();
                  await audit.record({
                    ...base,
                    action: 'agent.request',
                    result: 'success',
                    details: { ...details, approvalId },
                  });
                },
                still,
                over,
              )),
      idn: {
        principalType: 'agent',
        userId: p.delegation?.userId ?? '',
        email: p.delegation?.userEmail ?? '',
        displayName: p.delegation?.userName ?? '',
        groupIds: (facts?.groups ?? []).join(','),
        groupNames: Object.values(facts?.groupNames ?? {})
          .map(encodeURIComponent)
          .join(','),
        // An agent policy, or the person it acts for, may ask for isolation: no downloads for the agent either.
        authStrength: 'agent',
        access: decision.outcome,
        sessionId: p.tokenId,
        agentId: p.agentId,
        agentName: p.agentName,
        isolated: isolated(decision),
        // The app's own credential, if ours came in the other header; never a token of DNB, whichever header it is in.
        forwardAuthorization:
          !!agentCredential(req.headers['proxy-authorization']) && passesToApp(req.headers.authorization),
        usedProof: !!p.jkt,
      },
    };
  };

  return { agentCredentialOf, agentProofProblem, strayAgent, agentGate };
}
