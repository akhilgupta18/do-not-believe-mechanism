import { evaluate, explain, type AccessAction, type Decision, type Policy } from '@dnb/policy';
import type { AuthStrength } from '@dnb/shared';
import type { Db } from '../db/index.ts';
import type { AuditLog } from '../lib/audit.ts';
import type { Metrics } from '../lib/metrics.ts';
import { buildAccessContext, loadPolicies, type AppFacts, type DeviceRow, type UserFacts } from './context.ts';
import { getSettings } from './tenant.ts';

export interface DecideInput {
  tenantId: string;
  user: UserFacts;
  app: AppFacts;
  device: DeviceRow | null | undefined;
  authStrength: AuthStrength;
  sessionStartedAt: string;
  ip: string;
  country?: string;
  action?: AccessAction;
  requestId?: string;
  /** The session was opened with a break-glass account (reaches only apps in emergency mode). */
  breakGlass?: boolean;
  /** Simulation inputs never write sessions; they are audited as policy.simulated by the caller. */
  policies?: Policy[];
  riskOverride?: number;
  now?: Date;
}

export interface DecideResult {
  decision: Decision;
  riskScore: number;
}

export class AccessService {
  private db: Db;
  private audit: AuditLog;
  private metrics: Metrics;
  constructor(db: Db, audit: AuditLog, metrics: Metrics) {
    this.db = db;
    this.audit = audit;
    this.metrics = metrics;
  }

  async evaluateOnly(i: DecideInput): Promise<DecideResult> {
    const settings = await getSettings(this.db, i.tenantId);
    const { ctx, risk } = await buildAccessContext(this.db, { ...i, riskOverride: i.riskOverride });
    const policies = i.policies ?? (await loadPolicies(this.db, i.tenantId));
    const decision = evaluate(policies, ctx, {
      guardrails: settings.enforceGuardrails ? settings.guardrails : {},
      now: i.now,
    });
    this.metrics.policyEvalSeconds.observe(decision.durationMs / 1000);
    return { decision, riskScore: risk.score };
  }

  /** Enforcement path: evaluate, emit metrics and an audit event for every decision. */
  async decide(i: DecideInput): Promise<DecideResult> {
    const r = await this.evaluateOnly(i);
    const d = r.decision;
    const granted = d.outcome === 'ALLOW' || d.outcome === 'ALLOW_READ_ONLY' || d.outcome === 'BROWSER_ISOLATION';
    this.metrics.accessRequests.inc({ outcome: d.outcome, sensitivity: i.app.sensitivity });
    if (!granted) this.metrics.accessDenies.inc({ code: d.code });
    if (granted && d.emergency) this.metrics.emergencyAccess.inc({ via: d.emergency });
    await this.audit.record({
      tenantId: i.tenantId,
      actor: { type: 'user', id: i.user.id, label: i.user.email },
      action: granted
        ? 'access.allowed'
        : d.outcome === 'REQUIRE_MFA' || d.outcome === 'REQUIRE_STEP_UP'
          ? 'access.challenge'
          : 'access.denied',
      target: { type: 'application', id: i.app.id, label: i.app.name },
      result: granted ? 'success' : 'denied',
      sourceIp: i.ip,
      deviceId: i.device?.id ?? null,
      requestId: i.requestId,
      reason: explain(d),
      details: {
        outcome: d.outcome,
        code: d.code,
        policyId: d.matchedPolicyId,
        action: i.action ?? 'connect',
        monitor: d.monitor,
        durationMs: d.durationMs,
        obligations: d.obligations,
        ...(d.emergency ? { emergency: d.emergency } : {}),
        ...(i.breakGlass ? { breakGlass: true } : {}),
      },
      riskContext: {
        riskScore: r.riskScore,
        authStrength: i.authStrength,
        devicePosture: i.device?.posture_status ?? 'unregistered',
        country: i.country ?? null,
        sensitivity: i.app.sensitivity,
      },
    });
    for (const m of d.monitor) {
      if (m.wouldDecide !== d.outcome) {
        await this.audit.record({
          tenantId: i.tenantId,
          actor: { type: 'system', label: 'policy-engine' },
          action: 'policy.monitor_mismatch',
          target: { type: 'policy', id: m.policyId, label: m.policyName },
          result: 'info',
          requestId: i.requestId,
          reason: `Monitor-mode policy would have decided ${m.wouldDecide} (enforced: ${d.outcome}) for ${i.user.email} → ${i.app.name}`,
        });
      }
    }
    return r;
  }
}

/** Why an open connection closes now that its access session is over. An administrator who ends it says so; the rest is not told. */
export async function endedWhy(db: Pick<Db, 'one'>, sessionId: string): Promise<string> {
  const s = await db.one<{ termination_reason: string | null }>(
    `SELECT termination_reason FROM access_sessions WHERE id = $1`,
    [sessionId],
  );
  return s?.termination_reason === BY_ADMIN ? `access session ${BY_ADMIN}` : 'access session ended';
}
export const BY_ADMIN = 'ended by an administrator';

export const isGranted = (d: Decision) =>
  d.outcome === 'ALLOW' || d.outcome === 'ALLOW_READ_ONLY' || d.outcome === 'BROWSER_ISOLATION';
