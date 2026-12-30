import type { McpRules } from './mcp.ts';
import type { AuthStrength, PostureStatus, Sensitivity } from '@dnb/shared';

export type PolicyEffect = 'allow' | 'deny';
export type PolicyMode = 'enforce' | 'monitor';
export type AccessAction = 'connect' | 'read' | 'write' | 'admin';

/** Minimum device trust a policy requires. Ordered from weakest to strongest. */
export type DeviceRequirement = 'any' | 'registered' | 'healthy_or_warning' | 'healthy';

export interface PolicySubjects {
  everyone?: boolean;
  users?: string[]; // user ids
  groups?: string[]; // group ids
  roles?: string[]; // role keys
  /** Non-human principals (service accounts, AI agents). People-subjects never match agents and vice versa. */
  agents?: string[]; // agent ids
  allAgents?: boolean;
}

export interface PolicyTargets {
  all?: boolean;
  applications?: string[]; // app ids
  sensitivities?: Sensitivity[];
}

export interface PolicyConditions {
  /** Minimum authentication strength (password < mfa < phishing_resistant). */
  minAuthStrength?: AuthStrength;
  device?: DeviceRequirement;
  requireManagedDevice?: boolean;
  allowedCountries?: string[]; // ISO-3166 alpha-2
  blockedCountries?: string[];
  /** Days 0-6 (Sun-Sat) and hours [start, end) evaluated in `timezone`. */
  timeWindow?: { days: number[]; startHour: number; endHour: number; timezone: string };
  maxRiskScore?: number; // 0-100
  maxSessionAgeMinutes?: number;
  /** For low-risk apps: unmanaged devices get browser-isolated access instead of deny. */
  allowUnmanagedViaIsolation?: boolean;
  // ---- Agent-only conditions (ignored for people) ----
  /** Per-API rules: allowed HTTP methods and path prefixes (raw request path, case-sensitive). */
  apiRules?: { methods?: string[]; pathPrefixes?: string[] };
  /** Agent requests must come from these CIDR ranges. */
  sourceIpRanges?: string[];
  /** Only with a user's delegation ("act on behalf of"), never on the agent's own authority. */
  delegatedOnly?: boolean;
}

export interface PolicyObligations {
  readOnly?: boolean;
  browserIsolation?: boolean;
  /** Agents: per-agent request budget. */
  requestsPerMinute?: number;
  /** Agents: which requests go to the audit log (default: all). */
  logRequests?: 'all' | 'writes';
  /** Agents: the person they act for approves every change, one by one (services/agentApprovals.ts). */
  approval?: 'writes';
  /** Agents on an MCP server: the tools (and argument values) this policy allows; everything else is refused. */
  mcp?: McpRules;
}

export interface Policy {
  id: string;
  name: string;
  description?: string;
  enabled: boolean;
  mode: PolicyMode;
  effect: PolicyEffect;
  priority: number; // lower evaluates first: the first satisfied allow grants (with its obligations); deny always wins
  subjects: PolicySubjects;
  targets: PolicyTargets;
  actions?: AccessAction[]; // undefined = all actions
  conditions: PolicyConditions;
  obligations?: PolicyObligations;
  /** Temporary access (an approved access request): the policy ends at this time (ISO, UTC). */
  validUntil?: string;
  /** Made by approving an access request: it says who may open the app, not how. See `standingRules`. */
  grant?: boolean;
}

export interface AccessContext {
  user: {
    id: string;
    email: string;
    displayName?: string;
    groups: string[];
    groupNames?: Record<string, string>;
    roles: string[];
    disabled?: boolean;
    /** Sign-in factors were reset or recovered recently: high and critical apps stay closed until then (ISO time). */
    recoveryUntil?: string;
    /** Apps whose standing access was taken from this person (access review): only temporary grants count there. */
    removedApps?: string[];
    /** Someone of another company, until this time (ISO). `restricted`: only isolated sessions, but no device needed. */
    guest?: { until: string; restricted: boolean; confirmed: boolean };
  };
  authStrength: AuthStrength;
  sessionStartedAt: string;
  device: { id: string; registered: boolean; managed: boolean; posture: PostureStatus; failedChecks?: string[] } | null;
  network: { ip: string; country?: string };
  riskScore: number; // 0-100, higher is riskier
  /** `type`: 'web' or a raw-TCP type (ssh, database, kubernetes, tcp, generic). Read-only and isolation
   *  obligations can only be enforced on web apps; on raw TCP they fail closed. */
  application: {
    id: string;
    name: string;
    sensitivity: Sensitivity;
    published: boolean;
    connectorHealthy: boolean;
    type?: string;
    /** An MCP server: agents reach its tools through their tool rules. */
    mcp?: boolean;
    /** Emergency mode is on (an admin switched it on during an outage, time-limited): device posture and
     *  managed-device requirements are relaxed to "registered device", and break-glass sessions may connect. */
    emergencyMode?: boolean;
    /** …and when that ends (ISO). */ emergencyUntil?: string;
  };
  action: AccessAction;
  /** The person signed in with a sealed break-glass account. Such sessions reach only apps in emergency mode. */
  breakGlass?: boolean;
  now?: Date;
}

export type DecisionOutcome =
  | 'ALLOW'
  | 'ALLOW_READ_ONLY'
  | 'BROWSER_ISOLATION'
  | 'REQUIRE_MFA'
  | 'REQUIRE_STEP_UP'
  | 'REQUIRE_MANAGED_DEVICE'
  | 'DENY';

export type ReasonCode =
  | 'APP_NOT_PUBLISHED'
  | 'USER_DISABLED'
  | 'CONNECTOR_UNAVAILABLE'
  | 'NOT_ENTITLED'
  | 'EXPLICIT_DENY'
  | 'MFA_REQUIRED'
  | 'STEP_UP_REQUIRED'
  | 'DEVICE_NOT_REGISTERED'
  | 'DEVICE_UNMANAGED'
  | 'DEVICE_POSTURE_FAILED'
  | 'LOCATION_BLOCKED'
  | 'OUTSIDE_TIME_WINDOW'
  | 'RISK_TOO_HIGH'
  | 'SESSION_TOO_OLD'
  | 'SENSITIVITY_GUARDRAIL'
  | 'RECENT_RECOVERY'
  | 'ALLOWED'
  | 'AGENT_DISABLED'
  | 'AGENTS_SUSPENDED'
  | 'API_NOT_ALLOWED'
  | 'IP_NOT_ALLOWED'
  | 'DELEGATION_REQUIRED'
  | 'DELEGATION_SCOPE'
  | 'DELEGATOR_INACTIVE'
  | 'DELEGATOR_NOT_ENTITLED'
  | 'EMERGENCY_ONLY';

export interface ConditionResult {
  condition: string;
  passed: boolean;
  code: ReasonCode;
  /** Plain-language description safe to show the end user. */
  message: string;
  remediation?: string;
}

export interface PolicyTrace {
  policyId: string;
  policyName: string;
  mode: PolicyMode;
  effect: PolicyEffect;
  subjectMatched: boolean;
  targetMatched: boolean;
  conditions: ConditionResult[];
  satisfied: boolean;
}

export interface Decision {
  outcome: DecisionOutcome;
  /** Primary reason code — maps to API error codes and UI copy. */
  code: ReasonCode;
  matchedPolicyId: string | null;
  /** Plain-language explanation lines, ordered. */
  reasons: string[];
  remediation: string[];
  obligations: PolicyObligations;
  /** Full evaluation trace for admins/auditors (not shown to end users). */
  trace: PolicyTrace[];
  /** What monitor-mode policies would have decided (log-only). */
  monitor: { policyId: string; policyName: string; wouldDecide: DecisionOutcome }[];
  evaluatedAt: string;
  durationMs: number;
  /** The earliest end of a temporary grant that applied here (ISO time): the decision may not be reused after it. */
  until?: string;
  /** Granted under emergency mode: relaxed device requirements, or a break-glass session. */
  emergency?: 'relaxed_device' | 'break_glass';
}

/** Tenant guardrails applied on top of every allow policy, by app sensitivity. */
export interface SensitivityGuardrails {
  [k: string]:
    | {
        minAuthStrength?: AuthStrength;
        device?: DeviceRequirement;
        requireManagedDevice?: boolean;
        maxRiskScore?: number;
      }
    | undefined;
}

export const DEFAULT_GUARDRAILS: SensitivityGuardrails = {
  low: { maxRiskScore: 90 },
  medium: { device: 'registered', maxRiskScore: 80 },
  high: { minAuthStrength: 'mfa', device: 'healthy_or_warning', maxRiskScore: 70 },
  critical: { minAuthStrength: 'phishing_resistant', device: 'healthy', requireManagedDevice: true, maxRiskScore: 50 },
};
