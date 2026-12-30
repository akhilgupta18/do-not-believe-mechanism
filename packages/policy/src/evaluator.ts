import { AUTH_STRENGTH_RANK, type AuthStrength } from '@dnb/shared';
import {
  DEFAULT_GUARDRAILS,
  type AccessAction,
  type AccessContext,
  type ConditionResult,
  type Decision,
  type DecisionOutcome,
  type DeviceRequirement,
  type Policy,
  type PolicyConditions,
  type PolicyObligations,
  type PolicyTrace,
  type ReasonCode,
  type SensitivityGuardrails,
} from './types.ts';

/**
 * Policy Decision Point (PDP).
 *
 * Semantics (see docs/policy-model.md):
 *  1. Default deny. Access requires at least one matching, satisfied ALLOW policy.
 *  2. Platform pre-checks run first: disabled user, unpublished app. Connector health is checked
 *     after entitlement (non-entitled users get NOT_ENTITLED, never app availability).
 *  3. DENY policies are mandatory requirements: when a DENY policy matches the subject/app/action,
 *     access is denied unless every one of its conditions is met. A DENY policy with no
 *     conditions blocks unconditionally. Deny always overrides allow.
 *  4. ALLOW policies are merged with the tenant's sensitivity guardrails (stricter value wins),
 *     so an admin can never accidentally publish a critical app without MFA/healthy device.
 *  5. Monitor-mode policies never affect the outcome; their would-be decision is recorded.
 *  6. When access is not granted, the failures of the "closest" policy are translated into a
 *     remediable outcome (REQUIRE_MFA, REQUIRE_STEP_UP, REQUIRE_MANAGED_DEVICE) when that is the
 *     only thing missing, otherwise DENY. Every decision carries plain-language reasons.
 */

const DEVICE_RANK: Record<DeviceRequirement, number> = { any: 0, registered: 1, healthy_or_warning: 2, healthy: 3 };

const POSTURE_CHECK_REMEDIATION: Record<string, string> = {
  lost: 'This device was reported lost or stolen and can no longer be used. Register the device you are using now.',
  managed: "Enroll this device in your organization's device management (MDM).",
  disk_encryption: 'Enable disk encryption (FileVault / BitLocker), then re-run the device posture check.',
  edr: 'Start your endpoint protection (EDR) agent, then re-run the device posture check.',
  os_version: 'Update your operating system, then re-run the device posture check.',
  firewall: 'Turn on the operating system firewall.',
  checkin_fresh: 'Open the device agent and re-run the posture check.',
  known_os: 'Re-install the device agent so your operating system can be detected.',
  device_certificate: 'Open the device agent so it can renew its device certificate.',
  mdm_compliant: 'Open your company portal (MDM) app and resolve the compliance issues it lists.',
  security_updates: 'Install the waiting security updates, then re-run the device posture check.',
  restart: 'Restart your computer to finish installing updates.',
  screen_lock: 'Turn on the automatic screen lock.',
  local_admins: 'Ask IT to approve or remove the administrator accounts on your computer (see My device).',
  app_protection: 'Turn on the built-in application protection (AppArmor or SELinux on Linux). Contact IT for help.',
  secure_boot: "Turn on Secure Boot in the computer's firmware settings. Contact IT for help.",
  required_software: 'Install the required software that is missing (see My device).',
  forbidden_software: 'Uninstall the software your organization does not allow (see My device).',
  known_bad_files:
    "A file your organization lists as harmful is on this computer. Don't open it, and contact IT right away.",
  startup_entries:
    'Something new starts by itself on this computer. Ask IT to approve it, or tell them if it was not you (see My device).',
};
const POSTURE_CHECK_LABEL: Record<string, string> = {
  lost: 'reported lost or stolen',
  managed: 'device management',
  disk_encryption: 'disk encryption',
  edr: 'endpoint protection',
  os_version: 'minimum OS version',
  firewall: 'firewall',
  checkin_fresh: 'recent check-in',
  known_os: 'OS detection',
  device_certificate: 'device certificate',
  mdm_compliant: 'device management compliance',
  security_updates: 'security updates',
  restart: 'pending restart',
  screen_lock: 'screen lock',
  local_admins: 'administrator accounts',
  app_protection: 'application protection',
  secure_boot: 'Secure Boot',
  required_software: 'required software',
  forbidden_software: 'forbidden software',
  known_bad_files: 'harmful files',
  startup_entries: 'new startup entries',
};

export function mergeConditions(policy: PolicyConditions, guard: SensitivityGuardrails[string]): PolicyConditions {
  if (!guard) return policy;
  const out: PolicyConditions = { ...policy };
  if (guard.minAuthStrength) {
    const cur = policy.minAuthStrength ?? 'none';
    out.minAuthStrength =
      AUTH_STRENGTH_RANK[guard.minAuthStrength] > AUTH_STRENGTH_RANK[cur] ? guard.minAuthStrength : cur;
  }
  if (guard.device) {
    const cur = policy.device ?? 'any';
    out.device = DEVICE_RANK[guard.device] > DEVICE_RANK[cur] ? guard.device : cur;
  }
  if (guard.requireManagedDevice) out.requireManagedDevice = true;
  if (guard.maxRiskScore !== undefined) out.maxRiskScore = Math.min(policy.maxRiskScore ?? 100, guard.maxRiskScore);
  return out;
}

/**
 * Emergency mode: device posture and device management depend on outside systems (EDR, MDM, the device
 * agent's check-ins). When those are down an admin can switch an eligible app to emergency mode; device
 * requirements then drop to "a device registered with us". Sign-in strength, location, time and risk still apply.
 */
export function relaxDeviceConditions(c: PolicyConditions): PolicyConditions {
  const out: PolicyConditions = { ...c };
  if (out.device && DEVICE_RANK[out.device] > DEVICE_RANK.registered) out.device = 'registered';
  if (out.requireManagedDevice) {
    delete out.requireManagedDevice;
    out.device = out.device && out.device !== 'any' ? out.device : 'registered';
  }
  return out;
}

export function localTime(now: Date, timezone: string): { day: number; hour: number } {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      weekday: 'short',
      hour: 'numeric',
      hourCycle: 'h23',
    }).formatToParts(now);
    const wd = parts.find((p) => p.type === 'weekday')?.value ?? 'Sun';
    const hour = Number.parseInt(parts.find((p) => p.type === 'hour')?.value ?? '0', 10);
    return { day: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(wd), hour };
  } catch {
    // Unknown time zone: matches no window (fails closed), rather than silently using UTC (shifted hours).
    return { day: -1, hour: -1 };
  }
}

export interface ConditionEvalResult {
  results: ConditionResult[];
  isolation: boolean;
}

export function evaluateConditions(c: PolicyConditions, ctx: AccessContext, now: Date): ConditionEvalResult {
  const r: ConditionResult[] = [];
  let isolation = false;
  const dev = ctx.device;
  const isolationEligible = !!c.allowUnmanagedViaIsolation && ctx.application.sensitivity === 'low';

  if (c.minAuthStrength && c.minAuthStrength !== 'none') {
    const ok = AUTH_STRENGTH_RANK[ctx.authStrength] >= AUTH_STRENGTH_RANK[c.minAuthStrength];
    const needsMfa = c.minAuthStrength === 'mfa';
    r.push({
      condition: `auth_strength>=${c.minAuthStrength}`,
      passed: ok,
      code: ok ? 'ALLOWED' : needsMfa ? 'MFA_REQUIRED' : 'STEP_UP_REQUIRED',
      message: ok
        ? `Signed in with ${label(ctx.authStrength)}`
        : needsMfa
          ? 'This app requires multi-factor authentication (MFA).'
          : 'This app requires a phishing-resistant sign-in (security key or passkey).',
      remediation: ok
        ? undefined
        : needsMfa
          ? 'Complete the MFA prompt to continue.'
          : 'Sign in again using your security key or passkey.',
    });
  }

  const devReq = c.device ?? 'any';
  if (devReq !== 'any') {
    if (!dev || !dev.registered) {
      if (isolationEligible) {
        isolation = true;
        r.push({
          condition: `device>=${devReq}`,
          passed: true,
          code: 'ALLOWED',
          message: 'Unregistered device: access limited to an isolated browser session.',
        });
      } else
        r.push({
          condition: `device>=${devReq}`,
          passed: false,
          code: 'DEVICE_NOT_REGISTERED',
          message: 'Your device is not registered.',
          remediation: 'Register this device from the portal\'s "My device" page, then try again.',
        });
    } else {
      const ok =
        devReq === 'registered'
          ? true
          : devReq === 'healthy_or_warning'
            ? dev.posture === 'healthy' || dev.posture === 'warning'
            : dev.posture === 'healthy';
      if (!ok && isolationEligible) {
        isolation = true;
        r.push({
          condition: `device>=${devReq}`,
          passed: true,
          code: 'ALLOWED',
          message: 'Device posture is not healthy: access limited to an isolated browser session.',
        });
      } else {
        const failed = (dev.failedChecks ?? []).map((f) => POSTURE_CHECK_LABEL[f] ?? f);
        r.push({
          condition: `device>=${devReq}`,
          passed: ok,
          code: ok ? 'ALLOWED' : 'DEVICE_POSTURE_FAILED',
          message: ok
            ? `Device posture is ${dev.posture}`
            : failed.length
              ? `Your device posture is unhealthy (failed: ${failed.join(', ')}).`
              : `Your device posture is ${dev.posture}; this app requires a ${devReq === 'healthy' ? 'healthy' : 'compliant'} device.`,
          remediation: ok
            ? undefined
            : (dev.failedChecks ?? [])
                .map((f) => POSTURE_CHECK_REMEDIATION[f])
                .filter(Boolean)
                .join(' ') || 'Re-run the device posture check from the portal. Contact IT if the issue persists.',
        });
      }
    }
  }

  if (c.requireManagedDevice) {
    const ok = !!dev?.registered && dev.managed;
    if (!ok && isolationEligible) {
      isolation = true;
      r.push({
        condition: 'managed_device',
        passed: true,
        code: 'ALLOWED',
        message: 'Unmanaged device: access limited to an isolated browser session.',
      });
    } else
      r.push({
        condition: 'managed_device',
        passed: ok,
        code: ok ? 'ALLOWED' : !dev?.registered ? 'DEVICE_NOT_REGISTERED' : 'DEVICE_UNMANAGED',
        message: ok
          ? 'Using a managed device'
          : !dev?.registered
            ? 'Your device is not registered.'
            : 'This app requires a device managed by your organization.',
        remediation: ok
          ? undefined
          : !dev?.registered
            ? 'Register this device from the portal\'s "My device" page.'
            : 'Use a company-managed device, or enroll this device in device management (MDM).',
      });
  }

  const country = ctx.network.country?.toUpperCase();
  if (c.blockedCountries?.length) {
    // No location information (no geo header at the edge): a block list can't be checked. It is not applied, and
    // the decision says so (failing closed would refuse everyone); for a strict rule use allowed countries.
    const ok = !country || !c.blockedCountries.map((x) => x.toUpperCase()).includes(country);
    r.push({
      condition: 'location_not_blocked',
      passed: ok,
      code: ok ? 'ALLOWED' : 'LOCATION_BLOCKED',
      message: !country
        ? 'Location unknown: the blocked-countries rule could not be checked'
        : ok
          ? 'Location permitted'
          : 'Access from your current location is not permitted.',
      remediation: ok ? undefined : 'Contact your IT or security team if you are travelling for work.',
    });
  }
  if (c.allowedCountries?.length) {
    const ok = !!country && c.allowedCountries.map((x) => x.toUpperCase()).includes(country);
    r.push({
      condition: 'location_allowed',
      passed: ok,
      code: ok ? 'ALLOWED' : 'LOCATION_BLOCKED',
      message: ok ? `Location ${country} permitted` : 'This app is only available from approved locations.',
      remediation: ok ? undefined : 'Contact your IT or security team if you need access from this location.',
    });
  }

  if (c.timeWindow) {
    const { day, hour } = localTime(now, c.timeWindow.timezone);
    const ok = c.timeWindow.days.includes(day) && hour >= c.timeWindow.startHour && hour < c.timeWindow.endHour;
    r.push({
      condition: 'time_window',
      passed: ok,
      code: ok ? 'ALLOWED' : 'OUTSIDE_TIME_WINDOW',
      message: ok
        ? 'Within allowed hours'
        : day < 0
          ? `The policy's time zone "${c.timeWindow.timezone}" is unknown, so its hours can't be checked.`
          : `This app is only available ${c.timeWindow.startHour}:00–${c.timeWindow.endHour}:00 (${c.timeWindow.timezone}) on permitted days.`,
      remediation: ok ? undefined : 'Try again during the allowed hours, or ask the app owner for an exception.',
    });
  }

  if (c.maxRiskScore !== undefined) {
    const ok = ctx.riskScore <= c.maxRiskScore;
    r.push({
      condition: `risk<=${c.maxRiskScore}`,
      passed: ok,
      code: ok ? 'ALLOWED' : 'RISK_TOO_HIGH',
      message: ok
        ? `Risk score ${ctx.riskScore} is acceptable`
        : 'Unusual activity was detected on your account, so access is temporarily restricted.',
      remediation: ok ? undefined : 'Contact your security team to review recent activity on your account.',
    });
  }

  if (c.maxSessionAgeMinutes !== undefined) {
    const age = (now.getTime() - new Date(ctx.sessionStartedAt).getTime()) / 60000;
    const ok = age <= c.maxSessionAgeMinutes;
    r.push({
      condition: `session_age<=${c.maxSessionAgeMinutes}m`,
      passed: ok,
      code: ok ? 'ALLOWED' : 'SESSION_TOO_OLD',
      message: ok ? 'Session is recent' : 'Your sign-in is too old for this app.',
      remediation: ok ? undefined : 'Sign out and sign in again.',
    });
  }

  return { results: r, isolation };
}

function label(a: AuthStrength): string {
  return {
    none: 'no authentication',
    password: 'password only',
    mfa: 'multi-factor authentication',
    phishing_resistant: 'a phishing-resistant authenticator',
  }[a];
}

function subjectMatches(p: Policy, ctx: AccessContext): boolean {
  const s = p.subjects;
  // "Everyone" (and everyone's role) means the organization's own people: it blocks guests, but gives them nothing.
  if (ctx.user.guest && p.effect === 'allow')
    return !!s.users?.includes(ctx.user.id) || !!s.groups?.some((g) => ctx.user.groups.includes(g));
  if (s.everyone) return true;
  if (s.users?.includes(ctx.user.id)) return true;
  if (s.groups?.some((g) => ctx.user.groups.includes(g))) return true;
  if (s.roles?.some((r) => ctx.user.roles.includes(r))) return true;
  return false;
}

function targetMatches(p: Policy, ctx: AccessContext): boolean {
  const t = p.targets;
  if (t.all) return true;
  if (t.applications?.includes(ctx.application.id)) return true;
  if (t.sensitivities?.includes(ctx.application.sensitivity)) return true;
  return false;
}

export function actionMatches(p: Policy, ctx: Pick<AccessContext, 'action' | 'application'>): boolean {
  if (!p.actions?.length || p.actions.includes(ctx.action)) {
    // On SSH, a database or any other raw connection there is only "connect", and it can do everything. A grant that names
    // other actions but leaves out writing means "may look, not change": that can't be kept there, so it grants nothing.
    return !(
      rawConnect(ctx) &&
      p.effect === 'allow' &&
      p.actions?.length &&
      p.actions.some((a) => a !== 'connect') &&
      !p.actions.includes('write')
    );
  }
  // For the same reason a block on any action blocks the connection.
  return rawConnect(ctx) && p.effect === 'deny';
}
const rawConnect = (ctx: Pick<AccessContext, 'action' | 'application'>) =>
  ctx.action === 'connect' && !!ctx.application.type && ctx.application.type !== 'web';

const DENY_CODE_PRIORITY: ReasonCode[] = [
  'LOCATION_BLOCKED',
  'RISK_TOO_HIGH',
  'DEVICE_NOT_REGISTERED',
  'DEVICE_POSTURE_FAILED',
  'DEVICE_UNMANAGED',
  'OUTSIDE_TIME_WINDOW',
  'SESSION_TOO_OLD',
  'STEP_UP_REQUIRED',
  'MFA_REQUIRED',
];

/** The person can put it right alone, by signing in more strongly. */
const bySigningIn = (f: ConditionResult) => f.code === 'MFA_REQUIRED' || f.code === 'STEP_UP_REQUIRED';

/** Translate a set of failed conditions into the most helpful outcome. */
export function outcomeForFailures(failed: ConditionResult[]): { outcome: DecisionOutcome; code: ReasonCode } {
  const codes = new Set(failed.map((f) => f.code));
  const only = (...allowed: ReasonCode[]) => [...codes].every((c) => allowed.includes(c));
  if (codes.size === 0) return { outcome: 'DENY', code: 'NOT_ENTITLED' };
  if (only('MFA_REQUIRED')) return { outcome: 'REQUIRE_MFA', code: 'MFA_REQUIRED' };
  if (only('MFA_REQUIRED', 'STEP_UP_REQUIRED')) return { outcome: 'REQUIRE_STEP_UP', code: 'STEP_UP_REQUIRED' };
  if (only('DEVICE_UNMANAGED')) return { outcome: 'REQUIRE_MANAGED_DEVICE', code: 'DEVICE_UNMANAGED' };
  // Several problems: report the one the user cannot fix by simply re-authenticating.
  const primary = DENY_CODE_PRIORITY.find((c) => codes.has(c)) ?? failed[0]!.code;
  return { outcome: 'DENY', code: primary };
}

/** Evaluation order. Among satisfied allow policies the first one grants, so its obligations (read-only, isolation) apply. */
/** Policies without an end are always in force; a temporary grant until its end. */
export const inForce = (p: Policy, now: Date) => !p.validUntil || Date.parse(p.validUntil) > now.getTime();

export const byPriority = (a: Policy, b: Policy) => a.priority - b.priority || a.name.localeCompare(b.name);

/** A standing grant of access that an access review took from this person. */
const withdrawn = (p: Policy, ctx: Pick<AccessContext, 'user' | 'application'>) =>
  p.effect === 'allow' && !p.grant && !!ctx.user.removedApps?.includes(ctx.application.id);

/**
 * What temporary access has to meet: an approval says who may open an app, never that its requirements are off. These are
 * the app's standing rules for the same kind of access, as they are now; meeting one of them is enough, as for everybody
 * else. Rules that cover the person come first: nobody gets around their own rule by asking. A rule that only lets people
 * look doesn't set the bar for full access. Empty: no rule gives anyone the app, and the organization's guardrails remain.
 */
export function standingRules(policies: Policy[], ctx: AccessContext, readOnly: boolean): Policy[] {
  const raw = !!ctx.application.type && ctx.application.type !== 'web';
  const rules = policies.filter(
    (p) =>
      p.enabled &&
      p.mode === 'enforce' &&
      p.effect === 'allow' &&
      !p.validUntil &&
      !p.subjects.allAgents &&
      !p.subjects.agents?.length &&
      targetMatches(p, ctx),
  );
  const same = rules.filter(
    (p) =>
      readOnly ||
      (!p.obligations?.readOnly &&
        (!p.actions?.length || p.actions.includes('write') || (raw && p.actions.every((a) => a === 'connect')))),
  );
  const pool = same.length ? same : rules;
  const own = pool.filter((p) => subjectMatches(p, ctx));
  return (own.length ? own : pool).sort(byPriority);
}

export interface EvaluateOptions {
  guardrails?: SensitivityGuardrails;
  now?: Date;
}

const limited = (o: PolicyObligations | undefined, isolation: boolean): DecisionOutcome =>
  isolation || o?.browserIsolation ? 'BROWSER_ISOLATION' : o?.readOnly ? 'ALLOW_READ_ONLY' : 'ALLOW';
/** What an allow whose requirements are met comes to: the same when it is only tried out (monitor) as when it decides. */
function grantOutcome(o: PolicyObligations | undefined, isolation: boolean, ctx: AccessContext): DecisionOutcome {
  const outcome = limited(o, isolation);
  const raw = !!ctx.application.type && ctx.application.type !== 'web';
  return (o?.readOnly && (ctx.action === 'write' || ctx.action === 'admin')) || (raw && outcome !== 'ALLOW')
    ? 'DENY'
    : outcome;
}
/** Do these conditions ask for anything? Some values ask for nothing (`device: any`, an empty list): a block with only those always applies. */
export const asksAnything = (c: PolicyConditions): boolean =>
  Object.entries(c).some(
    ([k, v]) =>
      !(
        v === undefined ||
        v === null ||
        v === false ||
        (Array.isArray(v) && !v.length) ||
        (k === 'device' && v === 'any') ||
        (k === 'minAuthStrength' && v === 'none') ||
        k === 'allowUnmanagedViaIsolation'
      ),
  );

export function evaluate(policies: Policy[], ctx: AccessContext, opts: EvaluateOptions = {}): Decision {
  const t0 = performance.now();
  const now = opts.now ?? ctx.now ?? new Date();
  const guardrails = opts.guardrails ?? DEFAULT_GUARDRAILS;
  // The first moment when this answer ends by time alone, without anything being changed: whoever keeps it must not go past that.
  const ends = [
    ctx.user.guest?.until,
    ctx.application.emergencyMode ? ctx.application.emergencyUntil : undefined,
  ].filter((x): x is string => !!x && Date.parse(x) > now.getTime());
  let until: string | undefined = ends.sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const finish = (d: Omit<Decision, 'evaluatedAt' | 'durationMs'>): Decision => ({
    ...d,
    ...(until ? { until } : {}),
    evaluatedAt: now.toISOString(),
    durationMs: +(performance.now() - t0).toFixed(3),
  });
  const pre = (code: ReasonCode, msg: string, rem: string[]): Decision =>
    finish({
      outcome: 'DENY',
      code,
      matchedPolicyId: null,
      reasons: [msg],
      remediation: rem,
      obligations: {},
      trace: [],
      monitor: [],
    });

  // ---- 1. Platform pre-checks ---------------------------------------------------------------
  if (ctx.user.disabled) return pre('USER_DISABLED', 'Your account is disabled.', ['Contact your IT administrator.']);
  const { guest } = ctx.user;
  if (guest && !(Date.parse(guest.until) > now.getTime()))
    return pre('USER_DISABLED', 'Your guest access has ended.', ['Ask the person who invited you to extend it.']);
  if (guest && !guest.confirmed)
    return pre('USER_DISABLED', 'The person who vouches for you has not confirmed yet.', [
      'Ask the person who invited you.',
    ]);
  if (!ctx.application.published)
    return pre('APP_NOT_PUBLISHED', `${ctx.application.name} is not published yet.`, [
      'Ask the application owner to publish the app.',
    ]);
  const emergencyMode = !!ctx.application.emergencyMode;
  // A sealed emergency account is not a member of anything; it reaches exactly the apps an admin has put in
  // emergency mode (and nothing else, even under an "everyone" policy). Deny policies still apply to it.
  if (ctx.breakGlass && !emergencyMode)
    return pre(
      'EMERGENCY_ONLY',
      `Emergency accounts can only open apps in emergency mode, and ${ctx.application.name} is not.`,
      ['Turn on emergency mode for this app in the admin console (Applications), or sign in with your own account.'],
    );

  // ---- 2. Evaluate every enabled policy --------------------------------------------------------
  // A time-limited grant (an approved access request) counts until its end, to the second, whatever is cached.
  const ordered = policies.filter((p) => p.enabled && inForce(p, now) && !withdrawn(p, ctx)).sort(byPriority);
  const trace: PolicyTrace[] = [];
  const monitor: Decision['monitor'] = [];
  const allowHits: {
    p: Policy;
    failed: ConditionResult[];
    passed: ConditionResult[];
    isolation: boolean;
    needsRelaxation: boolean;
  }[] = [];
  // Emergency mode: did a deny policy pass only because its device conditions were relaxed?
  let denyRelaxed = false;
  // A deny requirement met only "through an isolated browser" limits the whole grant to one.
  let denyIsolation = false;
  const denyHits: { p: Policy; failed: ConditionResult[]; unconditional: boolean }[] = [];
  // A restricted guest has no device of ours, but only ever gets an isolated session (look only, no downloads): on apps of low and
  // medium sensitivity that stands in for the device. What a policy itself asks for still counts.
  const isolatedGuest = !!guest?.restricted;
  const full = guardrails[ctx.application.sensitivity];
  const guard =
    full && isolatedGuest && (ctx.application.sensitivity === 'low' || ctx.application.sensitivity === 'medium')
      ? { ...full, device: undefined, requireManagedDevice: undefined }
      : full;

  for (const p of ordered) {
    const subjectMatched = subjectMatches(p, ctx);
    const targetMatched = targetMatches(p, ctx) && actionMatches(p, ctx);
    if (!subjectMatched || !targetMatched) {
      trace.push({
        policyId: p.id,
        policyName: p.name,
        mode: p.mode,
        effect: p.effect,
        subjectMatched,
        targetMatched,
        conditions: [],
        satisfied: false,
      });
      continue;
    }
    if (p.validUntil && (!until || Date.parse(p.validUntil) < Date.parse(until))) until = p.validUntil;
    const judge = (own: PolicyConditions, isolated: boolean) => {
      // Someone who came in through a link only (a guest without a passkey yet) has not signed in: no rule opens an app for them.
      const signedIn =
        ctx.authStrength === 'none' && (own.minAuthStrength ?? 'none') === 'none'
          ? { ...own, minAuthStrength: 'password' as const }
          : own;
      const m = p.effect === 'allow' ? mergeConditions(signedIn, guard) : own;
      const e = evaluateConditions(emergencyMode ? relaxDeviceConditions(m) : m, ctx, now);
      return {
        merged: m,
        results: e.results,
        isolation: e.isolation || isolated,
        open: e.results.filter((x) => !x.passed).length,
      };
    };
    const rules = p.grant ? standingRules(policies, ctx, !!p.obligations?.readOnly) : [];
    // The rule they meet, without an isolated browser if possible; otherwise the one they are closest to.
    const judged = rules.map((r) => judge(r.conditions ?? {}, !!r.obligations?.browserIsolation));
    const {
      merged,
      results,
      isolation: byCondition,
    } = judged.reduce(
      (a, b) => (b.open < a.open || (b.open === a.open && a.isolation && !b.isolation) ? b : a),
      judged[0] ?? judge(p.conditions, false),
    );
    const isolation = byCondition || isolatedGuest;
    // Only grants that actually depended on the relaxation count as emergency access (audit, metric).
    const strictFails = () => evaluateConditions(merged, ctx, now).results.some((x) => !x.passed);
    const failed = results.filter((x) => !x.passed);
    const satisfied = p.effect === 'allow' ? failed.length === 0 : results.length > 0 && failed.length === 0;
    trace.push({
      policyId: p.id,
      policyName: p.name,
      mode: p.mode,
      effect: p.effect,
      subjectMatched,
      targetMatched,
      conditions: results,
      satisfied,
    });

    if (p.mode === 'monitor') {
      const would: DecisionOutcome =
        p.effect === 'allow'
          ? failed.length === 0
            ? grantOutcome(p.obligations, isolation, ctx)
            : outcomeForFailures(failed).outcome
          : 'DENY';
      // A block whose requirements are met decides nothing: it doesn't let anyone in either.
      if (p.effect === 'deny' && results.length > 0 && failed.length === 0) continue;
      monitor.push({ policyId: p.id, policyName: p.name, wouldDecide: would });
      continue;
    }
    if (p.effect === 'deny') {
      if (results.length === 0) denyHits.push({ p, failed: [], unconditional: true });
      else if (failed.length > 0) denyHits.push({ p, failed, unconditional: false });
      else {
        if (isolation) denyIsolation = true;
        if (emergencyMode && strictFails()) denyRelaxed = true;
      }
    } else {
      allowHits.push({
        p,
        failed,
        passed: results.filter((x) => x.passed),
        isolation,
        needsRelaxation: emergencyMode && failed.length === 0 && strictFails(),
      });
    }
  }

  // ---- 3. Unconditional deny wins ---------------------------------------------------------------
  const hardDeny = denyHits.find((d) => d.unconditional);
  if (hardDeny) {
    return finish({
      outcome: 'DENY',
      code: 'EXPLICIT_DENY',
      matchedPolicyId: hardDeny.p.id,
      reasons: [`Access is blocked by the policy "${hardDeny.p.name}".`],
      remediation: ['If you believe you need access, request it from the application owner.'],
      obligations: {},
      trace,
      monitor,
    });
  }

  // ---- 4a. Break-glass session on an app in emergency mode: entitled by emergency mode itself -------
  if (ctx.breakGlass) {
    const denied = dedupe(denyHits.flatMap((d) => d.failed));
    if (denied.length > 0) {
      const { outcome, code } = outcomeForFailures(denied);
      return finish({
        outcome,
        code,
        matchedPolicyId: denyHits[0]!.p.id,
        reasons: [...new Set(denied.map((f) => f.message))],
        remediation: [...new Set(denied.map((f) => f.remediation).filter(Boolean) as string[])],
        obligations: {},
        trace,
        monitor,
      });
    }
    if (!ctx.application.connectorHealthy)
      return pre(
        'CONNECTOR_UNAVAILABLE',
        `${ctx.application.name} is currently unavailable because no connector is healthy.`,
        ['Check the connector for this app; emergency mode does not bypass the network path.'],
      );
    // A block met only through an isolated browser holds here too; a raw connection can't be isolated.
    if (denyIsolation && ctx.application.type && ctx.application.type !== 'web')
      return pre(
        'NOT_ENTITLED',
        'This access is limited to an isolated browser, which is not possible for this kind of application.',
        ['Use a managed device to connect.'],
      );
    return finish({
      outcome: denyIsolation ? 'BROWSER_ISOLATION' : 'ALLOW',
      code: 'ALLOWED',
      matchedPolicyId: null,
      emergency: 'break_glass',
      reasons: [
        `Emergency access: ${ctx.application.name} is in emergency mode and you signed in with an emergency account.`,
      ],
      remediation: [],
      obligations: denyIsolation ? { browserIsolation: true } : {},
      trace,
      monitor,
    });
  }

  // ---- 4. Default deny: nothing grants access ---------------------------------------------------
  if (allowHits.length === 0) {
    return finish({
      outcome: 'DENY',
      code: 'NOT_ENTITLED',
      matchedPolicyId: null,
      reasons: [
        ctx.user.removedApps?.includes(ctx.application.id)
          ? `Your access to ${ctx.application.name} ended with an access review.`
          : 'You are not a member of a group that has access to this application.',
      ],
      remediation: ['Request access from the application owner or your IT team.'],
      obligations: {},
      trace,
      monitor,
    });
  }

  // Right after a reset or recovery of the sign-in factors, whoever now holds them may not be the owner
  // (helpdesk social engineering): sensitive apps wait. Emergency mode doesn't lift this. Said only to people who could
  // open the app: to anyone else it would name apps they know nothing about.
  const sensitive = ctx.application.sensitivity === 'high' || ctx.application.sensitivity === 'critical';
  if (sensitive && ctx.user.recoveryUntil && new Date(ctx.user.recoveryUntil) > now) {
    const until = new Date(ctx.user.recoveryUntil).toISOString().slice(0, 16).replace('T', ' ');
    return pre(
      'RECENT_RECOVERY',
      `Your sign-in was reset recently, so ${ctx.application.name} stays closed until ${until} UTC.`,
      [
        'This protects you if someone else asked for the reset. If you need access sooner, ask your IT team to end the waiting period.',
      ],
    );
  }
  // Connector health is checked only after entitlement, so non-entitled users never learn app state.
  if (!ctx.application.connectorHealthy) {
    return finish({
      outcome: 'DENY',
      code: 'CONNECTOR_UNAVAILABLE',
      matchedPolicyId: null,
      reasons: [`${ctx.application.name} is currently unavailable because no connector is healthy.`],
      remediation: [
        'This is not a problem with your account or device. Try again in a few minutes. If it goes on, tell your IT team.',
      ],
      obligations: {},
      trace,
      monitor,
    });
  }

  const denyFailures = denyHits.flatMap((d) => d.failed);
  const satisfiedAllow = allowHits.find((a) => a.failed.length === 0);
  const groupNote = (() => {
    const g = ctx.user.groups.find((id) => satisfiedAllow?.p.subjects.groups?.includes(id));
    return g ? `You are a member of ${ctx.user.groupNames?.[g] ?? 'an entitled group'}.` : null;
  })();

  // ---- 5. Granted (subject to deny requirements and obligations) --------------------------------
  if (satisfiedAllow && denyFailures.length === 0) {
    const obligations: PolicyObligations = { ...(satisfiedAllow.p.obligations ?? {}) };
    if (satisfiedAllow.isolation || denyIsolation) obligations.browserIsolation = true;
    const reasons = [
      groupNote,
      `Access granted by the policy "${satisfiedAllow.p.name}".`,
      ...satisfiedAllow.passed.map((x) => x.message),
    ].filter(Boolean) as string[];
    if (obligations.readOnly && (ctx.action === 'write' || ctx.action === 'admin')) {
      return finish({
        outcome: 'DENY',
        code: 'NOT_ENTITLED',
        matchedPolicyId: satisfiedAllow.p.id,
        reasons: [...reasons, 'Your access to this application is read-only.'],
        remediation: ['Request write access from the application owner.'],
        obligations,
        trace,
        monitor,
      });
    }
    const outcome = limited(obligations, false);
    if (outcome !== 'ALLOW' && ctx.application.type && ctx.application.type !== 'web') {
      // A raw TCP stream (SSH, SQL, kubectl) can't be made read-only or isolated: fail closed.
      return finish({
        outcome: 'DENY',
        code: 'NOT_ENTITLED',
        matchedPolicyId: satisfiedAllow.p.id,
        reasons: [
          ...reasons,
          outcome === 'BROWSER_ISOLATION'
            ? 'Your access is limited to an isolated browser, which is not possible for this kind of application.'
            : 'Your access is read-only, which cannot be enforced on this kind of connection (SSH, database, Kubernetes, TCP).',
        ],
        remediation:
          outcome === 'BROWSER_ISOLATION'
            ? ['Use a managed device to connect.']
            : ['Ask the application owner for full access, or use a web interface to the application.'],
        obligations,
        trace,
        monitor,
      });
    }
    const relaxed = satisfiedAllow.needsRelaxation || denyRelaxed;
    if (relaxed)
      reasons.push(
        `Emergency mode is on for ${ctx.application.name}: device checks are relaxed to a registered device.`,
      );
    return finish({
      outcome,
      code: 'ALLOWED',
      matchedPolicyId: satisfiedAllow.p.id,
      reasons,
      remediation: [],
      obligations,
      trace,
      monitor,
      ...(relaxed ? { emergency: 'relaxed_device' as const } : {}),
    });
  }

  // ---- 6. Not granted: explain the closest path to access ---------------------------------------
  const closest =
    satisfiedAllow ??
    [...allowHits].sort(
      (a, b) =>
        a.failed.length - b.failed.length || Number(b.failed.every(bySigningIn)) - Number(a.failed.every(bySigningIn)),
    )[0]!;
  const failures = dedupe([...closest.failed, ...denyFailures]);
  const { outcome, code } = outcomeForFailures(failures);
  return finish({
    // The policy that stands in the way: a block whose requirement failed, if the person would otherwise get in.
    outcome,
    code,
    matchedPolicyId: satisfiedAllow && denyHits.length ? denyHits[0]!.p.id : closest.p.id,
    // Only what failed (the portal shows each as a failure). Two conditions can fail for the same user-facing reason
    // (device >= healthy AND managed device, both "not registered"): say it once.
    reasons: [...new Set(failures.map((f) => f.message))],
    remediation: [
      ...new Set(failures.map((f) => f.remediation).filter(Boolean) as string[]),
      'Contact IT if the issue persists.',
    ],
    obligations: {},
    trace,
    monitor,
  });
}

function dedupe(c: ConditionResult[]): ConditionResult[] {
  const seen = new Set<string>();
  return c.filter((x) => (seen.has(x.code + x.condition) ? false : (seen.add(x.code + x.condition), true)));
}

/** Human-readable multi-line explanation for logs and admin UIs. */
export function explain(d: Decision): string {
  return [
    `Decision: ${d.outcome}`,
    '',
    'Reason:',
    ...d.reasons.map((r) => `- ${r}`),
    ...(d.remediation.length ? ['', 'Remediation:', ...d.remediation.map((r) => `- ${r}`)] : []),
  ].join('\n');
}

/**
 * Is this PERSON entitled to `action` on the app by policy, ignoring conditions that need them to be
 * present (device, MFA, location, time)? Used to bound what they can delegate to an agent: an agent
 * acting for Alice can never reach an app Alice herself has no allow policy for, and an unconditional
 * deny policy aimed at Alice for that app always wins.
 */
export function entitled(
  policies: Policy[],
  user: AccessContext['user'],
  application: AccessContext['application'],
  action: AccessAction,
): boolean {
  if (user.disabled || user.guest) return false; // a guest's access is theirs alone, never an agent's
  const ctx = {
    user,
    application,
    action,
    device: null,
    network: { ip: '0.0.0.0' },
    riskScore: 0,
    authStrength: 'none',
    sessionStartedAt: new Date().toISOString(),
  } as unknown as AccessContext;
  // Temporary access was granted to the person, for a reason they gave: it can't be handed on to an agent.
  const live = policies.filter(
    (p) =>
      p.enabled &&
      !p.validUntil &&
      !withdrawn(p, ctx) &&
      p.mode === 'enforce' &&
      subjectMatches(p, ctx) &&
      targetMatches(p, ctx) &&
      actionMatches(p, ctx),
  );
  // Unconditional deny policies always win, judged EXACTLY like evaluate() does (no condition produces
  // a result), so neutral values such as device 'any' or empty lists don't make a deny look conditional.
  // Conditional denies ("deny unless from allowed countries / a healthy device …") describe the person's
  // live context, which does not exist for an agent acting on their behalf; agent requests are governed
  // by agent policies (incl. source IP ranges) instead.
  if (
    live.some(
      (p) => p.effect === 'deny' && evaluateConditions(p.conditions ?? {}, ctx, new Date()).results.length === 0,
    )
  )
    return false;
  // The grant must be at least as strong as what is delegated: a read-only or isolation-only grant never
  // entitles writes (or raw TCP), so an agent can't do more for Alice than Alice can.
  const strong =
    action === 'write' ||
    action === 'admin' ||
    (action === 'connect' && application.type !== undefined && application.type !== 'web');
  // Same order as evaluate(): a read-only / isolated grant that ranks first is the one that limits the person,
  // so a later, broader grant must not give their agent more.
  for (const p of live.filter((x) => x.effect === 'allow').sort(byPriority)) {
    // Isolation (no downloads, nothing kept) is enforced in the person's browser; an agent has none, so a person who
    // only gets isolated access can't hand any of it to an agent, not even reading.
    if (p.obligations?.browserIsolation) return false;
    // The same when isolation takes the place of a managed device (for low-sensitivity apps only): whether this person has such a
    // device isn't known here, so this rule gives an agent nothing.
    if (p.conditions?.allowUnmanagedViaIsolation && application.sensitivity === 'low') continue;
    if (!strong) return true;
    if (p.obligations?.readOnly) return false;
    return true;
  }
  return false;
}
