import { describe, it, expect } from 'vitest';
import { evaluate, explain } from './evaluator.ts';
import { evaluatePosture, compareVersions, DEFAULT_POSTURE_PROFILE } from './posture.ts';
import { parseNaturalPolicy, describePolicy } from './language.ts';
import type { AccessContext, Policy } from './types.ts';

const NOW = new Date('2026-11-24T14:00:00Z'); // Tuesday

function ctx(over: Partial<AccessContext> = {}): AccessContext {
  return {
    user: {
      id: 'u1',
      email: 'dev@example.test',
      groups: ['g-eng'],
      groupNames: { 'g-eng': 'Engineering' },
      roles: ['user'],
    },
    authStrength: 'mfa',
    sessionStartedAt: new Date(NOW.getTime() - 10 * 60000).toISOString(),
    device: { id: 'd1', registered: true, managed: true, posture: 'healthy', failedChecks: [] },
    network: { ip: '203.0.113.5', country: 'US' },
    riskScore: 10,
    application: { id: 'app-gitlab', name: 'GitLab', sensitivity: 'high', published: true, connectorHealthy: true },
    action: 'connect',
    ...over,
  };
}

const allowEng: Policy = {
  id: 'p1',
  name: 'Engineering → GitLab',
  enabled: true,
  mode: 'enforce',
  effect: 'allow',
  priority: 100,
  subjects: { groups: ['g-eng'] },
  targets: { applications: ['app-gitlab'] },
  conditions: { minAuthStrength: 'mfa', device: 'healthy', requireManagedDevice: true },
};

describe('policy evaluator: core semantics', () => {
  it('states each denial reason once, even when two conditions fail for the same reason', () => {
    const d = evaluate([allowEng], ctx({ device: null }), { now: NOW }); // device >= healthy AND managed: both "not registered"
    expect(d.outcome).toBe('DENY');
    expect(d.reasons.filter((r) => r === 'Your device is not registered.')).toHaveLength(1);
    expect(new Set(d.reasons).size).toBe(d.reasons.length);
  });

  it('a refusal lists only what failed: the group that would grant access is no reason (the portal marks each as failed)', () => {
    const d = evaluate([allowEng], ctx({ authStrength: 'password' }), { now: NOW });
    expect(d.outcome).toBe('REQUIRE_MFA');
    expect(d.reasons.some((r) => r.includes('member of'))).toBe(false);
    expect(d.reasons.length).toBeGreaterThan(0);
    expect(evaluate([allowEng], ctx(), { now: NOW }).reasons[0]).toBe('You are a member of Engineering.'); // a grant still says why
  });

  it('allows a satisfied allow policy and explains why', () => {
    const d = evaluate([allowEng], ctx(), { now: NOW });
    expect(d.outcome).toBe('ALLOW');
    expect(d.matchedPolicyId).toBe('p1');
    expect(d.reasons.join(' ')).toContain('Engineering');
    expect(explain(d)).toContain('Decision: ALLOW');
  });

  it('denies by default when no policy matches', () => {
    const d = evaluate([allowEng], ctx({ user: { id: 'u2', email: 'x@y', groups: ['g-sales'], roles: ['user'] } }), {
      now: NOW,
    });
    expect(d.outcome).toBe('DENY');
    expect(d.code).toBe('NOT_ENTITLED');
    expect(d.reasons[0]).toMatch(/not a member/);
  });

  it('denies with no policies at all', () => {
    expect(evaluate([], ctx(), { now: NOW }).outcome).toBe('DENY');
  });

  it('ignores disabled policies', () => {
    expect(evaluate([{ ...allowEng, enabled: false }], ctx(), { now: NOW }).code).toBe('NOT_ENTITLED');
  });

  it('returns REQUIRE_MFA when MFA is the only missing requirement', () => {
    const d = evaluate([allowEng], ctx({ authStrength: 'password' }), { now: NOW });
    expect(d.outcome).toBe('REQUIRE_MFA');
    expect(d.reasons.join(' ')).toContain('requires multi-factor');
  });

  it('returns REQUIRE_STEP_UP for phishing-resistant requirement', () => {
    const p: Policy = { ...allowEng, conditions: { minAuthStrength: 'phishing_resistant' } };
    expect(evaluate([p], ctx(), { now: NOW }).outcome).toBe('REQUIRE_STEP_UP');
  });

  it('returns REQUIRE_MANAGED_DEVICE when only device management is missing', () => {
    const p: Policy = { ...allowEng, conditions: { minAuthStrength: 'mfa', requireManagedDevice: true } };
    const d = evaluate([p], ctx({ device: { id: 'd2', registered: true, managed: false, posture: 'healthy' } }), {
      now: NOW,
    });
    expect(d.outcome).toBe('REQUIRE_MANAGED_DEVICE');
  });

  it('denies with remediation when posture fails', () => {
    const d = evaluate(
      [allowEng],
      ctx({
        device: { id: 'd1', registered: true, managed: true, posture: 'blocked', failedChecks: ['disk_encryption'] },
      }),
      { now: NOW },
    );
    expect(d.outcome).toBe('DENY');
    expect(d.code).toBe('DEVICE_POSTURE_FAILED');
    expect(d.reasons.join(' ')).toContain('disk encryption');
    expect(d.remediation.join(' ')).toMatch(/Enable disk encryption/);
  });

  it('explains unregistered devices', () => {
    const d = evaluate([allowEng], ctx({ device: null }), { now: NOW });
    expect(d.code).toBe('DEVICE_NOT_REGISTERED');
    expect(d.reasons).toContain('Your device is not registered.');
  });

  it('platform pre-check: no healthy connector', () => {
    const d = evaluate([allowEng], ctx({ application: { ...ctx().application, connectorHealthy: false } }), {
      now: NOW,
    });
    expect(d.code).toBe('CONNECTOR_UNAVAILABLE');
    expect(d.reasons[0]).toMatch(/no connector is healthy/);
  });

  it('does not reveal connector state to non-entitled users', () => {
    const d = evaluate(
      [allowEng],
      ctx({
        user: { id: 'u9', email: 'x@y', groups: ['g-sales'], roles: ['user'] },
        application: { ...ctx().application, connectorHealthy: false },
      }),
      { now: NOW },
    );
    expect(d.code).toBe('NOT_ENTITLED');
  });

  it('platform pre-check: disabled user & unpublished app', () => {
    expect(evaluate([allowEng], ctx({ user: { ...ctx().user, disabled: true } }), { now: NOW }).code).toBe(
      'USER_DISABLED',
    );
    expect(
      evaluate([allowEng], ctx({ application: { ...ctx().application, published: false } }), { now: NOW }).code,
    ).toBe('APP_NOT_PUBLISHED');
  });

  it('after a reset or recovery: high and critical apps wait until the cooling-off ends; low and medium do not', () => {
    const recovering = { ...ctx().user, recoveryUntil: new Date(NOW.getTime() + 3_600_000).toISOString() };
    const app = (sensitivity: 'low' | 'medium' | 'high' | 'critical', more = {}) =>
      ctx({ user: recovering, application: { ...ctx().application, sensitivity, ...more } });
    for (const s of ['high', 'critical'] as const) {
      const d = evaluate([allowEng], app(s), { now: NOW });
      expect(d.code).toBe('RECENT_RECOVERY');
      expect(d.reasons[0]).toMatch(/stays closed until 2026-11-24 15:00 UTC/);
    }
    // Emergency mode does not lift it.
    expect(evaluate([allowEng], app('critical', { emergencyMode: true }), { now: NOW }).code).toBe('RECENT_RECOVERY');
    for (const s of ['low', 'medium'] as const)
      expect(evaluate([allowEng], app(s), { now: NOW }).code).not.toBe('RECENT_RECOVERY');
    // Over: back to normal.
    const over = { ...ctx().user, recoveryUntil: new Date(NOW.getTime() - 1000).toISOString() };
    expect(
      evaluate([allowEng], ctx({ user: over, application: { ...ctx().application, sensitivity: 'critical' } }), {
        now: NOW,
      }).code,
    ).not.toBe('RECENT_RECOVERY');
  });
});

describe('policy evaluator: deny & guardrails', () => {
  const geoBlock: Policy = {
    id: 'deny-geo',
    name: 'Block embargoed',
    enabled: true,
    mode: 'enforce',
    effect: 'deny',
    priority: 10,
    subjects: { everyone: true },
    targets: { all: true },
    conditions: { blockedCountries: ['KP'] },
  };
  it('deny requirement overrides a satisfied allow', () => {
    const d = evaluate([allowEng, geoBlock], ctx({ network: { ip: '1.1.1.1', country: 'KP' } }), { now: NOW });
    expect(d.outcome).toBe('DENY');
    expect(d.code).toBe('LOCATION_BLOCKED');
  });
  it('deny requirement passes when met', () => {
    expect(evaluate([allowEng, geoBlock], ctx(), { now: NOW }).outcome).toBe('ALLOW');
  });
  it('unconditional deny always wins', () => {
    const hard: Policy = { ...geoBlock, id: 'hard', name: 'Freeze', conditions: {} };
    const d = evaluate([allowEng, hard], ctx(), { now: NOW });
    expect(d.code).toBe('EXPLICIT_DENY');
    expect(d.matchedPolicyId).toBe('hard');
  });
  it('sensitivity guardrails tighten a lax allow policy on critical apps', () => {
    const lax: Policy = { ...allowEng, conditions: {} };
    const d = evaluate([lax], ctx({ application: { ...ctx().application, sensitivity: 'critical' } }), { now: NOW });
    expect(d.outcome).toBe('REQUIRE_STEP_UP'); // critical requires phishing-resistant
  });
  it('guardrails can be disabled by tenant config', () => {
    const lax: Policy = { ...allowEng, conditions: {} };
    expect(
      evaluate(
        [lax],
        ctx({ application: { ...ctx().application, sensitivity: 'critical' }, authStrength: 'password' }),
        { now: NOW, guardrails: {} },
      ).outcome,
    ).toBe('ALLOW');
  });
  it('high risk score denies', () => {
    const d = evaluate([allowEng], ctx({ riskScore: 95 }), { now: NOW });
    expect(d.code).toBe('RISK_TOO_HIGH');
  });
});

describe('policy evaluator: obligations, monitor, time, session', () => {
  it('read-only obligation yields ALLOW_READ_ONLY and blocks writes', () => {
    const p: Policy = { ...allowEng, obligations: { readOnly: true } };
    expect(evaluate([p], ctx(), { now: NOW }).outcome).toBe('ALLOW_READ_ONLY');
    expect(evaluate([p], ctx({ action: 'write' }), { now: NOW }).outcome).toBe('DENY');
  });
  it('browser isolation for unmanaged devices on low-sensitivity apps', () => {
    const p: Policy = {
      ...allowEng,
      conditions: { minAuthStrength: 'mfa', device: 'healthy', allowUnmanagedViaIsolation: true },
    };
    const app = { ...ctx().application, sensitivity: 'low' as const };
    const d = evaluate([p], ctx({ application: app, device: null }), { now: NOW });
    expect(d.outcome).toBe('BROWSER_ISOLATION');
    // ... but never for high-sensitivity apps
    expect(evaluate([p], ctx({ device: null }), { now: NOW }).outcome).toBe('DENY');
  });
  it('a deny requirement met only through isolation keeps the grant isolated', () => {
    const open: Policy = { ...allowEng, conditions: { minAuthStrength: 'mfa' } };
    const deny: Policy = {
      ...allowEng,
      id: 'd',
      name: 'Healthy or isolated',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { all: true },
      conditions: { device: 'healthy', allowUnmanagedViaIsolation: true },
    };
    const low = { ...ctx().application, sensitivity: 'low' as const };
    expect(evaluate([open, deny], ctx({ application: low, device: null }), { now: NOW }).outcome).toBe(
      'BROWSER_ISOLATION',
    );
    expect(evaluate([open, deny], ctx({ application: low }), { now: NOW }).outcome).toBe('ALLOW');
  });
  it('monitor-mode policies are recorded but never enforce', () => {
    const mon: Policy = {
      ...allowEng,
      id: 'm1',
      name: 'Would require phishing-resistant',
      mode: 'monitor',
      conditions: { minAuthStrength: 'phishing_resistant' },
    };
    const d = evaluate([allowEng, mon], ctx(), { now: NOW });
    expect(d.outcome).toBe('ALLOW');
    expect(d.monitor).toEqual([{ policyId: 'm1', policyName: mon.name, wouldDecide: 'REQUIRE_STEP_UP' }]);
  });
  it('time window in a timezone', () => {
    const p: Policy = {
      ...allowEng,
      conditions: { timeWindow: { days: [1, 2, 3, 4, 5], startHour: 8, endHour: 18, timezone: 'America/New_York' } },
    };
    expect(evaluate([p], ctx(), { now: NOW }).outcome).toBe('ALLOW'); // 09:00 NY Tue
    const late = new Date('2026-11-25T03:00:00Z'); // 22:00 NY
    expect(evaluate([p], ctx(), { now: late }).code).toBe('OUTSIDE_TIME_WINDOW');
  });
  it('session age limit', () => {
    const p: Policy = { ...allowEng, conditions: { maxSessionAgeMinutes: 5 } };
    expect(evaluate([p], ctx(), { now: NOW }).code).toBe('SESSION_TOO_OLD');
  });
  it('action scoping', () => {
    const p: Policy = { ...allowEng, actions: ['read'] };
    expect(evaluate([p], ctx({ action: 'admin' }), { now: NOW }).code).toBe('NOT_ENTITLED');
  });
  it('records a trace for every enabled policy and latency', () => {
    const other: Policy = { ...allowEng, id: 'p2', name: 'Sales', subjects: { groups: ['g-sales'] } };
    const d = evaluate([allowEng, other], ctx(), { now: NOW });
    expect(d.trace).toHaveLength(2);
    expect(d.trace.find((t) => t.policyId === 'p2')?.subjectMatched).toBe(false);
    expect(d.durationMs).toBeGreaterThanOrEqual(0);
  });
});

describe('device posture engine', () => {
  const base = {
    id: 'd',
    managed: true,
    osType: 'macos' as const,
    osVersion: '26.1',
    diskEncrypted: true,
    edrRunning: true,
    lastCheckinAt: NOW.toISOString(),
  };
  it('healthy device', () => expect(evaluatePosture(base, DEFAULT_POSTURE_PROFILE, NOW).status).toBe('healthy'));
  it('unknown when no device', () => expect(evaluatePosture(null).status).toBe('unknown'));
  it('blocked on disk encryption off', () => {
    const r = evaluatePosture({ ...base, diskEncrypted: false }, DEFAULT_POSTURE_PROFILE, NOW);
    expect(r.status).toBe('blocked');
    expect(r.failed).toContain('disk_encryption');
    expect(r.checks.find((c) => c.id === 'disk_encryption')?.remediation).toMatch(/FileVault/);
  });
  it('blocked on old OS', () => {
    for (const [osVersion, old] of [
      ['15.8.5', true],
      ['26.0', false],
      ['27.3', false],
    ] as const)
      expect(
        evaluatePosture({ ...base, osType: 'macos', osVersion }, DEFAULT_POSTURE_PROFILE, NOW).failed.includes(
          'os_version',
        ),
        osVersion,
      ).toBe(old);
    expect(evaluatePosture({ ...base, osVersion: '13.6' }, DEFAULT_POSTURE_PROFILE, NOW).failed).toContain(
      'os_version',
    );
  });
  it('a stale check-in blocks (an uninstalled agent must not keep its last-known facts)', () => {
    expect(
      evaluatePosture({ ...base, lastCheckinAt: '2026-01-01T00:00:00Z' }, DEFAULT_POSTURE_PROFILE, NOW).status,
    ).toBe('blocked');
  });
  it('compares versions numerically', () => {
    expect(compareVersions('10.0.19045', '10.0.9999')).toBe(1);
    expect(compareVersions('14', '14.0.0')).toBe(0);
    expect(compareVersions('13.9', '14.0')).toBe(-1);
  });
});

describe('natural-language policy translator', () => {
  const refs = {
    groups: [
      { id: 'g-eng', name: 'Engineering' },
      { id: 'g-fin', name: 'Finance' },
    ],
    apps: [
      { id: 'app-gitlab', name: 'GitLab' },
      { id: 'app-grafana', name: 'Grafana' },
    ],
  };
  it('translates the canonical example', () => {
    const r = parseNaturalPolicy('Allow Engineering to access GitLab from managed healthy devices with MFA.', refs);
    expect(r.ok).toBe(true);
    expect(r.draft).toMatchObject({
      effect: 'allow',
      subjects: { groups: ['g-eng'] },
      targets: { applications: ['app-gitlab'] },
      conditions: { requireManagedDevice: true, device: 'healthy', minAuthStrength: 'mfa' },
    });
    expect(describePolicy(r.draft!, refs)).toBe(
      'Allow Engineering to access GitLab from managed devices with a healthy device posture with MFA.',
    );
  });
  it('handles lists, read-only and monitor mode', () => {
    const r = parseNaturalPolicy(
      'Allow Engineering and Finance to access GitLab, Grafana read-only in monitor mode',
      refs,
    );
    expect(r.draft?.subjects.groups).toEqual(['g-eng', 'g-fin']);
    expect(r.draft?.targets.applications).toEqual(['app-gitlab', 'app-grafana']);
    expect(r.draft?.obligations?.readOnly).toBe(true);
    expect(r.draft?.mode).toBe('monitor');
  });
  it('flags unknown references instead of guessing', () => {
    const r = parseNaturalPolicy('Allow Marketing to access Jira', refs);
    expect(r.ok).toBe(false);
    expect(r.warnings.join(' ')).toMatch(/Marketing/);
    expect(r.warnings.join(' ')).toMatch(/Jira/);
  });
  it('an app whose name contains "on", "with" or "from" is found by its whole name', () => {
    const more = { ...refs, apps: [...refs.apps, { id: 'app-notes', name: 'Notes on Call' }] };
    const r = parseNaturalPolicy('Allow Engineering to access Notes on Call from managed devices', more);
    expect(r.ok, r.warnings.join(' ')).toBe(true);
    expect(r.draft).toMatchObject({
      targets: { applications: ['app-notes'] },
      conditions: { requireManagedDevice: true },
    });
    expect(parseNaturalPolicy('Allow Engineering to access Notes on Fire', more).ok).toBe(false); // no such app
  });
  it('a restriction in another script is said to be not understood, not dropped', () => {
    const r = parseNaturalPolicy('Allow Engineering to access GitLab with MFA только из офиса', refs);
    expect(r.ok && !r.warnings.length).toBe(false);
    expect(r.warnings.join(' ')).toMatch(/офиса/);
  });
  it('the same day sent several times is one day', () => {
    const { draft } = parseNaturalPolicy('Allow Engineering to access GitLab', refs);
    const text = (days: number[]) =>
      describePolicy(
        { ...draft!, conditions: { timeWindow: { days, startHour: 9, endHour: 17, timezone: 'UTC' } } } as never,
        refs,
      );
    expect(text([1, 1, 1, 1, 1, 1, 1])).toMatch(/ on Mon/);
    expect(text([0, 1, 2, 3, 4, 5, 6])).not.toMatch(/ on Mon/);
  });
  it('rejects unparseable text', () => {
    expect(parseNaturalPolicy('please make it secure', refs).ok).toBe(false);
  });
  it('handles sensitivity targets and phishing-resistant', () => {
    const r = parseNaturalPolicy('Allow everyone to access critical-sensitivity apps with security keys', refs);
    expect(r.draft?.targets.sensitivities).toEqual(['critical']);
    expect(r.draft?.conditions.minAuthStrength).toBe('phishing_resistant');
  });
});

describe('policy descriptions', () => {
  it('mentions every condition, role and target (a conditional deny never reads as unconditional)', () => {
    const refs = { groups: [{ id: 'g-eng', name: 'Engineering' }], apps: [{ id: 'app-gitlab', name: 'GitLab' }] };
    expect(
      describePolicy(
        { ...allowEng, effect: 'deny', subjects: { everyone: true }, conditions: { maxSessionAgeMinutes: 60 } },
        refs,
      ),
    ).toBe('Deny, unless all requirements are met: everyone → GitLab within 60 min of signing in.');
    const d = describePolicy(
      {
        ...allowEng,
        subjects: { groups: ['g-eng'], roles: ['auditor'] },
        targets: { applications: ['app-gitlab'], sensitivities: ['low'] },
        conditions: { timeWindow: { days: [1, 2], startHour: 8, endHour: 18, timezone: 'UTC' } },
      },
      refs,
    );
    expect(d).toBe(
      'Allow Engineering, role auditor to access all low sensitivity apps, GitLab between 8:00 and 18:00 UTC on Mon/Tue.',
    );
  });
});

describe('policy evaluator: emergency mode', () => {
  const unhealthy = { id: 'd1', registered: true, managed: false, posture: 'blocked' as const, failedChecks: ['edr'] };
  const emergencyApp = { ...ctx().application, emergencyMode: true };

  it('relaxes device posture and management to a registered device', () => {
    expect(evaluate([allowEng], ctx({ device: unhealthy }), { now: NOW }).outcome).toBe('DENY');
    const d = evaluate([allowEng], ctx({ device: unhealthy, application: emergencyApp }), { now: NOW });
    expect(d.outcome).toBe('ALLOW');
    expect(d.emergency).toBe('relaxed_device');
    expect(d.reasons.join(' ')).toMatch(/Emergency mode is on/);
  });

  it('relaxes the sensitivity guardrails too, but still needs a registered device', () => {
    const critical = { ...emergencyApp, sensitivity: 'critical' as const };
    const strong = ctx({ authStrength: 'phishing_resistant', device: unhealthy, application: critical });
    expect(evaluate([allowEng], strong, { now: NOW }).outcome).toBe('ALLOW');
    const none = evaluate([allowEng], { ...strong, device: null }, { now: NOW });
    expect(none.outcome).toBe('DENY');
    expect(none.code).toBe('DEVICE_NOT_REGISTERED');
  });

  it('keeps every other requirement: sign-in strength, entitlement and risk', () => {
    expect(
      evaluate([allowEng], ctx({ authStrength: 'password', device: unhealthy, application: emergencyApp }), {
        now: NOW,
      }).outcome,
    ).toBe('REQUIRE_MFA');
    expect(
      evaluate(
        [allowEng],
        ctx({ user: { id: 'u2', email: 'x@y', groups: ['g-sales'], roles: ['user'] }, application: emergencyApp }),
        { now: NOW },
      ).code,
    ).toBe('NOT_ENTITLED');
    expect(evaluate([allowEng], ctx({ riskScore: 95, application: emergencyApp }), { now: NOW }).code).toBe(
      'RISK_TOO_HIGH',
    );
  });

  it('flags emergency access only when the relaxation was needed', () => {
    const fine = evaluate([allowEng], ctx({ application: emergencyApp }), { now: NOW });
    expect(fine.outcome).toBe('ALLOW');
    expect(fine.emergency).toBeUndefined();
    expect(fine.reasons.join(' ')).not.toMatch(/Emergency mode/);
    const denyUnhealthy: Policy = {
      ...allowEng,
      id: 'p-deny',
      name: 'Deny unless healthy',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { all: true },
      conditions: { device: 'healthy' },
    };
    const anyDevice: Policy = { ...allowEng, conditions: { minAuthStrength: 'mfa' } };
    const low = { ...emergencyApp, sensitivity: 'low' as const };
    const d = evaluate([anyDevice, denyUnhealthy], ctx({ device: unhealthy, application: low }), { now: NOW });
    expect(d.outcome).toBe('ALLOW');
    expect(d.emergency).toBe('relaxed_device');
  });

  it('never strengthens a policy that asked for less', () => {
    const anyDevice: Policy = { ...allowEng, conditions: { minAuthStrength: 'mfa', device: 'any' } };
    const low = { ...emergencyApp, sensitivity: 'low' as const };
    expect(evaluate([anyDevice], ctx({ device: null, application: low }), { now: NOW }).outcome).toBe('ALLOW');
  });

  it('lets break-glass sessions reach only apps in emergency mode', () => {
    const everyone: Policy = { ...allowEng, id: 'p-all', subjects: { everyone: true }, conditions: {} };
    const bg = ctx({
      breakGlass: true,
      user: { id: 'bg', email: 'bg-x@break-glass.invalid', groups: [], roles: ['super_admin'] },
      device: null,
      riskScore: 80,
    });
    const denied = evaluate([everyone], bg, { now: NOW });
    expect(denied.outcome).toBe('DENY');
    expect(denied.code).toBe('EMERGENCY_ONLY');
    const ok = evaluate([], { ...bg, application: emergencyApp }, { now: NOW });
    expect(ok.outcome).toBe('ALLOW');
    expect(ok.emergency).toBe('break_glass');
    expect(evaluate([], { ...bg, application: { ...emergencyApp, connectorHealthy: false } }, { now: NOW }).code).toBe(
      'CONNECTOR_UNAVAILABLE',
    );
    expect(evaluate([], { ...bg, application: { ...emergencyApp, published: false } }, { now: NOW }).code).toBe(
      'APP_NOT_PUBLISHED',
    );
  });

  it('still applies deny policies to break-glass sessions', () => {
    const bg = ctx({
      breakGlass: true,
      user: { id: 'bg', email: 'bg-x@break-glass.invalid', groups: [], roles: ['super_admin'] },
      device: null,
      application: emergencyApp,
    });
    const geo: Policy = {
      ...allowEng,
      id: 'p-geo',
      name: 'Block embargoed',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { all: true },
      conditions: { blockedCountries: ['KP'] },
    };
    expect(evaluate([geo], bg, { now: NOW }).outcome).toBe('ALLOW');
    const blocked = evaluate([geo], { ...bg, network: { ip: '198.51.100.1', country: 'KP' } }, { now: NOW });
    expect(blocked.outcome).toBe('DENY');
    expect(blocked.code).toBe('LOCATION_BLOCKED');
    const hard: Policy = { ...geo, id: 'p-hard', conditions: {} };
    expect(evaluate([hard], bg, { now: NOW }).code).toBe('EXPLICIT_DENY');
  });
});

describe('plain-English policies: country codes', () => {
  const refs = { groups: [{ id: 'g1', name: 'Engineering' }], apps: [{ id: 'a1', name: 'Wiki' }] };
  it('a lower-case code is not dropped silently: the policy is not accepted, and the warning shows the capitals', () => {
    const r = parseNaturalPolicy('Allow Engineering to access Wiki from de and fr', refs);
    expect(r.ok).toBe(false);
    expect(r.warnings.join(' ')).toContain('"from DE and FR"');
    const ok = parseNaturalPolicy('Allow Engineering to access Wiki from DE and FR', refs);
    expect(ok.ok).toBe(true);
    expect(ok.draft?.conditions?.allowedCountries).toEqual(['DE', 'FR']);
  });
});
