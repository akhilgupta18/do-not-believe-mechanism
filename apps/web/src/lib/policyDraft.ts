import { isCountry } from '@dnb/policy';
import type { Policy, PolicyDraft } from './types';

export const emptyDraft = (): PolicyDraft => ({
  name: '',
  description: '',
  enabled: true,
  mode: 'enforce',
  effect: 'allow',
  priority: 100,
  subjects: { groups: [] },
  targets: { applications: [] },
  conditions: { minAuthStrength: 'mfa', device: 'registered' },
  obligations: {},
});

const nonEmpty = <T>(a: T[] | undefined) => (a && a.length ? a : undefined);

/** Normalise a draft into exactly what the API's policy schema accepts. */
export function cleanDraft(d: PolicyDraft): PolicyDraft {
  const c = d.conditions ?? {};
  const conditions: Policy['conditions'] = {};
  if (c.minAuthStrength) conditions.minAuthStrength = c.minAuthStrength;
  if (c.device && c.device !== 'any') conditions.device = c.device;
  if (c.requireManagedDevice) conditions.requireManagedDevice = true;
  if (nonEmpty(c.allowedCountries)) conditions.allowedCountries = c.allowedCountries!.map((x) => x.toUpperCase());
  if (nonEmpty(c.blockedCountries)) conditions.blockedCountries = c.blockedCountries!.map((x) => x.toUpperCase());
  if (c.timeWindow) conditions.timeWindow = c.timeWindow;
  if (c.maxRiskScore !== undefined && !Number.isNaN(c.maxRiskScore)) conditions.maxRiskScore = c.maxRiskScore;
  if (c.maxSessionAgeMinutes !== undefined && !Number.isNaN(c.maxSessionAgeMinutes))
    conditions.maxSessionAgeMinutes = c.maxSessionAgeMinutes;
  if (c.allowUnmanagedViaIsolation) conditions.allowUnmanagedViaIsolation = true;
  // Agent-only fields pass through untouched (dropping them would silently widen an agent's access).
  if (c.apiRules) conditions.apiRules = c.apiRules;
  if (nonEmpty(c.sourceIpRanges)) conditions.sourceIpRanges = c.sourceIpRanges;
  if (c.delegatedOnly) conditions.delegatedOnly = true;
  const o = d.obligations ?? {};
  const obligations: NonNullable<Policy['obligations']> = {};
  if (o.readOnly) obligations.readOnly = true;
  if (o.browserIsolation) obligations.browserIsolation = true;
  if (o.requestsPerMinute) obligations.requestsPerMinute = o.requestsPerMinute;
  if (o.logRequests) obligations.logRequests = o.logRequests;
  if (o.approval) obligations.approval = o.approval; // dropping it would let the agent change things unasked
  if (o.mcp) obligations.mcp = o.mcp; // MCP tool rules: dropping them would take every tool away
  const forAgents = !!(d.subjects.allAgents || d.subjects.agents?.length);
  const subjects: Policy['subjects'] = forAgents
    ? d.subjects.allAgents
      ? { allAgents: true }
      : { agents: d.subjects.agents }
    : d.subjects.everyone
      ? { everyone: true }
      : { groups: nonEmpty(d.subjects.groups), users: nonEmpty(d.subjects.users), roles: nonEmpty(d.subjects.roles) };
  const targets: Policy['targets'] = d.targets.all
    ? { all: true }
    : { applications: nonEmpty(d.targets.applications), sensitivities: nonEmpty(d.targets.sensitivities) };
  const out: PolicyDraft = {
    name: d.name.trim(),
    description: d.description ?? '',
    enabled: d.enabled,
    mode: d.mode,
    effect: d.effect,
    priority: d.priority,
    subjects: JSON.parse(JSON.stringify(subjects)),
    targets: JSON.parse(JSON.stringify(targets)),
    conditions,
    obligations,
  };
  if (d.actions?.length) out.actions = d.actions;
  return out;
}

/** Strip server-only fields (id, status, summary, …) from a policy returned by the API. */
export function toDraft(p: Partial<Policy> & Record<string, unknown>): PolicyDraft {
  return cleanDraft({
    name: String(p.name ?? ''),
    description: String(p.description ?? ''),
    enabled: p.enabled ?? true,
    mode: p.mode ?? 'enforce',
    effect: p.effect ?? 'allow',
    priority: typeof p.priority === 'number' ? p.priority : 100,
    subjects: p.subjects ?? {},
    targets: p.targets ?? {},
    actions: p.actions,
    conditions: p.conditions ?? {},
    obligations: p.obligations ?? {},
  });
}

/** Client-side validation mirroring the API schema; keys are dotted field paths. */
export function validateDraft(d: PolicyDraft): Record<string, string> {
  const e: Record<string, string> = {};
  if (!d.name.trim()) e.name = 'Give the policy a name.';
  else if (d.name.trim().length > 120) e.name = 'Use at most 120 characters.';
  const s = d.subjects;
  if (!(s.everyone || s.groups?.length || s.users?.length || s.roles?.length || s.agents?.length || s.allAgents))
    e.subjects = 'Choose at least one group, user, or everyone.';
  const t = d.targets;
  if (!(t.all || t.applications?.length || t.sensitivities?.length))
    e.targets = 'Choose at least one application or sensitivity tier.';
  const c = d.conditions ?? {};
  const noCountry = (list: string[] | undefined, like: string) => {
    const bad = list?.filter((x) => !isCountry(x));
    return bad?.length
      ? `${bad.map((x) => (/^uk$/i.test(x) ? 'UK (write GB)' : /^eu$/i.test(x) ? 'EU (name the countries, such as DE, FR)' : x)).join(', ')}: not a country code. Use 2-letter codes, e.g. ${like}.`
      : undefined;
  };
  const only = noCountry(c.allowedCountries, 'US, DE');
  const block = noCountry(c.blockedCountries, 'KP, IR');
  if (only) e['conditions.allowedCountries'] = only;
  if (block) e['conditions.blockedCountries'] = block;
  if (c.maxRiskScore !== undefined && (c.maxRiskScore < 0 || c.maxRiskScore > 100 || !Number.isInteger(c.maxRiskScore)))
    e['conditions.maxRiskScore'] = 'Enter a whole number from 0 to 100.';
  if (c.maxSessionAgeMinutes !== undefined && (c.maxSessionAgeMinutes < 1 || !Number.isInteger(c.maxSessionAgeMinutes)))
    e['conditions.maxSessionAgeMinutes'] = 'Enter a positive number of minutes.';
  if (c.timeWindow) {
    if (!c.timeWindow.days.length) e['conditions.timeWindow'] = 'Pick at least one day.';
    else if (c.timeWindow.endHour <= c.timeWindow.startHour)
      e['conditions.timeWindow'] = 'End hour must be after start hour.';
  }
  if (!Number.isInteger(d.priority) || d.priority < 0 || d.priority > 10000)
    e.priority = 'Enter a whole number from 0 to 10000.';
  return e;
}

const KNOWN = {
  policy: [
    'name',
    'description',
    'enabled',
    'mode',
    'effect',
    'priority',
    'subjects',
    'targets',
    'actions',
    'conditions',
    'obligations',
  ],
  subjects: ['everyone', 'users', 'groups', 'roles', 'agents', 'allAgents'],
  targets: ['all', 'applications', 'sensitivities'],
  conditions: [
    'minAuthStrength',
    'device',
    'requireManagedDevice',
    'allowedCountries',
    'blockedCountries',
    'timeWindow',
    'maxRiskScore',
    'maxSessionAgeMinutes',
    'allowUnmanagedViaIsolation',
    'apiRules',
    'sourceIpRanges',
    'delegatedOnly',
  ],
  obligations: ['readOnly', 'browserIsolation', 'requestsPerMinute', 'logRequests', 'approval', 'mcp'],
} as const;
/** What the API adds when it returns a policy: harmless when pasted back. */
const FROM_API = ['id', 'status', 'version', 'summary', 'createdBy', 'createdAt', 'updatedAt'];

/** Typed JSON that would be saved as something else than it says (a misspelt name, an empty list that restricts nothing); null if none. */
export function jsonProblem(v: Record<string, unknown>): string | null {
  const unknown = (o: unknown, known: readonly string[], where: string) => {
    if (o === undefined) return null;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return `"${where}" must be an object.`;
    const k = Object.keys(o).find((x) => !known.includes(x));
    return k === undefined
      ? null
      : `Unknown setting "${k}"${where ? ` in "${where}"` : ''}: it would be ignored. Check the spelling.`;
  };
  const top = unknown(v, [...KNOWN.policy, ...FROM_API, 'validUntil'], '');
  if (top) return top;
  for (const part of ['subjects', 'targets', 'conditions', 'obligations'] as const) {
    const p = unknown(v[part], KNOWN[part], part);
    if (p) return p;
  }
  if (v.validUntil !== undefined && v.validUntil !== null)
    return '"validUntil" can\'t be set here: a policy has no end. Access for a limited time comes from an approved access request.';
  const who = (v.subjects ?? {}) as Record<string, unknown>;
  const named = (k: string) => who[k] === true || (Array.isArray(who[k]) && (who[k] as unknown[]).length > 0);
  if (['agents', 'allAgents'].some(named) && ['everyone', 'groups', 'users', 'roles'].some(named))
    return '"subjects" names people and agents: a policy applies to one or the other. Make two.';
  if (v.priority !== undefined && typeof v.priority !== 'number') return '"priority" must be a number.';
  if (v.actions !== undefined && !(Array.isArray(v.actions) && v.actions.length))
    return '"actions" must list at least one action, or be left out (all of them).';
  const c = (v.conditions ?? {}) as Record<string, unknown>;
  for (const k of ['allowedCountries', 'blockedCountries', 'sourceIpRanges'])
    if (c[k] !== undefined && !(Array.isArray(c[k]) && (c[k] as unknown[]).length))
      return `"${k}" is empty: it would restrict nothing. Fill it in or leave it out.`;
  return null;
}

export const parseCountries = (s: string): string[] =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim().toUpperCase())
    .filter(Boolean);
