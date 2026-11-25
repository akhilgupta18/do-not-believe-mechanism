import type { Policy, PolicyDraft } from './types';

export const emptyDraft = (): PolicyDraft => ({
  name: '', description: '', enabled: true, mode: 'enforce', effect: 'allow', priority: 100,
  subjects: { groups: [] }, targets: { applications: [] }, conditions: { minAuthStrength: 'mfa', device: 'registered' }, obligations: {},
});

const nonEmpty = <T,>(a: T[] | undefined) => (a && a.length ? a : undefined);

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
  if (c.maxRiskScore !== undefined && c.maxRiskScore !== null && !Number.isNaN(c.maxRiskScore)) conditions.maxRiskScore = c.maxRiskScore;
  if (c.maxSessionAgeMinutes) conditions.maxSessionAgeMinutes = c.maxSessionAgeMinutes;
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
  const forAgents = !!(d.subjects.allAgents || d.subjects.agents?.length);
  const subjects: Policy['subjects'] = forAgents ? (d.subjects.allAgents ? { allAgents: true } : { agents: d.subjects.agents })
    : d.subjects.everyone ? { everyone: true } : { groups: nonEmpty(d.subjects.groups), users: nonEmpty(d.subjects.users), roles: nonEmpty(d.subjects.roles) };
  const targets: Policy['targets'] = d.targets.all ? { all: true } : { applications: nonEmpty(d.targets.applications), sensitivities: nonEmpty(d.targets.sensitivities) };
  const out: PolicyDraft = {
    name: d.name.trim(), description: d.description ?? '', enabled: d.enabled, mode: d.mode, effect: d.effect, priority: Number.isFinite(d.priority) ? d.priority : 100,
    subjects: JSON.parse(JSON.stringify(subjects)), targets: JSON.parse(JSON.stringify(targets)), conditions, obligations,
  };
  if (d.actions?.length) out.actions = d.actions;
  return out;
}

/** Strip server-only fields (id, status, summary, …) from a policy returned by the API. */
export function toDraft(p: Partial<Policy> & Record<string, unknown>): PolicyDraft {
  return cleanDraft({
    name: String(p.name ?? ''), description: String(p.description ?? ''), enabled: p.enabled ?? true, mode: p.mode ?? 'enforce', effect: p.effect ?? 'allow',
    priority: typeof p.priority === 'number' ? p.priority : 100, subjects: p.subjects ?? {}, targets: p.targets ?? {}, actions: p.actions, conditions: p.conditions ?? {}, obligations: p.obligations ?? {},
  });
}

/** Client-side validation mirroring the API schema; keys are dotted field paths. */
export function validateDraft(d: PolicyDraft): Record<string, string> {
  const e: Record<string, string> = {};
  if (!d.name.trim()) e.name = 'Give the policy a name.';
  else if (d.name.trim().length > 120) e.name = 'Use at most 120 characters.';
  const s = d.subjects;
  if (!(s.everyone || s.groups?.length || s.users?.length || s.roles?.length || s.agents?.length || s.allAgents)) e.subjects = 'Choose at least one group, user, or everyone.';
  const t = d.targets;
  if (!(t.all || t.applications?.length || t.sensitivities?.length)) e.targets = 'Choose at least one application or sensitivity tier.';
  const c = d.conditions ?? {};
  const cc = /^[A-Za-z]{2}$/;
  if (c.allowedCountries?.some((x) => !cc.test(x))) e['conditions.allowedCountries'] = 'Use 2-letter country codes, e.g. US, DE.';
  if (c.blockedCountries?.some((x) => !cc.test(x))) e['conditions.blockedCountries'] = 'Use 2-letter country codes, e.g. KP, IR.';
  if (c.maxRiskScore !== undefined && (c.maxRiskScore < 0 || c.maxRiskScore > 100 || !Number.isInteger(c.maxRiskScore))) e['conditions.maxRiskScore'] = 'Enter a whole number from 0 to 100.';
  if (c.maxSessionAgeMinutes !== undefined && (c.maxSessionAgeMinutes < 1 || !Number.isInteger(c.maxSessionAgeMinutes))) e['conditions.maxSessionAgeMinutes'] = 'Enter a positive number of minutes.';
  if (c.timeWindow) {
    if (!c.timeWindow.days.length) e['conditions.timeWindow'] = 'Pick at least one day.';
    else if (c.timeWindow.endHour <= c.timeWindow.startHour) e['conditions.timeWindow'] = 'End hour must be after start hour.';
  }
  if (d.priority < 0 || d.priority > 10000) e.priority = 'Priority must be between 0 and 10000.';
  return e;
}

export const parseCountries = (s: string): string[] => s.split(/[\s,;]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
