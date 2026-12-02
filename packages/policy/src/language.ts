import type { Sensitivity } from '@dnb/shared';
import type { Policy, PolicyConditions } from './types.ts';

/**
 * Policy templates and a constrained natural-language translator.
 *
 * The translator is deliberately deterministic (no LLM): it recognises a small, documented
 * grammar and always shows the admin the structured result for confirmation before saving.
 *
 *   (Allow|Deny|Block) <group|user|everyone>[, <group>...] to access <app>[, <app>...]
 *     [from managed devices] [from healthy|compliant|registered devices] [with MFA|with phishing-resistant MFA|with security keys]
 *     [from <CC>[, <CC>]] [during business hours] [read-only] [in monitor mode]
 */

export type PolicyDraft = Omit<Policy, 'id'>;

export interface NamedRef { id: string; name: string }

export interface ParseResult {
  ok: boolean;
  draft?: PolicyDraft;
  /** Fragments the parser understood, for the "here's what I understood" preview. */
  understood: string[];
  /** Words referencing unknown groups/apps or unrecognised phrases. */
  warnings: string[];
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

function resolve(names: string[], refs: NamedRef[]): { found: NamedRef[]; missing: string[]; partial: string[] } {
  const found: NamedRef[] = []; const missing: string[] = []; const partial: string[] = [];
  for (const raw of names) {
    const n = norm(raw).replace(/^the /, '').replace(/ (group|team|app|application)s?$/, '');
    if (!n) continue;
    // Exact name, or an UNAMBIGUOUS abbreviation of one ("Payr" → Payroll). Never a longer phrase that
    // merely starts with a known name ("Engineering Contractors" is not "Engineering").
    const exact = refs.find((r) => norm(r.name) === n);
    const prefix = exact ? [] : refs.filter((r) => norm(r.name).startsWith(n));
    const hit = exact ?? (prefix.length === 1 ? prefix[0] : undefined);
    if (hit && !exact) partial.push(`"${raw.trim()}" → ${hit.name}`);
    if (hit) { if (!found.includes(hit)) found.push(hit); } else missing.push(raw.trim());
  }
  return { found, missing, partial };
}

const splitList = (s: string) => s.split(/\s*(?:,|\band\b|&)\s*/i).map((x) => x.trim()).filter(Boolean);

export function parseNaturalPolicy(text: string, refs: { groups: NamedRef[]; apps: NamedRef[]; users?: NamedRef[] }): ParseResult {
  const understood: string[] = []; const warnings: string[] = [];
  const t = text.trim().replace(/\.$/, '');
  const m = /^(allow|grant|permit|deny|block)\s+(.+?)\s+(?:to\s+)?(?:access|use|reach)\s+(.+)$/i.exec(t);
  if (!m) {
    return { ok: false, understood, warnings: ['Start with "Allow <group> to access <app> …" or "Deny <group> to access <app> …".'] };
  }
  const effect = /^(deny|block)$/i.test(m[1]!) ? 'deny' : 'allow';
  understood.push(effect === 'allow' ? 'Effect: allow' : 'Effect: deny');

  // Split the target portion from trailing qualifiers.
  const rest = m[3]!;
  const qIdx = rest.search(/\s+(from|with|during|read[- ]only|in monitor mode|using|on)\b/i);
  const appPart = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const qualifiers = (qIdx >= 0 ? rest.slice(qIdx) : '').toLowerCase();

  // Subjects
  const subjText = m[2]!;
  const subjects: Policy['subjects'] = {};
  if (/^(everyone|all users|anyone)$/i.test(subjText.trim())) { subjects.everyone = true; understood.push('Who: everyone'); }
  else {
    const parts = splitList(subjText);
    const g = resolve(parts, refs.groups);
    const leftover = g.missing;
    const u = refs.users ? resolve(leftover, refs.users) : { found: [], missing: leftover, partial: [] };
    if (g.found.length) { subjects.groups = g.found.map((x) => x.id); understood.push(`Who: ${g.found.map((x) => x.name).join(', ')}`); }
    for (const x of g.partial) understood.push(`Matched ${x} (check this is the group you meant)`);
    if (u.found.length) { subjects.users = u.found.map((x) => x.id); understood.push(`Users: ${u.found.map((x) => x.name).join(', ')}`); }
    for (const x of u.missing) warnings.push(`Unknown group or user "${x}".`);
  }

  // Targets
  const targets: Policy['targets'] = {};
  const appTxt = appPart.trim();
  const sensM = /^(all\s+)?(low|medium|high|critical)[- ]sensitivity\s+apps?/i.exec(appTxt);
  if (/^(all apps|all applications|everything|any app)$/i.test(appTxt)) { targets.all = true; understood.push('Apps: all applications'); }
  else if (sensM) { targets.sensitivities = [sensM[2]!.toLowerCase() as Sensitivity]; understood.push(`Apps: all ${sensM[2]} sensitivity apps`); }
  else {
    const a = resolve(splitList(appTxt), refs.apps);
    if (a.found.length) { targets.applications = a.found.map((x) => x.id); understood.push(`Apps: ${a.found.map((x) => x.name).join(', ')}`); }
    for (const x of a.missing) warnings.push(`Unknown application "${x}".`);
    for (const x of a.partial) understood.push(`Matched ${x} (check this is the app you meant)`);
  }

  // Conditions
  const conditions: PolicyConditions = {};
  if (/managed/.test(qualifiers)) { conditions.requireManagedDevice = true; understood.push('Device: must be managed'); }
  if (/\bhealthy\b/.test(qualifiers)) { conditions.device = 'healthy'; understood.push('Device posture: healthy'); }
  else if (/compliant/.test(qualifiers)) { conditions.device = 'healthy_or_warning'; understood.push('Device posture: healthy or warning'); }
  else if (/registered/.test(qualifiers)) { conditions.device = 'registered'; understood.push('Device: registered'); }
  if (/phishing[- ]resistant|security key|passkey|webauthn|fido/.test(qualifiers)) { conditions.minAuthStrength = 'phishing_resistant'; understood.push('Sign-in: phishing-resistant MFA'); }
  else if (/\bmfa\b|multi[- ]factor|2fa/.test(qualifiers)) { conditions.minAuthStrength = 'mfa'; understood.push('Sign-in: MFA'); }
  const cc = /(except\s+)?from\s+((?:[A-Z]{2})(?:\s*(?:,|and)\s*[A-Z]{2})*)\b(?!\w)/.exec(rest);
  if (cc) {
    const list = splitList(cc[2]!).map((x) => x.toUpperCase());
    // "Allow … from DE" = only from DE. "Allow … except from KP" and "Block … from KP" = never from KP
    // (a deny's conditions are requirements, so the requirement is "not from KP").
    if (cc[1] || effect === 'deny') { conditions.blockedCountries = list; understood.push(`Location: not from ${list.join(', ')}`); }
    else { conditions.allowedCountries = list; understood.push(`Location: only from ${list.join(', ')}`); }
  }
  if (/business hours|working hours|office hours/.test(qualifiers)) {
    conditions.timeWindow = { days: [1, 2, 3, 4, 5], startHour: 8, endHour: 18, timezone: 'UTC' };
    understood.push('Time: weekdays 08:00–18:00 UTC');
  }
  const obligations: Policy['obligations'] = {};
  if (/read[- ]only/.test(qualifiers)) { obligations.readOnly = true; understood.push('Access: read-only'); }
  if (/browser isolation|isolated browser/.test(qualifiers)) { obligations.browserIsolation = true; understood.push('Access: isolated browser'); }
  const mode = /monitor mode|log[- ]only|dry[- ]run/.test(qualifiers) ? 'monitor' : 'enforce';
  if (mode === 'monitor') understood.push('Mode: monitor (log only)');
  // Anything left over was NOT understood: say so instead of silently dropping it ("on weekdays only").
  const leftover = qualifiers
    .replace(/(except\s+)?from\s+[a-z]{2}(\s*(,|and)\s*[a-z]{2})*\b/g, ' ')
    .replace(/phishing[- ]resistant|security keys?|passkeys?|webauthn|fido|\bmfa\b|multi[- ]factor|2fa|business hours|working hours|office hours|read[- ]only|browser isolation|isolated browser|monitor mode|log[- ]only|dry[- ]run|managed|healthy|compliant|registered/g, ' ')
    .replace(/\b(from|with|during|using|on|and|or|the|a|an|in|devices?|posture|sign[- ]in|mode|access|only|their|its|via)\b/g, ' ')
    .replace(/[^a-z0-9]+/g, ' ').trim();
  if (leftover) warnings.push(`Not understood: "${leftover}". Remove it or set it in the form below.`);

  const hasSubject = !!(subjects.everyone || subjects.groups?.length || subjects.users?.length);
  const hasTarget = !!(targets.all || targets.applications?.length || targets.sensitivities?.length);
  if (!hasSubject) warnings.push('No known group, user or "everyone" was recognised.');
  if (!hasTarget) warnings.push('No known application was recognised.');
  const ok = hasSubject && hasTarget && warnings.length === 0;
  return {
    ok, understood, warnings,
    draft: { name: t.length > 80 ? `${t.slice(0, 77)}...` : t, description: t, enabled: true, mode, effect, priority: effect === 'deny' ? 10 : 100, subjects, targets, conditions, obligations },
  };
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/** Structured → plain English. Used for policy cards and explanation previews. */
export function describePolicy(p: Pick<Policy, 'effect' | 'subjects' | 'targets' | 'conditions' | 'obligations' | 'mode'>, refs: { groups: NamedRef[]; apps: NamedRef[]; users?: NamedRef[]; agents?: NamedRef[] }): string {
  const nm = (ids: string[] | undefined, list: NamedRef[] = []) => (ids ?? []).map((id) => list.find((x) => x.id === id)?.name ?? 'unknown').join(', ');
  const agentWho = p.subjects.allAgents ? 'all agents' : p.subjects.agents?.length ? `agent${p.subjects.agents.length > 1 ? 's' : ''} ${nm(p.subjects.agents, refs.agents)}` : '';
  const who = agentWho || (p.subjects.everyone ? 'everyone' : [nm(p.subjects.groups, refs.groups), nm(p.subjects.users, refs.users), ...(p.subjects.roles ?? []).map((r) => `role ${r}`)].filter(Boolean).join(', ') || 'nobody');
  const what = p.targets.all ? 'all applications' : [p.targets.sensitivities?.length ? `all ${p.targets.sensitivities.join('/')} sensitivity apps` : '', nm(p.targets.applications, refs.apps)].filter(Boolean).join(', ') || 'no applications';
  const c = p.conditions; const q: string[] = [];
  if (c.requireManagedDevice) q.push('from managed devices');
  if (c.device === 'healthy') q.push('with a healthy device posture');
  else if (c.device === 'healthy_or_warning') q.push('with a compliant device');
  else if (c.device === 'registered') q.push('from registered devices');
  if (c.minAuthStrength === 'mfa') q.push('with MFA');
  if (c.minAuthStrength === 'phishing_resistant') q.push('with phishing-resistant MFA');
  if (c.allowedCountries?.length) q.push(`from ${c.allowedCountries.join(', ')}`);
  if (c.blockedCountries?.length) q.push(`except from ${c.blockedCountries.join(', ')}`);
  if (c.timeWindow) q.push(`between ${c.timeWindow.startHour}:00 and ${c.timeWindow.endHour}:00 ${c.timeWindow.timezone}${c.timeWindow.days.length < 7 ? ` on ${c.timeWindow.days.map((d) => DAYS[d]).join('/')}` : ''}`);
  if (c.maxRiskScore !== undefined) q.push(`when risk score ≤ ${c.maxRiskScore}`);
  if (c.maxSessionAgeMinutes !== undefined) q.push(`within ${c.maxSessionAgeMinutes} min of signing in`);
  if (c.allowUnmanagedViaIsolation) q.push('(other devices: isolated browser, low-sensitivity apps only)');
  if (c.apiRules?.methods?.length) q.push(`using ${c.apiRules.methods.join('/')}`);
  if (c.apiRules?.pathPrefixes?.length) q.push(`on ${c.apiRules.pathPrefixes.join(', ')}`);
  if (c.sourceIpRanges?.length) q.push(`from ${c.sourceIpRanges.join(', ')}`);
  if (c.delegatedOnly) q.push('only on behalf of a user who delegated access');
  if (p.obligations?.requestsPerMinute) q.push(`(≤ ${p.obligations.requestsPerMinute} requests/min)`);
  if (p.obligations?.readOnly) q.push('(read-only)');
  if (p.obligations?.browserIsolation) q.push('(isolated browser)');
  if (p.effect === 'deny' && agentWho) {
    // Agent denies: API rules are the deny's scope; everything else is a requirement ("deny unless").
    const scope = [c.apiRules?.methods?.length ? `using ${c.apiRules.methods.join('/')}` : '', c.apiRules?.pathPrefixes?.length ? `on ${c.apiRules.pathPrefixes.join(', ')}` : ''].filter(Boolean);
    const reqs = q.filter((x) => !scope.includes(x));
    const s = `Deny ${who} → ${what}${scope.length ? ` for calls ${scope.join(' ')}` : ''}${reqs.length ? `, unless all requirements are met: ${reqs.join(' ')}` : ''}.`;
    return p.mode === 'monitor' ? `[Monitor only] ${s}` : s;
  }
  const verb = p.effect === 'allow' ? 'Allow' : q.length ? 'Deny, unless all requirements are met:' : 'Deny';
  const s = p.effect === 'allow' ? `${verb} ${who} to access ${what}${q.length ? ' ' + q.join(' ') : ''}.`
    : `${verb} ${who} → ${what}${q.length ? ' ' + q.join(' ') : ''}.`;
  return p.mode === 'monitor' ? `[Monitor only] ${s}` : s;
}

export interface PolicyTemplate { id: string; name: string; description: string; recommendedFor: string; draft: Omit<PolicyDraft, 'subjects' | 'targets' | 'name'> }

export const POLICY_TEMPLATES: PolicyTemplate[] = [
  {
    id: 'standard-workforce', name: 'Standard workforce access', recommendedFor: 'Most internal tools',
    description: 'Group members can access the app from registered devices with MFA.',
    draft: { enabled: true, mode: 'enforce', effect: 'allow', priority: 100, conditions: { minAuthStrength: 'mfa', device: 'registered' } },
  },
  {
    id: 'sensitive-managed', name: 'Sensitive app — managed & healthy device', recommendedFor: 'Source code, finance, HR, production consoles',
    description: 'Requires MFA, a company-managed device and a healthy posture.',
    draft: { enabled: true, mode: 'enforce', effect: 'allow', priority: 100, conditions: { minAuthStrength: 'mfa', device: 'healthy', requireManagedDevice: true, maxRiskScore: 60 } },
  },
  {
    id: 'admin-phishing-resistant', name: 'Privileged / admin access', recommendedFor: 'SSH bastions, databases, Kubernetes',
    description: 'Phishing-resistant MFA, managed healthy device, short sessions, low risk.',
    draft: { enabled: true, mode: 'enforce', effect: 'allow', priority: 50, conditions: { minAuthStrength: 'phishing_resistant', device: 'healthy', requireManagedDevice: true, maxRiskScore: 40, maxSessionAgeMinutes: 240 } },
  },
  {
    id: 'contractor-browser', name: 'Contractor browser-only access', recommendedFor: 'Low-sensitivity web apps used by third parties',
    description: 'MFA required; unmanaged devices are allowed but only through an isolated browser.',
    draft: { enabled: true, mode: 'enforce', effect: 'allow', priority: 120, conditions: { minAuthStrength: 'mfa', device: 'registered', allowUnmanagedViaIsolation: true }, obligations: {} },
  },
  {
    id: 'read-only-auditors', name: 'Read-only access', recommendedFor: 'Auditors, support staff',
    description: 'MFA required, read-only actions only.',
    draft: { enabled: true, mode: 'enforce', effect: 'allow', priority: 110, conditions: { minAuthStrength: 'mfa' }, obligations: { readOnly: true } },
  },
  {
    id: 'geo-block', name: 'Block high-risk locations', recommendedFor: 'Tenant-wide guardrail',
    description: 'Deny access from embargoed or unexpected countries (mandatory requirement).',
    draft: { enabled: true, mode: 'enforce', effect: 'deny', priority: 10, conditions: { blockedCountries: ['KP', 'IR', 'SY', 'CU'] } },
  },
];
