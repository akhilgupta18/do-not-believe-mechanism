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
 *     [from <CC>[, <CC>]] [except from <CC>[, <CC>]] [during business hours] [read-only] [in monitor mode]
 */

export type PolicyDraft = Omit<Policy, 'id'>;

export interface NamedRef {
  id: string;
  name: string;
}

export interface ParseResult {
  ok: boolean;
  draft?: PolicyDraft;
  /** Fragments the parser understood, for the "here's what I understood" preview. */
  understood: string[];
  /** Words referencing unknown groups/apps or unrecognised phrases. */
  warnings: string[];
}

/** Where the list of apps ends and the conditions begin. */
const QUALIFIER = / (except from|from|with|during|read[- ]only|in monitor mode|using|on)\b/i;
const plain = (s: string) => s.normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
/** Letters and digits of any script: "Ops 上海" is not "Ops 北京". */
/** ISO 3166-1. Not Intl.DisplayNames: it also knows regions and retired codes (EU, UN, SU), which no country header ever carries. */
const COUNTRIES = new Set(
  (
    'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ ' +
    'DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP ' +
    'KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM ' +
    'PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ ' +
    'UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW'
  ).split(' '),
);
export const isCountry = (code: string) => COUNTRIES.has(code.toUpperCase());
const norm = (s: string) =>
  plain(s)
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ')
    .trim();

const short = (n: string) => n.replace(/^the /, '').replace(/ (group|team|app|application)s?$/, '');
/** The name as written, then without punctuation, then without "the … team". Several: they fit equally well. */
const exact = (raw: string, refs: NamedRef[]): NamedRef[] => {
  const n = norm(raw);
  if (!n) return [];
  return (
    [
      refs.filter((r) => plain(r.name) === plain(raw)),
      refs.filter((r) => norm(r.name) === n),
      refs.filter((r) => norm(r.name) === short(n)),
    ].find((x) => x.length) ?? []
  );
};
interface Resolved {
  found: NamedRef[];
  warnings: string[];
  partial: string[];
}

/**
 * Which groups, people or apps a list of names means. Exact names first, of every kind together: "Sam" is the person called Sam,
 * not the group Sampling Partners. A name may hold the words that separate a list ("R&D", "Sales and Marketing"): the longest
 * run that is a name wins, unless its parts are names too. Then nobody can tell what was meant, and it is asked.
 */
function resolve(text: string, refs: NamedRef[], what: string): Resolved {
  const out: Resolved = { found: [], warnings: [], partial: [] };
  const add = (r: NamedRef) => {
    if (!out.found.includes(r)) out.found.push(r);
  };
  const bits = text.split(/( ?(?:,|\band\b|&) ?)/i); // names at even places, separators between them
  for (let i = 0; i < bits.length;) {
    if (!bits[i]!.trim()) {
      i += 2;
      continue;
    }
    let j = bits.length - 1;
    while (j > i && !exact(bits.slice(i, j + 1).join(''), refs).length) j -= 2;
    const raw = bits
      .slice(i, j + 1)
      .join('')
      .trim();
    const hits = exact(raw, refs);
    const parts = bits.slice(i, j + 1).filter((_x, k) => k % 2 === 0);
    if (hits.length > 1)
      out.warnings.push(
        `"${raw}" is the name of several: ${hits.map((h) => h.name).join(', ')}. Choose the right one in the form below.`,
      );
    else if (hits.length && j > i && parts.every((x) => exact(x, refs).length))
      out.warnings.push(
        `"${raw}" can mean one ${what} with this name or ${parts.length} of them. Choose in the form below.`,
      );
    else if (hits.length) add(hits[0]!);
    else {
      // An UNAMBIGUOUS abbreviation ("Payr" → Payroll), never of one or two letters. Never a longer phrase that merely starts
      // with a known name ("Engineering Contractors" is not "Engineering").
      const s = short(norm(raw));
      const starts = s.length < 3 ? [] : refs.filter((r) => norm(r.name).startsWith(s));
      if (starts.length === 1) {
        add(starts[0]!);
        out.partial.push(`"${raw}" → ${starts[0]!.name}`);
      } else out.warnings.push(`Unknown ${what} "${raw}".`);
    }
    i = j + 2;
  }
  return out;
}

const splitList = (s: string) =>
  s
    .split(/,|\b(?:and|or)\b|&|\//i)
    .map((x) => x.trim())
    .filter(Boolean);

export function parseNaturalPolicy(
  text: string,
  refs: { groups: NamedRef[]; apps: NamedRef[]; users?: NamedRef[] },
): ParseResult {
  const understood: string[] = [];
  const warnings: string[] = [];
  // One space between words from here on: a pattern that may take any number of them needs seconds for a long run of spaces.
  const t = text.replace(/\s+/g, ' ').trim().replace(/\.$/, '').trim();
  // Two fixed patterns, one after the other: a single one with "anything" twice tries every pair of places in a long text.
  const first = /^(?:allow|grant|permit|deny|block) /i.exec(t)?.[0];
  const said = first ? t.slice(first.length) : '';
  const verb = / (?:to )?(?:access|use|reach) /i.exec(said);
  if (!first || !verb) {
    return {
      ok: false,
      understood,
      warnings: ['Start with "Allow <group> to access <app> …" or "Deny <group> to access <app> …".'],
    };
  }
  const effect = /^(?:deny|block) $/i.test(first) ? 'deny' : 'allow';
  understood.push(effect === 'allow' ? 'Effect: allow' : 'Effect: deny');

  // Split the target portion from trailing qualifiers.
  const rest = said.slice(verb.index + verb[0].length);
  // An app may be called "Notes on Call": a word inside the whole name of a known app doesn't end the list of apps.
  const names = refs.apps
    .map((x) => x.name.trim())
    .filter((x) => QUALIFIER.test(x))
    .flatMap((x) => {
      const at = rest.toLowerCase().indexOf(x.toLowerCase());
      const whole = at >= 0 && !/[\p{L}\p{N}]/u.test((rest[at - 1] ?? ' ') + (rest[at + x.length] ?? ' '));
      return whole ? [[at, at + x.length] as const] : [];
    });
  const qIdx =
    [...rest.matchAll(new RegExp(QUALIFIER, 'gi'))].find((m) => !names.some(([a, b]) => m.index >= a && m.index < b))
      ?.index ?? -1;
  const appPart = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const asWritten = qIdx >= 0 ? rest.slice(qIdx) : '';
  const qualifiers = asWritten.toLowerCase();

  // Subjects
  const subjText = said.slice(0, verb.index);
  const subjects: Policy['subjects'] = {};
  if (/^(everyone|all users|anyone)$/i.test(subjText.trim())) {
    subjects.everyone = true;
    understood.push('Who: everyone');
  } else {
    const groups = new Set(refs.groups);
    const r = resolve(subjText, [...refs.groups, ...(refs.users ?? [])], 'group or user');
    const g = r.found.filter((x) => groups.has(x));
    const u = r.found.filter((x) => !groups.has(x));
    if (g.length) {
      subjects.groups = g.map((x) => x.id);
      understood.push(`Who: ${g.map((x) => x.name).join(', ')}`);
    }
    if (u.length) {
      subjects.users = u.map((x) => x.id);
      understood.push(`Users: ${u.map((x) => x.name).join(', ')}`);
    }
    for (const x of r.partial) understood.push(`Matched ${x} (check this is the one you meant)`);
    warnings.push(...r.warnings);
  }

  // Targets
  const targets: Policy['targets'] = {};
  const appTxt = appPart.trim();
  const sensM = /^(all\s+)?(low|medium|high|critical)([- ]sensitivity)?\s+app(lication)?s?$/i.exec(appTxt);
  if (/^(all apps|all applications|everything|any app)$/i.test(appTxt)) {
    targets.all = true;
    understood.push('Apps: all applications');
  } else if (sensM) {
    targets.sensitivities = [sensM[2]!.toLowerCase() as Sensitivity];
    understood.push(`Apps: all ${sensM[2]} sensitivity apps`);
  } else {
    const a = resolve(appTxt, refs.apps, 'application');
    if (a.found.length) {
      targets.applications = a.found.map((x) => x.id);
      understood.push(`Apps: ${a.found.map((x) => x.name).join(', ')}`);
    }
    warnings.push(...a.warnings);
    for (const x of a.partial) understood.push(`Matched ${x} (check this is the app you meant)`);
  }

  // Conditions
  const conditions: PolicyConditions = {};
  if (/managed/.test(qualifiers)) {
    conditions.requireManagedDevice = true;
    understood.push('Device: must be managed');
  }
  if (/\bhealthy\b/.test(qualifiers)) {
    conditions.device = 'healthy';
    understood.push('Device posture: healthy');
  } else if (/compliant/.test(qualifiers)) {
    conditions.device = 'healthy_or_warning';
    understood.push('Device posture: healthy or warning');
  } else if (/registered/.test(qualifiers)) {
    conditions.device = 'registered';
    understood.push('Device: registered');
  }
  if (/phishing[- ]resistant|security key|passkey|webauthn|fido/.test(qualifiers)) {
    conditions.minAuthStrength = 'phishing_resistant';
    understood.push('Sign-in: phishing-resistant MFA');
  } else if (/\bmfa\b|multi[- ]factor|2fa/.test(qualifiers)) {
    conditions.minAuthStrength = 'mfa';
    understood.push('Sign-in: MFA');
  }
  // Every "from XX" in the sentence: "from KP and from IR" names two countries.
  const places = [
    ...rest.matchAll(/(except\s+)?from\s+((?:[A-Z]{2})(?:\s*(?:, ?(?:and|or)\b|,|&|\/|and|or)\s*[A-Z]{2})*)\b(?!\w)/g),
  ];
  const cc = places[0];
  if (places.some((x) => !x[1] !== !cc![1]))
    warnings.push('"from" and "except from" in one sentence are not understood: write two policies.');
  else if (cc) {
    const list = [...new Set(places.flatMap((x) => splitList(x[2]!)).map((x) => x.toUpperCase()))];
    // A deny's conditions are requirements (the deny applies when one fails), so "except" flips the list either way:
    //   Allow … from DE          → only from DE        Allow … except from KP  → never from KP
    //   Block … from KP          → required: not KP    Block … except from DE  → required: from DE (blocked elsewhere)
    if (!!cc[1] !== (effect === 'deny')) {
      conditions.blockedCountries = list;
      understood.push(`Location: not from ${list.join(', ')}`);
    } else {
      conditions.allowedCountries = list;
      understood.push(
        effect === 'deny'
          ? `Location: blocked unless from ${list.join(', ')}`
          : `Location: only from ${list.join(', ')}`,
      );
    }
  }
  if (cc) {
    // "from KP, ir": the second one would be dropped without a word.
    for (const x of rest.matchAll(
      /from\s+([A-Za-z]{2}(?:\s*(?:, ?(?:and|or)\b|,|&|\/|and|or)\s*[A-Za-z]{2})+)\b(?!\w)/g,
    ))
      for (const c of splitList(x[1]!))
        if (c !== c.toUpperCase())
          warnings.push(`"${c}" was not used. Country codes are written in capitals: ${c.toUpperCase()}.`);
    for (const c of [...(conditions.blockedCountries ?? []), ...(conditions.allowedCountries ?? [])]) {
      if (c === 'UK') warnings.push('"UK" is not the code of the United Kingdom: write GB.');
      else if (c === 'EU') warnings.push('"EU" is not a country: name the countries, such as "from DE, FR, IT".');
      else if (!isCountry(c)) warnings.push(`"${c}" is not a country code.`);
    }
  }
  // Country codes are capitals ("from DE"): "from de" (or "from my laptop") is not read as a country, and is said so.
  const lowerCc = !cc && /\bfrom\s+[a-z]{2}(?:\s*(?:, ?(?:and|or)\b|,|&|\/|and|or)\s*[a-z]{2})*\b(?!\w)/.exec(rest);
  if (lowerCc)
    warnings.push(
      `"${lowerCc[0]}" was not used. If you meant a country, write its code in capitals: "from ${lowerCc[0]
        .slice(4)
        .trim()
        .replace(/\b[a-z]{2}\b/g, (x) => x.toUpperCase())}".`,
    );
  if (/business hours|working hours|office hours/.test(qualifiers)) {
    conditions.timeWindow = { days: [1, 2, 3, 4, 5], startHour: 8, endHour: 18, timezone: 'UTC' };
    understood.push('Time: weekdays 08:00–18:00 UTC');
  }
  // In a block, requirements say when it does NOT apply. "Block ... during business hours" would come out as the opposite.
  if (
    effect === 'deny' &&
    (conditions.timeWindow || conditions.device || conditions.requireManagedDevice || conditions.minAuthStrength)
  ) {
    warnings.push(
      'A block can name countries, but not hours, devices or sign-in: those would say when access stays possible. Write it the other way round ("Allow ... from managed devices"), or set the requirements in the form below.',
    );
  }
  if (
    /\bdevices?\b|\blaptops?\b|\bcomputers?\b/.test(qualifiers) &&
    !conditions.device &&
    !conditions.requireManagedDevice
  )
    warnings.push('Which devices? Write "from registered devices", "from healthy devices" or "from managed devices".');
  const obligations: Policy['obligations'] = {};
  if (/read[- ]only/.test(qualifiers)) {
    obligations.readOnly = true;
    understood.push('Access: read-only');
  }
  if (/browser isolation|isolated browser/.test(qualifiers)) {
    obligations.browserIsolation = true;
    understood.push('Access: isolated browser');
  }
  if (effect === 'deny' && (obligations.readOnly || obligations.browserIsolation))
    warnings.push(
      'A block refuses everything. For read-only or isolated access, write what is allowed: "Allow ... read-only".',
    );
  const mode = /monitor mode|log[- ]only|dry[- ]run/.test(qualifiers) ? 'monitor' : 'enforce';
  if (mode === 'monitor') understood.push('Mode: monitor (log only)');
  // Anything left over was NOT understood: say so instead of silently dropping it ("on weekdays only").
  // Only the countries that were understood (or named in a warning above): "from no managed devices" must not lose its "no".
  let left = qualifiers;
  for (const used of [...places.map((x) => x[0]), ...(lowerCc ? [lowerCc[0]] : [])])
    left = left.replace(used.toLowerCase(), ' ');
  const leftover = left
    .replace(
      /phishing[- ]resistant|security keys?|passkeys?|webauthn|fido|\bmfa\b|multi[- ]factor|2fa|business hours|working hours|office hours|read[- ]only|browser isolation|isolated browser|monitor mode|log[- ]only|dry[- ]run|managed|healthy|compliant|registered/g,
      ' ',
    )
    .replace(
      /\b(from|with|during|using|on|and|or|the|a|an|in|devices?|posture|sign[- ]in|mode|access|only|their|its|via)\b/g,
      ' ',
    )
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ') // of any script: what isn't understood must be said, also "из офиса"
    .trim();
  if (leftover) warnings.push(`Not understood: "${leftover}". Remove it or set it in the form below.`);

  // "IN" is India, "in" a filler word that is taken out above. In capitals it must not disappear without a word.
  let capitals = asWritten;
  for (const x of places) capitals = capitals.replace(x[0], ' ');
  if (/\bIN\b/.test(capitals))
    warnings.push('"IN" was not used. If you mean India, write "from IN"; if you mean the word, write "in".');

  const hasSubject = !!(subjects.everyone || subjects.groups?.length || subjects.users?.length);
  const hasTarget = !!(targets.all || targets.applications?.length || targets.sensitivities?.length);
  if (!hasSubject) warnings.push('No known group, user or "everyone" was recognised.');
  if (!hasTarget) warnings.push('No known application was recognised.');
  const ok = hasSubject && hasTarget && warnings.length === 0;
  return {
    ok,
    understood,
    warnings,
    draft: {
      name: t.length > 80 ? `${t.slice(0, 77)}...` : t,
      description: t,
      enabled: true,
      mode,
      effect,
      priority: effect === 'deny' ? 10 : 100,
      subjects,
      targets,
      conditions,
      obligations,
    },
  };
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/** What a rule asks of the person, their device and the moment, one phrase each. */
export function describeRequirements(c: PolicyConditions): string[] {
  const q: string[] = [];
  if (c.requireManagedDevice) q.push('from managed devices');
  if (c.device === 'healthy') q.push('with a healthy device posture');
  else if (c.device === 'healthy_or_warning') q.push('with a compliant device');
  else if (c.device === 'registered') q.push('from registered devices');
  if (c.minAuthStrength === 'password') q.push('with a password or stronger');
  if (c.minAuthStrength === 'mfa') q.push('with MFA');
  if (c.minAuthStrength === 'phishing_resistant') q.push('with phishing-resistant MFA');
  if (c.allowedCountries?.length) q.push(`from ${c.allowedCountries.join(', ')}`);
  if (c.blockedCountries?.length) q.push(`except from ${c.blockedCountries.join(', ')}`);
  if (c.timeWindow)
    q.push(
      `between ${c.timeWindow.startHour}:00 and ${c.timeWindow.endHour}:00 ${c.timeWindow.timezone}${new Set(c.timeWindow.days).size < 7 ? ` on ${[...new Set(c.timeWindow.days)].map((d) => DAYS[d]).join('/')}` : ''}`,
    );
  if (c.maxRiskScore !== undefined) q.push(`when risk score ≤ ${c.maxRiskScore}`);
  if (c.maxSessionAgeMinutes !== undefined) q.push(`within ${c.maxSessionAgeMinutes} min of signing in`);
  return q;
}

/** Structured → plain English. Used for policy cards and explanation previews. */
export function describePolicy(
  p: Pick<Policy, 'effect' | 'subjects' | 'targets' | 'conditions' | 'obligations' | 'mode'> &
    Pick<Partial<Policy>, 'actions'>,
  refs: { groups: NamedRef[]; apps: NamedRef[]; users?: NamedRef[]; agents?: NamedRef[] },
): string {
  const nm = (ids: string[] | undefined, list: NamedRef[] = []) =>
    (ids ?? []).map((id) => list.find((x) => x.id === id)?.name ?? 'unknown').join(', ');
  const agentWho = p.subjects.allAgents
    ? 'all agents'
    : p.subjects.agents?.length
      ? `agent${p.subjects.agents.length > 1 ? 's' : ''} ${nm(p.subjects.agents, refs.agents)}`
      : '';
  const who =
    agentWho ||
    (p.subjects.everyone
      ? 'everyone'
      : [
          nm(p.subjects.groups, refs.groups),
          nm(p.subjects.users, refs.users),
          ...(p.subjects.roles ?? []).map((r) => `role ${r}`),
        ]
          .filter(Boolean)
          .join(', ') || 'nobody');
  const what = p.targets.all
    ? 'all applications'
    : [
        p.targets.sensitivities?.length ? `all ${p.targets.sensitivities.join('/')} sensitivity apps` : '',
        nm(p.targets.applications, refs.apps),
      ]
        .filter(Boolean)
        .join(', ') || 'no applications';
  const c = p.conditions;
  const q = describeRequirements(c);
  const asks = q.length > 0;
  if (c.allowUnmanagedViaIsolation) q.push('(other devices: isolated browser, low-sensitivity apps only)');
  const required = asks ? q.length : 0; // up to here: requirements; from here: how access is given
  if (c.apiRules?.methods?.length) q.push(`using ${c.apiRules.methods.join('/')}`);
  if (c.apiRules?.pathPrefixes?.length) q.push(`on ${c.apiRules.pathPrefixes.join(', ')}`);
  if (c.sourceIpRanges?.length) q.push(`from ${c.sourceIpRanges.join(', ')}`);
  if (c.delegatedOnly) q.push('only on behalf of a user who delegated access');
  if (p.obligations?.requestsPerMinute) q.push(`(≤ ${p.obligations.requestsPerMinute} requests/min)`);
  if (p.obligations?.approval) q.push('(a person approves every change)');
  if (p.obligations?.readOnly) q.push('(read-only)');
  if (p.obligations?.browserIsolation) q.push('(isolated browser)');
  const tools = p.obligations?.mcp?.tools.map((x) => x.name);
  if (tools)
    q.push(
      `(MCP tools: ${tools.slice(0, 5).join(', ')}${tools.length > 5 ? ` and ${tools.length - 5} more` : ''}${p.obligations?.mcp?.tools.some((x) => x.onlyListedArgs || Object.keys(x.args ?? {}).length) ? ', with rules for their arguments' : ''}${p.obligations?.mcp?.resources ? '; all resources' : ''}${p.obligations?.mcp?.prompts ? '; all prompts' : ''})`,
    );
  const VERB = { connect: 'opening', read: 'reading', write: 'changing things', admin: 'administration' } as const;
  const only = p.actions?.length ? ` (only for ${p.actions.map((x) => VERB[x]).join(', ')})` : '';
  if (p.effect === 'deny' && agentWho) {
    // Agent denies: API rules are the deny's scope; everything else is a requirement ("deny unless").
    const scope = [
      c.apiRules?.methods?.length ? `using ${c.apiRules.methods.join('/')}` : '',
      c.apiRules?.pathPrefixes?.length ? `on ${c.apiRules.pathPrefixes.join(', ')}` : '',
    ].filter(Boolean);
    const reqs = q.filter((x) => !scope.includes(x) && !x.startsWith('('));
    const s = `Deny ${who} → ${what}${only}${scope.length ? ` for calls ${scope.join(' ')}` : ''}${reqs.length ? `, unless all requirements are met: ${reqs.join(' ')}` : ''}.`;
    return p.mode === 'monitor' ? `[Monitor only] ${s}` : s;
  }
  // Only requirements can lift a block; an obligation in one changes nothing.
  const reqs = p.effect === 'allow' ? q : q.slice(0, required);
  const verb = p.effect === 'allow' ? 'Allow' : reqs.length ? 'Deny, unless all requirements are met:' : 'Deny';
  const s =
    p.effect === 'allow'
      ? `${verb} ${who} to access ${what}${only}${q.length ? ' ' + q.join(' ') : ''}.`
      : `${verb} ${who} → ${what}${only}${reqs.length ? ' ' + reqs.join(' ') : ''}.`;
  return p.mode === 'monitor' ? `[Monitor only] ${s}` : s;
}

export interface PolicyTemplate {
  id: string;
  name: string;
  description: string;
  recommendedFor: string;
  draft: Omit<PolicyDraft, 'subjects' | 'targets' | 'name'>;
}

export const POLICY_TEMPLATES: PolicyTemplate[] = [
  {
    id: 'standard-workforce',
    name: 'Standard workforce access',
    recommendedFor: 'Most internal tools',
    description: 'Group members can access the app from registered devices with MFA.',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 100,
      conditions: { minAuthStrength: 'mfa', device: 'registered' },
    },
  },
  {
    id: 'sensitive-managed',
    name: 'Sensitive app — managed & healthy device',
    recommendedFor: 'Source code, finance, HR, production consoles',
    description: 'Requires MFA, a company-managed device and a healthy posture.',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 100,
      conditions: { minAuthStrength: 'mfa', device: 'healthy', requireManagedDevice: true, maxRiskScore: 60 },
    },
  },
  {
    id: 'admin-phishing-resistant',
    name: 'Privileged / admin access',
    recommendedFor: 'SSH bastions, databases, Kubernetes',
    description: 'Phishing-resistant MFA, managed healthy device, short sessions, low risk.',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 50,
      conditions: {
        minAuthStrength: 'phishing_resistant',
        device: 'healthy',
        requireManagedDevice: true,
        maxRiskScore: 40,
        maxSessionAgeMinutes: 240,
      },
    },
  },
  {
    id: 'contractor-browser',
    name: 'Contractor browser-only access',
    recommendedFor: 'Low-sensitivity web apps used by third parties',
    description: 'MFA required; unmanaged devices are allowed but only through an isolated browser.',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 120,
      conditions: { minAuthStrength: 'mfa', device: 'registered', allowUnmanagedViaIsolation: true },
      obligations: {},
    },
  },
  {
    id: 'read-only-auditors',
    name: 'Read-only access',
    recommendedFor: 'Auditors, support staff',
    description: 'MFA required, read-only actions only.',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 110,
      conditions: { minAuthStrength: 'mfa' },
      obligations: { readOnly: true },
    },
  },
  {
    id: 'geo-block',
    name: 'Block high-risk locations',
    recommendedFor: 'Tenant-wide guardrail',
    description: 'Deny access from embargoed or unexpected countries (mandatory requirement).',
    draft: {
      enabled: true,
      mode: 'enforce',
      effect: 'deny',
      priority: 10,
      conditions: { blockedCountries: ['KP', 'IR', 'SY', 'CU'] },
    },
  },
];
