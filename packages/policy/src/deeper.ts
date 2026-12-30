/**
 * Deeper device checks (roadmap item 6). All off by default. The device agent collects ONLY what is switched on here
 * (the control plane tells it at every check-in), so a check nobody uses never leaves anyone's computer.
 */
export const DEEPER_CHECKS = [
  'securityUpdates',
  'restart',
  'screenLock',
  'localAdmins',
  'appProtection',
  'secureBoot',
  'requiredSoftware',
  'forbiddenSoftware',
  'knownBadFiles',
  'startupEntries',
] as const;
export type DeeperCheck = (typeof DEEPER_CHECKS)[number];
export type CheckLevel = 'off' | 'warn' | 'block';
export const DEEPER_OS = ['linux', 'macos', 'windows'] as const;

export interface DeeperProfile {
  /** Computers the checks apply to. Only Linux has collectors so far: others report "could not be checked". */
  os: (typeof DEEPER_OS)[number][];
  /** graceDays: how long updates (or a restart) may wait. Fixes come out almost daily; nobody installs them the same minute. */
  securityUpdates: { level: CheckLevel; graceDays: number };
  restart: { level: CheckLevel; graceDays: number };
  screenLock: { level: CheckLevel; maxMinutes: number };
  localAdmins: { level: CheckLevel; allowed: string[] };
  appProtection: { level: CheckLevel };
  secureBoot: { level: CheckLevel };
  /** Names of packages, apps or programs; * stands for any characters (SOFTWARE_NAME). */
  requiredSoftware: { level: CheckLevel; names: string[] };
  forbiddenSoftware: { level: CheckLevel; names: string[] };
  /** Files on the organization's own list of SHA-256 values (kept apart from the profile: it can be long). */
  knownBadFiles: { level: CheckLevel };
  /** Programs that newly start by themselves. Never blocks: most of them are somebody's ordinary work. */
  startupEntries: { level: Exclude<CheckLevel, 'block'> };
  /** Set by the server when the profile changes: agents need a check-in or two before they can answer. */
  since?: string;
}
export const DEFAULT_DEEPER: DeeperProfile = {
  os: ['linux'],
  securityUpdates: { level: 'off', graceDays: 7 },
  restart: { level: 'off', graceDays: 7 },
  screenLock: { level: 'off', maxMinutes: 15 },
  localAdmins: { level: 'off', allowed: [] },
  appProtection: { level: 'off' },
  secureBoot: { level: 'off' },
  requiredSoftware: { level: 'off', names: [] },
  forbiddenSoftware: { level: 'off', names: [] },
  knownBadFiles: { level: 'off' },
  startupEntries: { level: 'off' },
};

export const SHA256 = /^[0-9a-f]{64}$/;
/** Longest list of known-bad files an organization can keep; agents hold all of it. */
export const MAX_BAD_FILES = 5000;
export const STARTUP_KINDS = [
  'system service',
  'user service',
  'scheduled job',
  'sign-in program',
  'start script',
] as const;
/** path: "~" stands for the person's own folder. sha256: of the entry's text, so a changed entry is a new one. */
export interface StartupEntry {
  kind: (typeof STARTUP_KINDS)[number];
  path: string;
  sha256: string;
  changed?: boolean;
  runs?: string;
}

/** At least three real characters: "*" alone would match everything. */
export const SOFTWARE_NAME = /^(?=(?:[^A-Za-z0-9]*[A-Za-z0-9]){3})[\w.+*@-]{3,64}$/;

/** What an agent reports. null = it could not find out (and `note` says why); a missing key = not reported (yet). */
export interface DeviceHealth {
  /** since: when the server first saw updates (a needed restart) waiting; set by the server, never by the agent. */
  securityUpdates?: { pending: number | null; note?: string; since?: string };
  restart?: { needed: boolean | null; note?: string; since?: string };
  screenLock?: { locks: boolean | null; afterMinutes?: number; note?: string };
  localAdmins?: { accounts: { name: string; via: string }[] | null; note?: string };
  appProtection?: { on: boolean | null; note?: string };
  secureBoot?: { on: boolean | null; note?: string };
  /**
   * Answers to the organization's own names only, never a list of what else is there. checked: the names this answer is
   * about (they may have changed since). null = could not be looked up.
   */
  requiredSoftware?: { checked: string[]; missing: string[] | null; note?: string };
  forbiddenSoftware?: { checked: string[]; found: { name: string; via: string }[] | null; note?: string };
  /** Only files on the organization's list. label: the server's, from that list. */
  /** unfinished: a first search through many files goes on; unfinishedSince is the server's. */
  knownBadFiles?: {
    found: { sha256: string; path: string; label?: string }[] | null;
    unfinished?: true;
    unfinishedSince?: string;
    note?: string;
  };
  /** Only entries that came after the agent's first look (baselineAt) and that nobody approved. */
  /** more: how many entries there are beyond the ones listed. */
  startupEntries?: { added: StartupEntry[] | null; more?: number; baselineAt?: string; note?: string };
}

/** The checks an agent on this operating system should answer. */
export const wantedChecks = (p: DeeperProfile | undefined, osType: string): DeeperCheck[] =>
  p && (p.os as string[]).includes(osType)
    ? DEEPER_CHECKS.filter((k) => p[k].level !== 'off' && (!isSoftware(k) || p[k].names.length > 0))
    : [];
const isSoftware = (k: DeeperCheck): k is 'requiredSoftware' | 'forbiddenSoftware' =>
  k === 'requiredSoftware' || k === 'forbiddenSoftware';
/** What the agent should look for; only with the software checks on. */
export const softwareRules = (
  p: DeeperProfile | undefined,
  osType: string,
): { required: string[]; forbidden: string[] } => {
  const want = wantedChecks(p, osType);
  return {
    required: want.includes('requiredSoftware') ? p!.requiredSoftware.names : [],
    forbidden: want.includes('forbiddenSoftware') ? p!.forbiddenSoftware.names : [],
  };
};
/** An agent may only speak about names it was asked about: anything else it sends is dropped. */
export function onlyAskedSoftware(h: DeviceHealth, p: DeeperProfile | undefined): DeviceHealth {
  const out = { ...h };
  const keep = (names: string[]) => (n: string) => names.includes(n);
  if (h.requiredSoftware && p) {
    const ok = keep(p.requiredSoftware.names);
    out.requiredSoftware = {
      ...h.requiredSoftware,
      checked: h.requiredSoftware.checked.filter(ok),
      missing: h.requiredSoftware.missing?.filter(ok) ?? null,
    };
  }
  if (h.forbiddenSoftware && p) {
    const ok = keep(p.forbiddenSoftware.names);
    out.forbiddenSoftware = {
      ...h.forbiddenSoftware,
      checked: h.forbiddenSoftware.checked.filter(ok),
      found: h.forbiddenSoftware.found?.filter((f) => ok(f.name)) ?? null,
    };
  }
  return out;
}

/** Which checks would ask less after this change ? Loosening a protection needs a recent sign-in, and is alerted. */
export function loosenedChecks(was: DeeperProfile | undefined, now: DeeperProfile | undefined): (DeeperCheck | 'os')[] {
  if (!was || !now) return was ? DEEPER_CHECKS.filter((k) => was[k].level !== 'off') : [];
  const strict = { off: 0, warn: 1, block: 2 } as const;
  const lost = (a: string[], b: string[]) => a.some((x) => !b.includes(x));
  const on = DEEPER_CHECKS.filter((k) => was[k].level !== 'off');
  const less: Partial<Record<DeeperCheck, boolean>> = {
    securityUpdates: now.securityUpdates.graceDays > was.securityUpdates.graceDays,
    restart: now.restart.graceDays > was.restart.graceDays,
    screenLock: now.screenLock.maxMinutes > was.screenLock.maxMinutes,
    localAdmins: lost(now.localAdmins.allowed, was.localAdmins.allowed),
    requiredSoftware: lost(was.requiredSoftware.names, now.requiredSoftware.names),
    forbiddenSoftware: lost(was.forbiddenSoftware.names, now.forbiddenSoftware.names),
  };
  return [
    ...on.filter((k) => strict[now[k].level] < strict[was[k].level] || less[k]),
    ...(on.length && lost(was.os, now.os) ? ['os' as const] : []),
  ];
}

export interface DeeperResult {
  key: DeeperCheck;
  passed: boolean;
  severity: 'blocking' | 'advisory';
  message: string;
  remediation?: string;
}

/** Time for agents to report a check that was just switched on (they check in every 5 minutes). */
export const REPORT_GRACE_MINUTES = 30;
/** Time for a search through a lot of files (or a slow disk) before "not finished" counts as failed. */
export const SEARCH_GRACE_HOURS = 24;
export const searchGoesOn = (v: DeviceHealth['knownBadFiles'], now: Date): boolean =>
  !!v?.unfinished && now.getTime() - new Date(v.unfinishedSince ?? now).getTime() < SEARCH_GRACE_HOURS * 3_600_000;
const NAME: Record<DeeperCheck, string> = {
  securityUpdates: 'Security updates',
  restart: 'A pending restart',
  screenLock: 'The screen lock',
  localAdmins: 'Administrator accounts',
  appProtection: 'Application protection',
  secureBoot: 'Secure Boot',
  requiredSoftware: 'Required software',
  forbiddenSoftware: 'Forbidden software',
  knownBadFiles: 'Known-bad files',
  startupEntries: 'New startup entries',
};
const days = (since: string | undefined, now: Date) =>
  since ? Math.max(0, Math.floor((now.getTime() - new Date(since).getTime()) / 86_400_000)) : 0;
const some = (xs: string[]) => xs.slice(0, 5).join(', ') + (xs.length > 5 ? ` and ${xs.length - 5} more` : '');
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

export function evaluateDeeper(
  p: DeeperProfile | undefined,
  osType: string,
  h: DeviceHealth | null | undefined,
  now: Date,
): DeeperResult[] {
  const settling = !!p?.since && now.getTime() - new Date(p.since).getTime() < REPORT_GRACE_MINUTES * 60_000;
  return wantedChecks(p, osType).map((key): DeeperResult => {
    const severity =
      p![key].level === 'block' && key !== 'startupEntries' ? ('blocking' as const) : ('advisory' as const);
    const no = (message: string, remediation: string): DeeperResult => ({
      key,
      passed: false,
      severity,
      message,
      remediation,
    });
    const ok = (message: string): DeeperResult => ({ key, passed: true, severity, message });
    const unknown = (note?: string) =>
      no(
        `${NAME[key]} could not be checked${note ? `: ${note}` : ''}`,
        'Make sure the device agent is up to date and runs as a system service. Contact IT if this stays.',
      );
    const late = (sinceWhen: string | undefined, grace: number) => {
      const d = days(sinceWhen, now);
      return { over: d >= grace, text: d === 0 ? 'since today' : `for ${plural(d, 'day')}` };
    };
    // New names the agent has not looked for yet: the same as not reported.
    const unasked = isSoftware(key) && h?.[key] && p![key].names.some((n) => !h[key]!.checked.includes(n));
    if (!h || h[key] === undefined || unasked) {
      // Switched on a moment ago: say so, without shutting people out before their agent could answer.
      return {
        ...no(
          `${NAME[key]} has not been reported yet`,
          'The device agent reports it at its next check-in. If this stays, update the device agent.',
        ),
        severity: settling ? 'advisory' : severity,
      };
    }
    switch (key) {
      case 'securityUpdates': {
        const v = h.securityUpdates!;
        if (v.pending === null) return unknown(v.note);
        if (v.pending === 0) return ok('All security updates are installed');
        const l = late(v.since, p!.securityUpdates.graceDays);
        const what = `${plural(v.pending, 'security update')} waiting ${l.text}`;
        return l.over
          ? no(
              `${what} (at most ${plural(p!.securityUpdates.graceDays, 'day')} allowed)`,
              'Install the waiting updates, then re-run the posture check.',
            )
          : ok(`${what} (${plural(p!.securityUpdates.graceDays, 'day')} allowed)`);
      }
      case 'restart': {
        const v = h.restart!;
        if (v.needed === null) return unknown(v.note);
        if (!v.needed) return ok('No restart is needed');
        const l = late(v.since, p!.restart.graceDays);
        const what = `A restart has been needed ${l.text} to finish installing updates`;
        return l.over
          ? no(`${what} (at most ${plural(p!.restart.graceDays, 'day')} allowed)`, 'Restart your computer.')
          : ok(`${what} (${plural(p!.restart.graceDays, 'day')} allowed)`);
      }
      case 'screenLock': {
        const v = h.screenLock!;
        const max = p!.screenLock.maxMinutes;
        if (v.locks === null) return unknown(v.note);
        const fix = `Turn on the automatic screen lock, after at most ${plural(max, 'minute')}.`;
        if (!v.locks) return no('The screen does not lock by itself', fix);
        if (v.afterMinutes !== undefined && v.afterMinutes > max)
          return no(`The screen locks after ${plural(v.afterMinutes, 'minute')} (at most ${max} allowed)`, fix);
        return ok(
          v.afterMinutes === undefined
            ? (v.note ?? 'The screen locks by itself')
            : `The screen locks after ${plural(v.afterMinutes, 'minute')}`,
        );
      }
      case 'localAdmins': {
        const v = h.localAdmins!;
        if (v.accounts === null) return unknown(v.note);
        const allowed = new Set(p!.localAdmins.allowed.map((x) => x.toLowerCase()));
        const extra = v.accounts.filter((a) => !allowed.has(a.name.toLowerCase()));
        if (!extra.length)
          return ok(
            v.accounts.length
              ? 'Only approved accounts have administrator rights'
              : 'No extra account has administrator rights',
          );
        return no(
          `Accounts with administrator rights that are not approved: ${some(extra.map((a) => `${a.name} (${a.via})`))}`,
          'Ask IT to approve the account or to remove its administrator rights.',
        );
      }
      case 'appProtection': {
        const v = h.appProtection!;
        if (v.on === null) return unknown(v.note);
        return v.on
          ? ok(`Application protection is on${v.note ? ` (${v.note})` : ''}`)
          : no(
              `Application protection is off${v.note ? `: ${v.note}` : ''}`,
              osType === 'linux'
                ? 'Turn on AppArmor or SELinux in enforcing mode. Contact IT for help.'
                : 'Turn on the built-in protection of your operating system.',
            );
      }
      case 'secureBoot': {
        const v = h.secureBoot!;
        if (v.on === null) return unknown(v.note);
        return v.on
          ? ok('Secure Boot is on')
          : no(
              `Secure Boot is off${v.note ? `: ${v.note}` : ''}`,
              "Turn on Secure Boot in the computer's firmware (UEFI) settings. Contact IT for help.",
            );
      }
      case 'requiredSoftware': {
        const v = h.requiredSoftware!;
        if (v.missing === null) return unknown(v.note);
        const missing = p!.requiredSoftware.names.filter((n) => v.missing!.includes(n));
        return missing.length
          ? no(
              `Required software is missing: ${some(missing)}`,
              'Install it, or ask IT to do so, then re-run the posture check.',
            )
          : ok('All required software is installed');
      }
      case 'forbiddenSoftware': {
        const v = h.forbiddenSoftware!;
        if (v.found === null) return unknown(v.note);
        const found = v.found.filter((f) => p!.forbiddenSoftware.names.includes(f.name));
        return found.length
          ? no(
              `Software your organization does not allow: ${some(found.map((f) => `${f.name} (${f.via})`))}`,
              'Uninstall it (and close it, if it is running), then re-run the posture check. Contact IT if you need it for your work.',
            )
          : ok('No forbidden software was found');
      }
      case 'knownBadFiles': {
        const v = h.knownBadFiles!;
        if (v.found === null && searchGoesOn(v, now))
          return {
            ...no(
              'The search for known-bad files is not finished yet; nothing was found so far',
              'Nothing to do: keep the computer on. The device agent reports the result by itself.',
            ),
            severity: 'advisory',
          };
        if (v.found === null) return unknown(v.note);
        return v.found.length
          ? no(
              `Files your organization lists as harmful: ${some(v.found.map((f) => (f.label ? `${f.label} (${f.path})` : f.path)))}`,
              "Don't open them. Contact IT right away: they decide what happens next.",
            )
          : ok(`No file on your organization's list of harmful files was found${v.note ? ` (${v.note})` : ''}`);
      }
      case 'startupEntries': {
        const v = h.startupEntries!;
        if (v.added === null) return unknown(v.note);
        return v.added.length
          ? no(
              `Programs that newly start by themselves: ${some(v.added.map((e) => `${e.path} (${e.kind}${e.changed ? ', changed' : ''})`))}${v.more ? ` (and ${v.more} more that are not listed)` : ''}`,
              'If you set this up yourself, ask IT to approve it. If not, tell IT right away.',
            )
          : ok('Nothing new starts by itself');
      }
    }
  });
}

/** Waiting times are measured by the server: keep the earlier start while something is still waiting. */
export function withSince(next: DeviceHealth, prev: DeviceHealth | null | undefined, now: Date): DeviceHealth {
  const out: DeviceHealth = { ...next };
  if (next.securityUpdates) {
    const { since: _s, ...v } = next.securityUpdates;
    out.securityUpdates = v.pending
      ? { ...v, since: prev?.securityUpdates?.since ?? now.toISOString() }
      : v.pending === null && prev?.securityUpdates?.since
        ? { ...v, since: prev.securityUpdates.since }
        : v;
  }
  if (next.restart) {
    const { since: _s, ...v } = next.restart;
    out.restart = v.needed
      ? { ...v, since: prev?.restart?.since ?? now.toISOString() }
      : v.needed === null && prev?.restart?.since
        ? { ...v, since: prev.restart.since }
        : v;
  }
  // The clock of an unfinished search is the server's too. What was found before is still there until a finished search
  // says otherwise: a restart must not unblock a computer.
  if (next.knownBadFiles) {
    const was = prev?.knownBadFiles;
    const { unfinishedSince: _s, ...v } = next.knownBadFiles;
    out.knownBadFiles = {
      ...v,
      ...(v.found === null && was?.found?.length ? { found: was.found } : {}),
      ...(v.found === null && v.unfinished ? { unfinishedSince: was?.unfinishedSince ?? now.toISOString() } : {}),
    };
  }
  return out;
}
