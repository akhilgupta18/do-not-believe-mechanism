import { release } from 'node:os';
import type { Probe } from './collectors.ts';
import { homes, parsePeople, people, short, type Person } from './accounts.ts';
import {
  badFilePlaces,
  startedAs,
  startupEntries,
  type Baseline,
  type HashCache,
  type StartupEntry,
} from './detect.ts';

/**
 * Deeper checks, collected only when the organization switched them on (the control plane lists them at every
 * check-in). Like the other collectors these only read. What can't be found out is reported as null with the reason,
 * never as fine.
 */
export const HEALTH_CHECKS = [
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
/** The organization's own names to look for (* stands for any characters). */
export interface SoftwareRules {
  required: string[];
  forbidden: string[];
}
/** …plus its list of known-bad files (undefined = not received yet), and where this agent keeps its own startup record. */
export interface HealthRules extends SoftwareRules {
  badFiles?: string[];
  baseline?: Baseline;
  /** Keys of startup entries an administrator approved (approvalKey): not reported any more. */
  approved?: ReadonlySet<string>;
  /** How long to wait for a search for known-bad files before answering "unfinished"; 0 = leave it to the service. */
  searchMs?: number;
  cache?: HashCache;
  /** Time limit of every other check. */
  checkMs?: number;
}
export type HealthCheck = (typeof HEALTH_CHECKS)[number];
export interface Health {
  securityUpdates?: { pending: number | null; note?: string };
  restart?: { needed: boolean | null; note?: string };
  screenLock?: { locks: boolean | null; afterMinutes?: number; note?: string };
  localAdmins?: { accounts: { name: string; via: string }[] | null; note?: string };
  appProtection?: { on: boolean | null; note?: string };
  secureBoot?: { on: boolean | null; note?: string };
  requiredSoftware?: { checked: string[]; missing: string[] | null; note?: string };
  forbiddenSoftware?: { checked: string[]; found: { name: string; via: string }[] | null; note?: string };
  knownBadFiles?: { found: { sha256: string; path: string }[] | null; unfinished?: true; note?: string };
  startupEntries?: { added: StartupEntry[] | null; more?: number; baselineAt?: string; note?: string };
}

const DAY = 86_400_000;
/** Older package lists don't know the latest fixes: "0 waiting" would be a guess. */
const MAX_LIST_AGE_DAYS = 7;
/** The security list is signed with its date: a list that old means the computer hears of no new fixes, whatever `apt update` says.
 *  Debian signs a new one at least every 7 days. */
const MAX_SIGNED_AGE_DAYS = 10;
const latest = (p: Probe, paths: string[]) => Math.max(0, ...paths.map((x) => p.mtime?.(x) ?? 0));
const C = (cmd: string, ...args: string[]): [string, string[]] => ['env', ['LC_ALL=C', cmd, ...args]];

// ---- Security updates ---------------------------------------------------------------------------
async function aptPending(p: Probe): Promise<number | null> {
  // A dry run: nothing is installed and no lock is taken.
  const r = await p.run(...C('apt-get', '-s', '-o', 'Debug::NoLocking=true', 'dist-upgrade'), 60_000);
  if (!r.ok) return null;
  const inst = [...r.out.matchAll(/^Inst (\S+) (.*)$/gm)].map((m) => ({
    name: m[1]!,
    security: /-security[\s,)\]]|Debian-Security:/.test(m[2]!),
  }));
  let n = inst.filter((x) => x.security).length;
  // A newer ordinary update hides the security update below it. The version table lists newest first; everything above
  // the installed version (***) is missing here.
  // Held packages are not in the dry run at all, only named below it: their fixes are missing just the same.
  const kept = [...r.out.matchAll(/^The following .*(?:kept back|deferred).*:\n((?:  .*\n?)+)/gm)].flatMap((m) =>
    m[1]!.trim().split(/\s+/),
  );
  const rest = [...new Set([...inst.filter((x) => !x.security).map((x) => x.name), ...kept])].slice(0, 1000);
  if (rest.length) {
    const t = await p.run(...C('apt-cache', 'policy', ...rest), 60_000);
    if (!t.ok) return null;
    for (const block of t.out.split(/^(?=\S.*:$)/m)) {
      const table = block.split('Version table:')[1];
      if (table === undefined || !table.includes('***')) continue;
      if (/\s\S*-security\//.test(table.slice(0, table.indexOf('***')))) n++;
    }
  }
  return n;
}
async function dnfPending(p: Probe): Promise<number | null> {
  // dnf refuses to start when it can't write its log: as a service (/var/log is read-only there) it goes to our own
  // runtime directory (packaging/dnb-agent.service).
  const log = process.env.RUNTIME_DIRECTORY ? [`--setopt=logdir=${process.env.RUNTIME_DIRECTORY.split(':')[0]}`] : [];
  // Updates the configuration excludes are still missing.
  const all = p.exists('/usr/bin/dnf5') ? '--setopt=disable_excludes=*' : '--disableexcludes=all';
  const r = await p.run(...C('dnf', '-C', '-q', ...log, all, 'updateinfo', 'list', '--updates', '--security'), 60_000);
  if (!r.ok) return null;
  // dnf 4: "RLSA-2025:23343 Moderate/Sec. binutils-2.35.2-67.el9.x86_64"; dnf 5: "FEDORA-… security Moderate vim-….noarch 2026-05-07 …".
  // One package is listed once per advisory: count packages.
  const names = new Set<string>();
  for (const l of r.out.split('\n')) {
    const w = l.trim().split(/\s+/);
    const pkg = w[1]?.endsWith('/Sec.') ? w[2] : w[1] === 'security' ? w[3] : undefined;
    if (pkg) names.add(pkg.replace(/-[^-]+-[^-]+$/, ''));
  }
  return names.size;
}
const SECURITY_LIST = /_dists_[^_]*-security_(In)?Release$/;
const DNF_CACHES = ['/var/cache/dnf', '/var/cache/libdnf5'];
function hasSecurityInfo(p: Probe, apt: boolean): boolean {
  if (apt) return p.list('/var/lib/apt/lists').some((f) => SECURITY_LIST.test(f) && !f.startsWith('esm.'));
  return DNF_CACHES.flatMap((d) => p.list(d).map((x) => `${d}/${x}/repodata`)).some((d) =>
    p.list(d).some((f) => /updateinfo/.test(f)),
  );
}
let lastUpdates: { key: string; pending: number } | undefined;
async function securityUpdates(p: Probe): Promise<NonNullable<Health['securityUpdates']>> {
  const apt = p.exists('/var/lib/dpkg/status');
  const dnf = !apt && (p.exists('/usr/bin/dnf') || p.exists('/usr/bin/dnf5'));
  if (!apt && !dnf) return { pending: null, note: 'this Linux distribution is not supported yet (apt and dnf are)' };
  // Not the folder for unfinished downloads (an update that failed touches it), nor dnf's own folder (its lock file does).
  const lists = apt
    ? latest(p, [
        '/var/lib/apt/lists',
        '/var/lib/apt/periodic/update-success-stamp',
        '/var/lib/apt/periodic/update-stamp',
      ])
    : latest(
        p,
        DNF_CACHES.flatMap((d) => p.list(d).map((x) => `${d}/${x}/repodata`)).flatMap((d) =>
          p
            .list(d)
            .filter((f) => /^repomd\.xml$|primary\.xml/.test(f))
            .map((f) => `${d}/${f}`),
        ),
      );
  if (apt) {
    const signed = p
      .list('/var/lib/apt/lists')
      .filter((f) => SECURITY_LIST.test(f) && !f.startsWith('esm.'))
      .map((f) => Date.parse(/^Date: (.+)$/m.exec(p.read(`/var/lib/apt/lists/${f}`) ?? '')?.[1] ?? ''))
      .filter((x) => !Number.isNaN(x));
    const days = signed.length ? Math.floor((Date.now() - Math.min(...signed)) / DAY) : 0;
    if (days > MAX_SIGNED_AGE_DAYS)
      return {
        pending: null,
        note: `the list of security updates is ${days} days old (apt update does not get a new one)`,
      };
    // Unchanged lists aren't written again: a current date is proof enough.
    if (signed.length) return pendingUpdates(p, apt, `${Math.min(...signed)}:${lists}`);
  }
  const age = Math.floor((Date.now() - lists) / DAY);
  if (!lists) return { pending: null, note: 'the package lists were never downloaded' };
  if (age > MAX_LIST_AGE_DAYS)
    return {
      pending: null,
      note: `the package lists are ${age} days old (run ${apt ? 'apt update' : 'dnf makecache'})`,
    };
  return pendingUpdates(p, apt, String(lists));
}
async function pendingUpdates(p: Probe, apt: boolean, lists: string): Promise<NonNullable<Health['securityUpdates']>> {
  // The dry run takes a second of CPU: only again when the lists or the installed packages changed.
  const installed = latest(
    p,
    apt
      ? ['/var/lib/dpkg/status']
      : ['/var/lib/rpm/rpmdb.sqlite', '/usr/lib/sysimage/rpm/rpmdb.sqlite', '/var/lib/rpm'],
  );
  const key = `${apt}:${lists}:${installed}`;
  if (lastUpdates?.key === key) return { pending: lastUpdates.pending };
  const pending = await (apt ? aptPending(p) : dnfPending(p));
  if (pending === null) return { pending, note: `${apt ? 'apt-get' : 'dnf'} could not list the updates` };
  // "0" from package sources that never say which updates are security updates means nothing.
  if (!pending && !hasSecurityInfo(p, apt))
    return { pending: null, note: "the package sources of this computer don't say which updates are security updates" };
  lastUpdates = { key, pending };
  return { pending };
}

// ---- Restart ------------------------------------------------------------------------------------
/** "5.14.0-427.13.1.el9_4.x86_64" → 5 14 0 427 13 1: what follows the first letters names the distribution, not the version. */
const numbers = (v: string) =>
  v
    .replace(/[.+_-][a-z].*$/i, '')
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map(Number);
const flavour = (v: string) =>
  v
    .replace(/[+~](deb|bpo)\d*/g, '')
    .replace(/[^a-z]+/gi, ' ')
    .trim(); // "+deb13" names the release, not another kind of kernel
export function newerKernel(running: string, installed: string[]): string | undefined {
  const a = numbers(running);
  return installed.find((k) => {
    if (flavour(k) !== flavour(running)) return false; // another kernel family (generic, cloud…) is not an update of this one
    const b = numbers(k);
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const d = (b[i] ?? 0) - (a[i] ?? 0);
      if (d) return d > 0;
    }
    return false;
  });
}
function restart(p: Probe, running = release()): NonNullable<Health['restart']> {
  if (p.exists('/run/reboot-required')) return { needed: true, note: 'the system asks for a restart' };
  // A removed kernel can leave its directory behind: only one that could be started counts.
  const kernels = p
    .list('/lib/modules')
    .filter(
      (k) =>
        p.exists(`/boot/vmlinuz-${k}`) || p.exists(`/lib/modules/${k}/vmlinuz`) || p.exists(`/lib/modules/${k}/kernel`),
    );
  if (!kernels.length) return { needed: null, note: 'the installed kernels could not be listed' };
  const k = newerKernel(running, kernels);
  return k ? { needed: true, note: `kernel ${k} is installed, ${running} is running` } : { needed: false };
}

// ---- Screen lock --------------------------------------------------------------------------------
/**
 * Settings of a person are read AS that person: their home directory can hold links or pipes that a root process
 * should never follow.
 */
const asPerson = (p: Probe, u: Person, cmd: string, ...args: string[]) => {
  const me = p.uid?.() ?? -1;
  if (me === 0) return p.run('runuser', ['-u', u.name, '--', 'env', `HOME=${u.home}`, 'LC_ALL=C', cmd, ...args], 5000);
  return me === u.uid ? p.run('env', ['LC_ALL=C', cmd, ...args], 5000) : Promise.resolve({ ok: false, out: '' });
};
async function gnome(p: Probe, u: Person) {
  const get = async (schema: string, key: string) => {
    const r = await asPerson(p, u, 'gsettings', 'get', schema, key);
    return r.ok ? r.out.trim() : null;
  };
  const on = await get('org.gnome.desktop.screensaver', 'lock-enabled');
  const idle = await get('org.gnome.desktop.session', 'idle-delay');
  const delay = await get('org.gnome.desktop.screensaver', 'lock-delay');
  const sec = (v: string | null) => {
    const n = (v ?? '').split(' ').pop()!;
    return /^\d+$/.test(n) ? Number(n) : null;
  }; // "uint32 300"
  if (on === null || sec(idle) === null) return null;
  if ((await get('org.gnome.desktop.lockdown', 'disable-lock-screen')) === 'true') return { locks: false, after: 0 }; // stronger than the setting itself
  return on === 'true' && sec(idle)! > 0
    ? { locks: true, after: Math.ceil((sec(idle)! + (sec(delay) ?? 0)) / 60) }
    : { locks: false, after: 0 };
}
async function kde(p: Probe, u: Person) {
  // The file only exists once something was changed. "Not there" and "could not look" must not be confused.
  const file = `${u.home}/.config/kscreenlockerrc`;
  let own = '';
  if ((await asPerson(p, u, 'test', '-e', file)).ok) {
    const r = await asPerson(p, u, 'cat', file);
    if (!r.ok) return null;
    own = r.out;
  } else if (!(await asPerson(p, u, 'true')).ok) return null;
  // Person first, then the administrator's default, then KDE's own: lock after 5 minutes.
  // As KDE reads it: a group may come twice, the last value wins, and a key can carry a mark ("Autolock[$i]=false").
  const files = [own, p.read('/etc/xdg/kscreenlockerrc') ?? ''].map((t) => {
    const m = new Map<string, string>();
    let here = false;
    for (const l of t.split('\n').map((x) => x.trim())) {
      if (l.startsWith('[')) here = l === '[Daemon]' || l.startsWith('[Daemon][$');
      else if (here && l.includes('='))
        m.set(l.slice(0, l.indexOf('=')).split('[')[0]!.trim(), l.slice(l.indexOf('=') + 1).trim());
    }
    return m;
  });
  const get = (k: string) => files.map((m) => m.get(k)).find((v) => v !== undefined);
  const minutes = Number(get('Timeout') ?? 5);
  const auto = (get('Autolock') ?? 'true').toLowerCase();
  if (!Number.isFinite(minutes) || !/^(true|on|yes|1|false|off|no|0)$/.test(auto)) return null;
  return /^(false|off|no|0)$/.test(auto) || minutes <= 0 ? { locks: false, after: 0 } : { locks: true, after: minutes };
}
const family = (desktop: string): 'kde' | 'gnome' | null =>
  /kde|plasma/i.test(desktop) ? 'kde' : /gnome|ubuntu|unity|budgie|pop/i.test(desktop) ? 'gnome' : null;
const usedDesktop = async (p: Probe, home: string) => {
  for (const f of ['dconf/user', 'kdeglobals', 'kscreenlockerrc']) {
    const x = `${home}/.config/${f}`;
    if (p.there ? await p.there(x) : p.exists(x)) return true;
  }
  return false;
};
async function screenLock(p: Probe): Promise<NonNullable<Health['screenLock']>> {
  const desktops = ['/usr/share', '/usr/local/share']
    .flatMap((d) => [...p.list(`${d}/xsessions`), ...p.list(`${d}/wayland-sessions`)])
    .filter((f) => f.endsWith('.desktop'));
  const only = new Set(desktops.map(family)).size === 1 ? family(desktops[0]!) : null; // just one kind of desktop is installed
  const unknownDesktop = (d: string) => ({
    locks: null,
    note: d
      ? `the ${d.slice(0, 40)} desktop is not supported yet (GNOME and KDE are)`
      : 'it is not known which desktop is used (GNOME and KDE are supported)',
  });
  const all = people(p);
  const seen: { u: Person; desktop: string }[] = [];
  // What logind writes down about each session. loginctl would ask it over D-Bus, which the service can't reach (dnb-agent.service).
  for (const id of p
    .list('/run/systemd/sessions')
    .filter((x) => !x.endsWith('.ref'))
    .slice(0, 50)) {
    const d = p.read(`/run/systemd/sessions/${id}`) ?? '';
    // k is a setting name written in this file, never outside input
    const v = (k: string) => new RegExp(`^${k}=(.*)$`, 'm').exec(d)?.[1] ?? '';
    if (
      v('CLASS') !== 'user' ||
      !['x11', 'wayland', 'mir'].includes(v('TYPE')) ||
      seen.some((x) => x.u.name === v('USER'))
    )
      continue;
    // Not in /etc/passwd: an account from a directory (LDAP, SSSD). Someone at the screen is never just skipped.
    const u =
      all.find((x) => x.name === v('USER')) ?? parsePeople((await p.run('getent', ['passwd', v('USER')])).out)[0];
    if (!u) return { locks: null, note: 'the account of the person at the screen could not be looked up' };
    seen.push({ u, desktop: v('DESKTOP') });
  }
  if (!seen.length && !desktops.length)
    return { locks: true, note: 'This computer has no desktop, so there is no screen to lock' };
  // Nobody is at the screen right now (e.g. overnight): the people who have used a desktop here before, with the desktop
  // they chose last (AccountsService).
  if (!seen.length)
    for (const u of all) {
      if (u.uid < 1000 || u.uid >= 60_000 || !(await usedDesktop(p, u.home))) continue;
      seen.push({
        u,
        desktop: /^X?Session=(.+)$/m.exec(p.read(`/var/lib/AccountsService/users/${u.name}`) ?? '')?.[1]?.trim() ?? '',
      });
    }
  if (!seen.length) return { locks: null, note: 'nobody has signed in to the desktop yet' };
  let after = 0;
  for (const { u, desktop } of seen) {
    const kind = desktop ? family(desktop) : only;
    if (!kind) return unknownDesktop(desktop);
    const r = await (kind === 'kde' ? kde(p, u) : gnome(p, u));
    if (!r) return { locks: null, note: 'the desktop settings could not be read' };
    if (!r.locks) return { locks: false };
    after = Math.max(after, r.after); // several people: the slowest lock counts
  }
  return { locks: true, afterMinutes: Math.min(Math.round(after), 1_000_000) };
}

// ---- Administrator accounts -----------------------------------------------------------------------
/** Being in one of these is as good as root. (docker: anyone in it can start a container with the whole disk.) */
const ROOT_GROUPS = ['sudo', 'wheel', 'admin', 'docker', 'lxd', 'incus-admin'];
const MAX_ADMINS = 500;
/** Escaped or quoted characters (a group called "domain admins") become private characters, so that splitting leaves them alone. */
const hide = (l: string) =>
  l.replace(/"([^"]*)"|\\(.)/g, (_m, quoted: string | undefined, one: string | undefined) =>
    [...(quoted ?? one!)]
      .map((c) => (c.charCodeAt(0) < 256 ? String.fromCharCode(0xe000 + c.charCodeAt(0)) : c))
      .join(''),
  );
const show = (w: string) => w.replace(/[\ue000-\ue0ff]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xe000));
/** The sudo rules with everything they include; null when a file can't be read. */
function sudoRules(p: Probe, file: string, depth = 0): string[] | null {
  const t = p.read(file);
  if (t === null || depth > 10) return null;
  const out: string[] = [];
  for (const raw of t.replace(/\\\n/g, ' ').split('\n')) {
    const words = raw.trim().replace(/\s+/g, ' ');
    const dir = /^[@#]includedir /.test(words);
    if (dir || /^[@#]include /.test(words)) {
      const named = show(hide(words.slice(words.indexOf(' ') + 1))).replaceAll(
        '%h',
        (p.read('/etc/hostname') ?? '').trim().split('.')[0]!,
      );
      const path = named.startsWith('/') ? named : `${file.replace(/\/[^/]*$/, '')}/${named}`;
      for (const f of dir
        ? p
            .list(path)
            .filter((x) => !x.includes('.') && !x.endsWith('~')) // as sudo does: names with "." and those that end in "~"
            .sort((a, b) => a.localeCompare(b))
            .map((x) => `${path}/${x}`)
        : p.exists(path)
          ? [path]
          : []) {
        const more = sudoRules(p, f, depth + 1);
        if (!more) return null;
        out.push(...more);
      }
      continue;
    }
    const l = hide(raw)
      .replace(/(^|\s)#(?!\d).*$/, '')
      .trim();
    if (l) out.push(l);
  }
  return out;
}
async function localAdmins(p: Probe): Promise<NonNullable<Health['localAdmins']>> {
  const users = people(p);
  if (!users.length) return { accounts: null, note: 'the list of accounts could not be read' };
  const found = new Map<string, string>();
  const add = (name: string, via: string) => {
    if (name && name !== 'root' && !found.has(name)) found.set(name, via);
  };
  for (const u of users) if (u.uid === 0) add(u.name, 'user id 0');
  const groups = new Set(ROOT_GROUPS);
  if (p.exists('/etc/sudoers')) {
    const lines = sudoRules(p, '/etc/sudoers');
    if (!lines) return { accounts: null, note: 'the sudo rules could not be read (run the agent as a system service)' };
    const alias = new Map<string, string[]>();
    const everything = new Set(['ALL']); // and the names that stand for it
    const tidy = lines.map((l) => l.replace(/\s+/g, ' ').replaceAll(' ,', ',').replaceAll(', ', ','));
    // "User_Alias OPS = gina, henry : DBA = %dba"
    for (const l of tidy)
      if (l.startsWith('User_Alias '))
        for (const one of l.slice(11).split(':')) {
          const [n, who] = one.split('=');
          if (who)
            alias.set(
              n!.trim(),
              who.split(',').map((x) => x.trim()),
            );
        }
    for (let more = true; more;) {
      more = false;
      for (const l of tidy)
        if (l.startsWith('Cmnd_Alias '))
          for (const one of l.slice(11).split(':')) {
            const [n, what] = one.split('=');
            if (what && !everything.has(n!.trim()) && what.split(',').some((x) => everything.has(x.trim()))) {
              everything.add(n!.trim());
              more = true;
            }
          }
    }
    for (const l of tidy) {
      if (/^(Defaults|\w+_Alias\b)/.test(l)) continue;
      // "who hosts = (as) TAGS: commands": only rules that allow every command make someone an administrator.
      const end = l.indexOf(' ');
      const eq = l.indexOf('=', end);
      if (end < 0 || eq < 0) continue;
      const commands = l
        .slice(eq + 1)
        .split('(')
        .map((x, i) => (i ? x.slice(x.indexOf(')') + 1) : x))
        .join(' '); // without "(as whom)"
      if (!commands.split(/[,:=]/).some((c) => everything.has(c.trim()))) continue;
      for (const who of l
        .slice(0, end)
        .split(',')
        .flatMap((x) => alias.get(x) ?? [x])
        .map(show)) {
        if (who.startsWith('!')) continue;
        if (/^%#?[^:]/.test(who)) groups.add(who.slice(1).replace(/^#/, ''));
        else if (who === 'ALL') add('everyone', 'sudo rule');
        else if (who.startsWith('#')) add(users.find((x) => x.uid === Number(who.slice(1)))?.name ?? who, 'sudo rule');
        else add(who, /^[%+]/.test(who) ? "sudo rule for a group we can't look up" : 'sudo rule');
      }
    }
  }
  const file = new Map((p.read('/etc/group') ?? '').split('\n').map((l) => [l.split(':')[0]!, l]));
  const local = new Set(file.keys());
  for (const g of groups) {
    // Also groups from a directory (LDAP, SSSD). The lookup can fail; the file still says who is in.
    const r = await p.run('getent', ['group', g]);
    const f = (r.ok && r.out.trim() ? r.out : (file.get(g) ?? '')).trim().split('\n')[0]!.split(':');
    const members = (f[3] ?? '')
      .split(',')
      .map((n) => n.trim())
      .filter(Boolean);
    // A rule for a group nobody can list (the directory is unreachable, or doesn't tell): show the group itself. The
    // usual names are in many default rules without existing.
    if (f.length < 4 || (!members.length && !local.has(g))) {
      if (!ROOT_GROUPS.includes(g)) add(`%${g}`, "sudo rule for a group we can't look up");
      if (f.length < 4) continue;
    }
    for (const n of members) add(n, `group ${f[0]}`);
    for (const u of users) if (u.gid === Number(f[2])) add(u.name, `group ${f[0]}`);
  }
  if (found.size > MAX_ADMINS)
    return { accounts: null, note: `more than ${MAX_ADMINS} accounts have administrator rights` }; // never a list that is silently cut
  // Rules kept in the company's directory (SSSD, LDAP) can't be read here.
  const elsewhere = /^sudoers:.*\b(sss|ldap)\b/m.test(p.read('/etc/nsswitch.conf') ?? '');
  return {
    accounts: [...found]
      .map(([name, via]) => ({ name: text(name, 64), via: text(via, 64) }))
      .filter((a) => a.name && a.via),
    ...(elsewhere
      ? { note: 'sudo also takes rules from a directory (nsswitch.conf), which are not in this list' }
      : {}),
  };
}

// ---- Built-in protection --------------------------------------------------------------------------
function appProtection(p: Probe): NonNullable<Health['appProtection']> {
  const se = p.read('/sys/fs/selinux/enforce')?.trim();
  if (se === '1') return { on: true, note: 'SELinux' };
  if (p.read('/sys/module/apparmor/parameters/enabled')?.trim() === 'Y') {
    const profiles = p.read('/sys/kernel/security/apparmor/profiles');
    if (profiles === null)
      return { on: null, note: 'the AppArmor profiles could not be read (run the agent as a system service)' };
    return /\(enforce\)/.test(profiles)
      ? { on: true, note: 'AppArmor' }
      : { on: false, note: 'AppArmor has no enforced profile' };
  }
  return { on: false, note: se === '0' ? 'SELinux only warns (permissive)' : 'neither SELinux nor AppArmor is on' };
}
function secureBoot(p: Probe): NonNullable<Health['secureBoot']> {
  const vars = p.list('/sys/firmware/efi');
  if (!vars.length) return { on: false, note: 'the computer does not start in UEFI mode' };
  const file = '/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'; // 4 attribute bytes, then 0 or 1
  const v = p.bytes ? p.bytes(file) : ((t) => (t === null ? null : Buffer.from(t, 'latin1')))(p.read(file));
  return v === null || v.length < 5 ? { on: null, note: 'the firmware setting could not be read' } : { on: v[4] === 1 };
}

// ---- Software -------------------------------------------------------------------------------------
/**
 * Which of the given names are on this computer, and as what. Only the organization's own names are ever returned, not
 * what they matched: nobody gets a list of the software on someone's computer.
 */
export const matcher = (name: string) => {
  // Not a regular expression: a name with many * could keep one busy for hours. This goes through both once, remembering
  // only the last *.
  const pattern = name.toLowerCase().replace(/\*+/g, '*');
  return (x: string) => {
    const t = x.toLowerCase();
    let i = 0;
    let j = 0;
    let star = -1;
    let mark = 0;
    while (i < t.length) {
      if (pattern[j] === '*') {
        star = j++;
        mark = i;
      } else if (pattern[j] === t[i]) {
        i++;
        j++;
      } else if (star >= 0) {
        j = star + 1;
        i = ++mark;
      } else return false;
    }
    while (pattern[j] === '*') j++;
    return j === pattern.length;
  };
};
/** In someone's home: never in a way that stops the whole agent when that is a network drive that is down. */
const listed = async (p: Probe, dir: string) => (p.names ? (await p.names(dir)).map((n) => n.name) : p.list(dir));
/** Flatpak names look like com.spotify.Client: "spotify" should find it, so each part counts (except com, org…). */
const flatpak = (apps: string[]) => apps.flatMap((a) => [a, ...a.split('.').slice(1)]);
async function packages(p: Probe): Promise<string[] | null> {
  // dpkg keeps removed packages listed as "config-files": only installed ones count.
  if (p.exists('/var/lib/dpkg/status')) {
    const r = await p.run('dpkg-query', ['-W', '-f', '${db:Status-Status} ${Package}\\n'], 20_000);
    return r.ok
      ? r.out
          .split('\n')
          .filter((l) => l.startsWith('installed '))
          .map((l) => l.slice(10).trim())
      : null;
  }
  if (p.exists('/usr/bin/rpm')) {
    const r = await p.run('rpm', ['-qa', '--qf', '%{NAME}\\n'], 20_000);
    return r.ok
      ? r.out
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean)
      : null;
  }
  return null;
}
/**
 * Names of running programs. The kernel cuts process names to 15 characters; the program file has the full one. The service may not
 * see which file that is (it would need the right to read every program's memory): then the name it was started with.
 */
const programs = (p: Probe, rootOnly: boolean) =>
  p
    .list('/proc')
    .filter((d) => /^\d+$/.test(d) && (!rootOnly || /^Uid:\s+0\s/m.test(p.read(`/proc/${d}/status`) ?? '')))
    .flatMap((d) => {
      const exe = (p.link?.(`/proc/${d}/exe`)?.replace(/ \(deleted\)$/, '') ?? startedAs(p, d))?.split('/').pop();
      return [p.read(`/proc/${d}/comm`)?.trim(), exe];
    })
    .filter((x): x is string => !!x);
async function software(
  p: Probe,
  rules: string[],
  forbidden: boolean,
): Promise<{ hits: { name: string; via: string }[]; none: string[] } | null> {
  const pkgs = await packages(p);
  if (!pkgs) return null;
  const sources: [string, string[]][] = [
    ['package', pkgs],
    ['snap', [...p.list('/snap'), ...p.list('/var/lib/snapd/snap')].filter((x) => x !== 'bin' && x !== 'README')],
    ['Flatpak app', flatpak(p.list('/var/lib/flatpak/app'))],
  ];
  // What a person installed for themselves, or just runs, matters when it is forbidden. It can't prove that something
  // required is there: anyone can name a program like it. Programs running as root can.
  if (forbidden) {
    const own: string[] = [];
    for (const u of people(p))
      if (u.uid >= 1000 && u.uid < 60_000) own.push(...(await listed(p, `${u.home}/.local/share/flatpak/app`)));
    sources.push(['Flatpak app', flatpak(own)], ['running program', programs(p, false)]);
  } else sources.push(['running program', programs(p, true)]);
  const hits: { name: string; via: string }[] = [];
  const none: string[] = [];
  for (const name of rules) {
    const m = matcher(name);
    const via = sources.find(([, xs]) => xs.some(m))?.[0];
    if (via) hits.push({ name, via });
    else none.push(name);
  }
  return { hits, none };
}
const UNSUPPORTED = 'the installed packages could not be listed (dpkg and rpm are supported)';
async function requiredSoftware(p: Probe, r: SoftwareRules): Promise<NonNullable<Health['requiredSoftware']>> {
  const s = await software(p, r.required, false);
  return { checked: r.required, ...(s ? { missing: s.none } : { missing: null, note: UNSUPPORTED }) };
}
async function forbiddenSoftware(p: Probe, r: SoftwareRules): Promise<NonNullable<Health['forbiddenSoftware']>> {
  const s = await software(p, r.forbidden, true);
  return { checked: r.forbidden, ...(s ? { found: s.hits } : { found: null, note: UNSUPPORTED }) };
}

export const text = (s: string, max: number) =>
  s
    .replace(/[\ud800-\udfff\ue000-\uf8ff\u0000-\u001f\u007f\u2028\u2029]/g, ' ')
    .trim()
    .slice(0, max)
    .trim();

const AS_ROOT = 'run the agent as a system service';
async function knownBadFiles(p: Probe, r: HealthRules): Promise<NonNullable<Health['knownBadFiles']>> {
  if (p.uid?.() !== 0 || !p.badFiles) return { found: null, note: AS_ROOT };
  if (!r.badFiles!.length) return { found: [] };
  if (r.searchMs === 0)
    return { found: null, unfinished: true, note: "the first search starts with the agent's service" };
  const s = await p.badFiles(async () => badFilePlaces(p, await homes(p)), new Set(r.badFiles), {
    waitMs: r.searchMs,
    cache: r.cache,
  });
  return s.found ? { ...s, found: s.found.map((f) => ({ sha256: f.sha256, path: text(f.path, 200) || '?' })) } : s;
}
async function startup(p: Probe, r: HealthRules): Promise<NonNullable<Health['startupEntries']>> {
  if (p.uid?.() !== 0 || !p.text || !r.baseline) return { added: null, note: AS_ROOT };
  const h = await homes(p);
  return startupEntries(p, h, r.baseline, (x) => text(short(x, h), 200) || '?', r.approved);
}
/**
 * A check can hang (a home on a network drive that is down), and nothing can stop a system call that never returns. So
 * each check gets a time limit, and one that still hangs is not started again behind itself: the rest of the check-in
 * goes on without it.
 */
const CHECK_MS = 4 * 60_000;
const hanging = new WeakMap<Probe, Set<string>>();
async function limited<T>(p: Probe, k: string, ms: number, work: () => Promise<T>): Promise<T | string> {
  const set = hanging.get(p) ?? new Set<string>();
  hanging.set(p, set);
  if (set.has(k)) return 'the last time this was checked it did not finish';
  set.add(k);
  const w = work().finally(() => set.delete(k));
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      w,
      new Promise<string>((r) => {
        timer = setTimeout(() => r('the check took too long'), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    w.catch(() => {
      /* answered already */
    });
  }
}

const NO_RULES: HealthRules = { required: [], forbidden: [] };
export async function collectHealth(
  platform: NodeJS.Platform,
  p: Probe,
  want: readonly string[],
  rules: HealthRules = NO_RULES,
): Promise<Health> {
  const out: Record<string, { note?: string }> = {};
  const NOTHING: Required<Health> = {
    securityUpdates: { pending: null },
    restart: { needed: null },
    screenLock: { locks: null },
    localAdmins: { accounts: null },
    appProtection: { on: null },
    secureBoot: { on: null },
    requiredSoftware: { checked: rules.required, missing: null },
    forbiddenSoftware: { checked: rules.forbidden, found: null },
    knownBadFiles: { found: null },
    startupEntries: { added: null },
  };
  for (const k of HEALTH_CHECKS.filter((x) => want.includes(x))) {
    if (
      (k === 'requiredSoftware' && !rules.required.length) ||
      (k === 'forbiddenSoftware' && !rules.forbidden.length) ||
      (k === 'knownBadFiles' && !rules.badFiles)
    )
      continue; // nothing to look for (yet)
    if (platform !== 'linux') {
      out[k] = {
        ...NOTHING[k],
        note: `the device agent can't check this on ${platform === 'darwin' ? 'macOS' : platform === 'win32' ? 'Windows' : 'this system'} yet`,
      };
      continue;
    }
    try {
      const r = await limited<{ note?: string }>(
        p,
        k,
        k === 'knownBadFiles' ? (rules.searchMs ?? 10 * 60_000) + 60_000 : (rules.checkMs ?? CHECK_MS),
        () =>
          ({
            securityUpdates,
            restart: async (x: Probe) => restart(x),
            screenLock,
            localAdmins,
            appProtection: async (x: Probe) => appProtection(x),
            secureBoot: async (x: Probe) => secureBoot(x),
            requiredSoftware: (x: Probe) => requiredSoftware(x, rules),
            forbiddenSoftware: (x: Probe) => forbiddenSoftware(x, rules),
            knownBadFiles: (x: Probe) => knownBadFiles(x, rules),
            startupEntries: (x: Probe) => startup(x, rules),
          })[k](p),
      );
      out[k] = typeof r === 'string' ? { ...NOTHING[k], note: r } : r;
    } catch {
      out[k] = { ...NOTHING[k], note: 'the check failed' };
    } // one broken check must not stop the check-in
    if (out[k]!.note) out[k]!.note = text(out[k]!.note!, 200);
  }
  return out as Health;
}
