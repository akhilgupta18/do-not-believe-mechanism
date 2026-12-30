import { createHash } from 'node:crypto';
import { constants as fsc } from 'node:fs';
import { lstat, open, opendir, readdir, realpath, type FileHandle } from 'node:fs/promises';
import { short } from './accounts.ts';
import type { Probe } from './collectors.ts';

/**
 * Simple detections: files on the organization's own list of known-bad files, and programs that newly start by
 * themselves. Both look on this computer and report only what matters: a file that is on the list, an entry that was not
 * there at the first look. Nobody gets a list of the other files or entries. They only read; nothing is stopped or removed.
 */
const digest = (s: string) => createHash('sha256').update(s).digest('hex');

// ---- Reading files that anyone may have put there --------------------------------------------------
/** Larger files are skipped (installers and videos, hardly ever malware). */
const MAX_FILE = 512 * 1024 * 1024;
const MAX_TEXT = 4 * 1024 * 1024;
const codeOf = (e: unknown) => (e as NodeJS.ErrnoException).code ?? '';
/** Not there (any more), or not a file after all. Anything else means: there is something we could not look at. */
const gone = (e: unknown) => ['ENOENT', 'ESRCH', 'ENOTDIR', 'ELOOP', 'ENXIO'].includes(codeOf(e));

/**
 * File names are bytes, and not always valid text. Such a name is shown with its odd bytes written out, and opened by
 * `raw`: the text alone would name another file, one that isn't there.
 */
export interface Name {
  name: string;
  raw?: Buffer;
}
export function nameOf(b: Buffer): Name {
  const name = b.toString('utf8');
  if (Buffer.from(name, 'utf8').equals(b)) return { name };
  return {
    name: [...b]
      .map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : `\\x${x.toString(16).padStart(2, '0')}`))
      .join(''),
    raw: b,
  };
}
const below = (dir: string | Buffer, n: Buffer) => Buffer.concat([Buffer.from(dir), Buffer.from('/'), n]);
export const listNames = async (dir: string | Buffer): Promise<Name[]> => {
  try {
    return (await readdir(dir, { encoding: 'buffer' })).map(nameOf);
  } catch {
    return [];
  }
};

/** This agent runs as root: a pipe or device left in someone's folder must never make it wait. */
/** Missing on Windows at runtime, although Node's types always declare it. */
const NOFOLLOW = (fsc as { O_NOFOLLOW?: number }).O_NOFOLLOW;
async function openFile(path: string | Buffer, follow: boolean): Promise<FileHandle | null> {
  // Windows has no O_NOFOLLOW: refuse a link (or junction) first, then make sure what was opened is that same file,
  // so a link swapped in between can't be read through either.
  const before = !follow && NOFOLLOW === undefined ? await lstat(path) : null;
  if (before?.isSymbolicLink()) throw Object.assign(new Error('a link is not followed here'), { code: 'ELOOP' });
  const f = await open(path, fsc.O_RDONLY | fsc.O_NONBLOCK | (follow ? 0 : (NOFOLLOW ?? 0)));
  const st = await f.stat();
  if (before && (st.ino !== before.ino || st.dev !== before.dev)) {
    await f.close();
    throw Object.assign(new Error('the file changed while it was opened'), { code: 'ELOOP' });
  }
  if (st.isFile()) return f;
  await f.close();
  return null;
}
export async function safeText(path: string | Buffer, follow = true): Promise<string | null | undefined> {
  let f: FileHandle | null;
  try {
    f = await openFile(path, follow);
  } catch (e) {
    return codeOf(e) === 'ENOENT' ? undefined : null;
  }
  if (!f) return undefined; // a folder, or a device such as /dev/null (a service that is switched off)
  try {
    if ((await f.stat()).size > MAX_TEXT) return null;
    const b = Buffer.alloc(MAX_TEXT + 1);
    let n = 0;
    for (;;) {
      const r = await f.read(b, n, b.length - n, null);
      if (!r.bytesRead) break;
      n += r.bytesRead;
      if (n > MAX_TEXT) return null;
    }
    return b.toString('utf8', 0, n);
  } catch {
    return null;
  } finally {
    await f.close();
  }
}

/**
 * Checksums of files that did not change since. The key has no path or name in it, only the file's number, size and
 * times; ctime can't be set back by the person who owns the file. Kept on disk too (`HashCache`), or a computer with many
 * files would begin again after every restart.
 */
export interface HashCache {
  load(): Record<string, string>;
  save(all: Record<string, string>): void;
}
const hashes = new Map<string, { sha256: string; round: number }>();
let round = 0;
let changed = false;
/** A file changed within the last moments can change again without a new time: read again next time. */
const SETTLED_MS = 2000;
async function hashOf(path: string | Buffer, follow: boolean): Promise<string | null> {
  const f = await openFile(path, follow);
  if (!f) return null;
  try {
    const s = await f.stat({ bigint: true });
    if (s.size === 0n || s.size > BigInt(MAX_FILE)) return null;
    const key = [s.dev, s.ino, s.size, s.mtimeNs, s.ctimeNs].join(':'); // inode numbers repeat across filesystems
    const known = hashes.get(key);
    if (known) {
      known.round = round;
      return known.sha256;
    }
    const h = createHash('sha256');
    const b = Buffer.allocUnsafe(1024 * 1024);
    for (;;) {
      const r = await f.read(b, 0, b.length, null);
      if (!r.bytesRead) break;
      h.update(b.subarray(0, r.bytesRead));
    }
    const sha256 = h.digest('hex');
    if (Date.now() - Number(s.ctimeMs) > SETTLED_MS) {
      hashes.set(key, { sha256, round });
      changed = true;
    }
    return sha256;
  } finally {
    await f.close();
  }
}
export const sha256File = (path: string | Buffer, follow = true): Promise<string | null> =>
  hashOf(path, follow).catch(() => null);

// ---- Known-bad files -------------------------------------------------------------------------------
/** depth 0: the file itself. as: how to name it in the answer. */
export interface Place {
  path: string;
  depth: number;
  as?: string;
  /** Already known: a program that only its own user can open. */
  sha256?: string;
}
/** unfinished: nothing found so far, and the search goes on behind the check-ins. */
export interface SearchAnswer {
  found: { sha256: string; path: string }[] | null;
  unfinished?: true;
  note?: string;
}
export interface SearchOptions {
  files?: number;
  waitMs?: number;
  cache?: HashCache;
}
export type BadFileSearch = (
  places: Place[] | (() => Promise<Place[]>),
  bad: ReadonlySet<string>,
  o?: SearchOptions,
) => Promise<SearchAnswer>;

/** The desktop's own names for someone's folders ("Téléchargements"), from ~/.config/user-dirs.dirs. */
async function desktopFolders(p: Probe, home: string): Promise<string[]> {
  const t = await p.text?.(`${home}/.config/user-dirs.dirs`);
  if (!t) return [];
  const out: string[] = [];
  // Anyone can write this file: plain steps only, and lines longer than a path can be are not looked at.
  for (const line of t.split('\n').slice(0, 200)) {
    const [key, quoted = ''] = [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1).trim()];
    if (
      (key !== 'XDG_DOWNLOAD_DIR' && key !== 'XDG_DESKTOP_DIR') ||
      quoted.length > 4096 ||
      !quoted.startsWith('"') ||
      !quoted.endsWith('"')
    )
      continue;
    const value = quoted.slice(1, -1).replaceAll(/\\(.)/g, '$1');
    const parts = value.split('/').filter(Boolean);
    const dir =
      parts[0] === '$HOME' ? [home, ...parts.slice(1)].join('/') : value.startsWith('/') ? `/${parts.join('/')}` : '';
    if (dir && dir !== '/' && dir !== home && !parts.includes('..')) out.push(dir);
  }
  return out;
}
/** The name a program was started with ("/opt/x/y"): anyone may read it, but the program can change it. */
export const startedAs = (p: Probe, pid: string) => p.read(`/proc/${pid}/cmdline`)?.split('\0')[0]?.trim() || undefined;

const PROGRAMS_AT_ONCE = 200;
/** Checksums of programs that only their own user can open, by file number, size and times (as `hashes`). */
const ofUsers = new Map<string, string>();
/**
 * The files of the running programs. Run by hand as administrator, the agent sees them all. The service doesn't: that takes the right to
 * read every program's memory (CAP_SYS_PTRACE). So it asks as the user each program runs as, who may see their own. Of
 * root's programs it knows the name they were started with; those in the system's folders are searched anyway.
 */
async function runningFiles(p: Probe, homes: string[]): Promise<Place[]> {
  const out: Place[] = [];
  const shown = (exe: string) => short(exe.replace(/ \(deleted\)$/, ''), homes);
  const byUser = new Map<string, string[]>();
  for (const d of p.list('/proc').filter((x) => /^\d+$/.test(x))) {
    const exe = p.link?.(`/proc/${d}/exe`);
    if (exe) {
      out.push({ path: `/proc/${d}/exe`, depth: 0, as: shown(exe) });
      continue;
    }
    const status = p.read(`/proc/${d}/status`) ?? '';
    const uid = /^Uid:\s+(\d+)\s+\1\s+\1\s/m.exec(status)?.[1];
    const gid = /^Gid:\s+(\d+)\s+\1\s+\1\s/m.exec(status)?.[1];
    if (uid && uid !== '0' && gid) byUser.set(`${uid}:${gid}`, [...(byUser.get(`${uid}:${gid}`) ?? []), d]);
    else {
      const name = startedAs(p, d);
      if (name?.startsWith('/')) out.push({ path: name, depth: 0, as: short(name, homes) });
    }
  }
  if (p.uid?.() !== 0) return out;
  for (const [who, pids] of [...byUser].slice(0, 100)) {
    const [uid, gid] = who.split(':') as [string, string];
    const as = (cmd: string, ...args: string[]) =>
      p.run('setpriv', [`--reuid=${uid}`, `--regid=${gid}`, '--clear-groups', '--', cmd, ...args], 30_000);
    const files = new Map<string, { pid: string; exe: string }>();
    for (let i = 0; i < pids.length; i += PROGRAMS_AT_ONCE) {
      const at = pids.slice(i, i + PROGRAMS_AT_ONCE).map((d) => `/proc/${d}/exe`);
      // Programs that ended meanwhile, or hide even from their own user, are left out of the answers.
      const links = new Map(lines((await as('find', ...at, '-maxdepth', '0', '-printf', '%p %l\\n')).out));
      for (const [link, key] of lines((await as('stat', '-L', '-c', '%n %d:%i:%s:%Y:%Z', ...at)).out))
        if (links.has(link)) files.set(key, { pid: link, exe: links.get(link)! });
    }
    // Opened by that user, too: a deleted file, or one inside a container, has no path of ours.
    const unknown = [...files].filter(([key]) => !ofUsers.has(key));
    for (let i = 0; i < unknown.length; i += 20) {
      const part = unknown.slice(i, i + 20);
      const sums = new Map(
        (await as('sha256sum', ...part.map(([, f]) => f.pid))).out
          .split('\n')
          .map((l) => /^([0-9a-f]{64}) [ *](\S+)$/.exec(l))
          .flatMap((m) => (m ? [[m[2]!, m[1]!] as const] : [])),
      );
      for (const [key, f] of part) if (sums.has(f.pid)) ofUsers.set(key, sums.get(f.pid)!);
    }
    for (const [key, f] of files)
      if (ofUsers.has(key)) out.push({ path: f.pid, depth: 0, as: shown(f.exe), sha256: ofUsers.get(key)! });
  }
  if (ofUsers.size > 20_000) ofUsers.clear();
  return out;
}
/** "/proc/42/exe rest of the line", one for each program. */
const lines = (t: string) =>
  t.split('\n').flatMap((l) => {
    const m = /^(\/proc\/\d+\/exe) (.+)$/.exec(l);
    return m ? [[m[1]!, m[2]!] as [string, string]] : [];
  });

/** Where programs run from and where downloads land. Not the whole disk: that would take hours and look at everyone's documents. */
export async function badFilePlaces(p: Probe, homes: string[]): Promise<Place[]> {
  const at = (depth: number, ...paths: string[]) => paths.map((path) => ({ path, depth, as: short(path, homes) }));
  const running = await runningFiles(p, homes);
  // As a service this agent has its own, empty /tmp (PrivateTmp). The real one is where dnb-agent.service puts it, to read only.
  const real = process.env.DNB_AGENT_REAL_TMP;
  const out = [
    ...running,
    ...at(1, '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin'),
    ...at(6, '/opt'),
    ...['/tmp', '/var/tmp'].map((d) => ({ path: real ? `${real}${d}` : d, depth: 4, as: d })),
    { path: '/dev/shm', depth: 4, as: '/dev/shm' },
  ];
  for (const h of homes) {
    out.push(
      ...at(4, ...new Set([`${h}/Downloads`, `${h}/Desktop`, ...(await desktopFolders(p, h))])),
      ...at(2, `${h}/.local/bin`, `${h}/bin`, `${h}/.config/autostart`),
      { path: h, depth: 1, as: '~' },
    );
  }
  return out;
}

const MAX_FOUND = 50;
const SAVE_EVERY_MS = 60_000;
interface Search {
  list: string;
  stop?: 'changed' | 'enough' | 'too many';
  found: Map<string, { sha256: string; path: string }>;
  unreadable: Set<string>;
  files: number;
  answer?: SearchAnswer;
  end: Promise<void>;
}
let search: Search | undefined;
let loaded = false;

async function look(
  s: Search,
  places: Place[],
  bad: ReadonlySet<string>,
  maxFiles: number,
  save: (force?: boolean) => void,
) {
  const seen = new Set<string>();
  const file = async (path: string | Buffer, as: string, follow = false) => {
    if (++s.files > maxFiles) {
      s.stop = 'too many';
      return;
    }
    try {
      const sha256 = await hashOf(path, follow);
      if (sha256 && bad.has(sha256)) s.found.set(`${sha256} ${as}`, { sha256, path: as });
    } catch (e) {
      if (!gone(e)) s.unreadable.add(as);
    }
    if (s.found.size >= MAX_FOUND) s.stop ??= 'enough';
    save();
  };
  const walk = async (dir: string | Buffer, as: string, depth: number): Promise<void> => {
    try {
      for await (const e of await opendir(dir as string, { encoding: 'buffer' as BufferEncoding })) {
        if (s.stop) return;
        const raw = e.name as unknown as Buffer;
        const name = `${as}/${nameOf(raw).name}`;
        if (e.isFile()) await file(below(dir, raw), name);
        else if (e.isDirectory() && depth > 1) await walk(below(dir, raw), name, depth - 1);
      }
    } catch (e) {
      if (!gone(e)) s.unreadable.add(as);
    }
  };
  for (const { path, depth, as = path, sha256 } of places) {
    if (s.stop) return;
    if (sha256) {
      if (bad.has(sha256)) s.found.set(`${sha256} ${as}`, { sha256, path: as });
      continue;
    }
    if (depth === 0) {
      await file(path, as, true);
      continue;
    }
    // The place itself may be a link (Downloads on another disk); links below it are not followed.
    let real: string;
    try {
      real = await realpath(path);
    } catch (e) {
      if (!gone(e)) s.unreadable.add(as);
      continue;
    }
    if ((real !== path && /^\/(proc|sys|dev)(\/|$)/.test(real)) || real === '/' || seen.has(`${real} ${depth}`))
      continue;
    seen.add(`${real} ${depth}`);
    if (
      await lstat(real).then(
        (x) => x.isDirectory(),
        () => false,
      )
    )
      await walk(real, as, depth);
  }
}
function begin(
  list: string,
  places: Place[] | (() => Promise<Place[]>),
  bad: ReadonlySet<string>,
  maxFiles: number,
  cache?: HashCache,
): Search {
  if (!loaded && cache) {
    loaded = true;
    try {
      for (const [k, sha256] of Object.entries(cache.load()))
        if (/^[0-9a-f]{64}$/.test(sha256)) hashes.set(k, { sha256, round });
    } catch {
      /* starts empty */
    }
  }
  round++;
  let saved = Date.now();
  const save = (force = false) => {
    if (!cache || !changed || (!force && Date.now() - saved < SAVE_EVERY_MS)) return;
    saved = Date.now();
    changed = false;
    try {
      cache.save(Object.fromEntries([...hashes].map(([k, v]) => [k, v.sha256])));
    } catch {
      /* only costs time */
    }
  };
  const s: Search = { list, found: new Map(), unreadable: new Set(), files: 0, end: Promise.resolve() };
  s.end = (async () => {
    let failed = false;
    try {
      await look(s, typeof places === 'function' ? await places() : places, bad, maxFiles, save);
    } catch {
      failed = true;
    }
    const complete = !s.stop && !failed;
    // What this search didn't meet is gone, if it looked everywhere. One that never does would keep everything: what two searches didn't meet goes.
    if (complete || hashes.size > 2 * maxFiles)
      for (const [k, v] of hashes)
        if (v.round < (complete ? round : round - 1)) {
          hashes.delete(k);
          changed = true;
        }
    save(true);
    const n = s.unreadable.size;
    const note = n ? `${n} file${n === 1 ? '' : 's'} or folder${n === 1 ? '' : 's'} could not be read` : undefined;
    // Something bad is an answer, even when not everything was looked at. "Nothing" is one only after looking everywhere.
    s.answer = s.found.size
      ? { found: [...s.found.values()] }
      : failed || s.stop === 'changed'
        ? { found: null, note: 'the search was not finished' }
        : s.stop === 'too many'
          ? { found: null, note: `there are more than ${maxFiles} files to look through` }
          : { found: [], ...(note ? { note } : {}) };
  })();
  return s;
}
/**
 * One search at a time, which goes on behind the check-ins: many files, or a network drive that stopped answering, must
 * not hold up the other facts. A finished answer is handed out once; the next question starts a new search.
 */
export const findBadFiles: BadFileSearch = async (
  places,
  bad,
  { files = 200_000, waitMs = 10 * 60_000, cache } = {},
) => {
  const list = digest([...bad].sort((a, b) => a.localeCompare(b)).join());
  const until = Date.now() + waitMs;
  const wait = async (s: Search) => {
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([
      s.end,
      new Promise<void>((r) => {
        timer = setTimeout(r, Math.max(0, until - Date.now()));
      }),
    ]);
    clearTimeout(timer);
  };
  const GOES_ON: SearchAnswer = { found: null, unfinished: true, note: 'the search goes on, nothing was found so far' };
  if (search && (search.list !== list || search.stop === 'changed')) {
    search.stop ??= 'changed';
    if (!search.answer) await wait(search);
    if (!search.answer) return GOES_ON;
    search = undefined;
  }
  const s = (search ??= begin(list, places, bad, files, cache));
  if (!s.answer) await wait(s);
  if (s.answer) {
    if (search === s) search = undefined;
    return s.answer;
  }
  return s.found.size ? { found: [...s.found.values()] } : GOES_ON;
};
/** A single command (dnb-agent facts) ends anyway, also when a search has not. */
export const searching = () => !!search && !search.answer;

// ---- Programs that start by themselves ---------------------------------------------------------------
export interface StartupEntry {
  kind: 'system service' | 'user service' | 'scheduled job' | 'sign-in program' | 'start script';
  path: string;
  sha256: string;
  changed?: boolean;
  runs?: string;
}
/** What was there at the first look: path → content. Stays on this computer. */
export interface StartupRecord {
  at: string;
  known: Record<string, string>;
}
export interface Baseline {
  load(): StartupRecord | null;
  save(r: StartupRecord): void;
}
/** What the server lists as approved; also computed there (services/detections.ts). */
export const approvalKey = (e: { path: string; sha256: string }) => digest(`${e.sha256} ${e.path}`).slice(0, 32);
const MAX_ADDED = 100;

/** Left behind by package managers and editors: exactly the endings systemd ignores too. */
const LEFTOVER = /^\.|(~|\.(dpkg-(old|new|tmp|dist|bak|backup|remove)|ucf-(old|new|dist)|rpmnew|rpmsave|rpmorig|swp))$/;
/** cronie (Fedora, Red Hat) runs every other file in its folders, whatever it is called. */
const CRON_SKIPS = /^\.|(~|\.(rpmnew|rpmsave|rpmorig))$/;
/** Debian's own cron runs only such names. */
const CRON_RUNS = /^[\w-]+$/;
const UNIT = /\.(service|timer|socket|path)$/;
interface Found {
  kind: StartupEntry['kind'];
  path: string;
  raw?: Buffer;
  /** A folder in a home that leads out of it. */ leadsTo?: string;
}
async function startupFiles(p: Probe, homes: string[]): Promise<Found[]> {
  const real = async (x: string) => (p.real ? await p.real(x) : p.realpath(x));
  const out: Found[] = [];
  const names = async (d: string): Promise<Name[]> => {
    // The agent is root: a folder in someone's home that is a link to /root (or another person's home) must not make it read
    // and report what is there. A link within the home (dotfiles kept elsewhere) is fine; any other is reported itself.
    const h = homes.find((x) => d.startsWith(`${x}/`));
    const to = h ? await real(d) : null;
    if (h && to && !to.startsWith(`${(await real(h)) ?? h}/`)) {
      if (!out.some((x) => x.path === d)) out.push({ kind: 'user service', path: d, leadsTo: to });
      return [];
    }
    return p.names ? p.names(d) : p.list(d).map((name) => ({ name }));
  };
  const add = async (
    kind: StartupEntry['kind'],
    dir: string,
    ok: (f: string) => boolean = (f) => !LEFTOVER.test(f),
  ) => {
    for (const f of await names(dir))
      if (ok(f.name)) out.push({ kind, path: `${dir}/${f.name}`, ...(f.raw ? { raw: below(dir, f.raw) } : {}) });
  };
  const units = async (kind: StartupEntry['kind'], dir: string) => {
    await add(kind, dir, (f) => UNIT.test(f));
    // "foo.service.d/x.conf" (and "service.d", for all services) can change what a service starts.
    for (const { name: d } of await names(dir))
      if (/(^|\.)(service|timer|socket|path)\.d$/.test(d)) await add(kind, `${dir}/${d}`, (f) => f.endsWith('.conf'));
  };
  for (const d of ['/etc/systemd', '/usr/local/lib/systemd', '/usr/lib/systemd', '/lib/systemd']) {
    if (d === '/lib/systemd' && p.realpath('/lib') !== '/lib') continue; // the same folder as /usr/lib/systemd
    await units('system service', `${d}/system`);
    await units('user service', `${d}/user`);
    await add('system service', `${d}/system-generators`);
  }
  await units('system service', '/etc/systemd/system.control');
  await units('user service', '/etc/xdg/systemd/user');
  await units('user service', '/usr/local/share/systemd/user');
  await add('sign-in program', '/etc/update-motd.d');
  await add('sign-in program', '/etc/X11/Xsession.d');
  for (const f of ['/etc/crontab', '/etc/anacrontab']) out.push({ kind: 'scheduled job', path: f });
  const debian = p.exists('/var/lib/dpkg/status') && !p.exists('/var/lib/dpkg/info/cronie.list');
  const cron = (f: string) => (debian ? CRON_RUNS.test(f) : !CRON_SKIPS.test(f));
  for (const d of ['/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly'])
    await add('scheduled job', d, cron);
  for (const d of ['/var/spool/cron/crontabs', '/var/spool/cron'])
    await add('scheduled job', d, (f) => !CRON_SKIPS.test(f)); // named after people: "anna.lee"
  for (const f of ['/etc/rc.local', '/etc/rc.d/rc.local', '/etc/ld.so.preload'])
    out.push({ kind: 'start script', path: f });
  await add('start script', '/etc/init.d');
  await add('start script', '/etc/udev/rules.d', (f) => f.endsWith('.rules'));
  await add('sign-in program', '/etc/profile.d');
  await add('sign-in program', '/etc/xdg/autostart', (f) => f.endsWith('.desktop'));
  for (const h of homes) {
    await units('user service', `${h}/.config/systemd/user.control`);
    await units('user service', `${h}/.config/systemd/user`);
    await units('user service', `${h}/.local/share/systemd/user`);
    await add('sign-in program', `${h}/.config/autostart`, (f) => f.endsWith('.desktop'));
    await add('sign-in program', `${h}/.config/plasma-workspace/env`);
  }
  return out;
}
/** The program only, never what it is given: a command line can hold a password. */
const program = (t: string) => /^(?:ExecStart|Exec)=[-@:+!]*"?([^\s"]+)/m.exec(t)?.[1];

const AT_ONCE = 25;
const VERIFY_BUDGET_MS = 150_000;
/**
 * Of these files, the ones that came with an installed package and are still as the package made them. Only an answer of a
 * check that ran to its end counts: what a check that was cut off did not mention is not "unchanged". Looked up in
 * portions, so that after a large update every round gets further.
 */
async function fromPackages(p: Probe, files: string[]): Promise<Set<string>> {
  const ok = new Set<string>();
  const until = Date.now() + VERIFY_BUDGET_MS;
  const changedIn = (out: string) =>
    new Set(
      out
        .split('\n')
        .filter((l) => l.includes(' /'))
        .map((l) => l.slice(l.indexOf(' /') + 1)),
    ); // "??5?????? c /etc/crontab", "missing   /usr/…"
  const owner = new Map<string, string>();
  const names = new Map(files.map((f) => [f, [f]]));
  let verify: (pkgs: string[]) => Promise<{ ok: boolean; out: string; finished?: boolean }>;
  if (p.exists('/var/lib/dpkg/status')) {
    // A package may know the file by its place before /lib and /usr/lib became one.
    for (const f of files) if (f.startsWith('/usr/lib/')) names.get(f)!.push(f.slice(4));
    // In portions: someone with thousands of long names in their own folder must not make the one call too big for everybody.
    const all = [...names.values()].flat();
    let out = '';
    for (let i = 0; i < all.length && Date.now() < until; i += 300)
      out += `${(await p.run('dpkg-query', ['-S', ...all.slice(i, i + 300)], 60_000)).out}\n`;
    for (const l of out.split('\n')) {
      const i = l.indexOf(': /');
      if (i > 0 && !/^(local )?diversion /.test(l)) owner.set(l.slice(i + 2), l.slice(0, i).split(', ')[0]!);
    }
    verify = (pkgs) => p.run('dpkg', ['-V', ...pkgs], 60_000);
  } else if (p.exists('/usr/bin/rpm')) {
    for (const f of files) {
      if (Date.now() > until) break;
      const r = await p.run('rpm', ['-qf', '--qf', '%{NVRA}\\n', f], 20_000);
      if (r.ok) owner.set(f, r.out.split('\n')[0]!.trim());
    }
    verify = (pkgs) => p.run('rpm', ['-V', '--nodeps', '--noscripts', ...pkgs], 60_000);
  } else return ok;
  const pkgs = [...new Set(owner.values())];
  for (let i = 0; i < pkgs.length && Date.now() < until; i += AT_ONCE) {
    const part = new Set(pkgs.slice(i, i + AT_ONCE));
    const v = await verify([...part]);
    if (v.finished === false || (!v.ok && !v.out)) continue; // it ends with an error, and says why, when something differs
    const changed = changedIn(v.out);
    for (const [f, n] of names)
      if (n.some((x) => part.has(owner.get(x) ?? '')) && !n.some((x) => changed.has(x))) ok.add(f);
  }
  return ok;
}

/** show: how a path is written in the answer. approved: keys of entries an administrator approved. */
export async function startupEntries(
  p: Probe,
  homes: string[],
  baseline: Baseline,
  show: (path: string) => string = (x) => x,
  approved: ReadonlySet<string> = new Set(),
): Promise<{ added: StartupEntry[]; more?: number; baselineAt: string }> {
  const now: (StartupEntry & { real: string | null })[] = [];
  const resolve = async (x: string) => (p.real ? await p.real(x) : p.realpath(x)) ?? x;
  for (const { kind, path, raw, leadsTo } of await startupFiles(p, homes)) {
    if (leadsTo) {
      now.push({ kind, path, sha256: digest(`leads to ${leadsTo}`), real: null });
      continue;
    }
    const own = homes.some((h) => path.startsWith(`${h}/`));
    // In a person's home the agent (root) never reads through a symlink: ~/.config/autostart/x -> /etc/shadow would
    // otherwise make root open the target. The link counts as unreadable, which is reported like any other new entry.
    const t = await p.text!(raw ?? path, !own);
    if (t === undefined || t?.trim() === '') continue;
    const real = raw ? null : await resolve(path);
    // What such a link leads to is part of what was seen (and approved): the place always, its content too within the same home.
    const to = own && t === null && !raw ? (p.link?.(path) ?? null) : null;
    if (to !== null) {
      const home = homes.find((h) => path.startsWith(`${h}/`))!;
      const inside = real !== null && real.startsWith(`${await resolve(home)}/`);
      now.push({
        kind,
        path,
        sha256: digest(`link to ${to} ${inside ? ((await p.hash?.(real, false)) ?? 'unreadable') : real}`),
        real,
      });
      continue;
    }
    // snapd writes the number of the current version into its services: not a change of what they start.
    const sha256 =
      t === null
        ? digest(`unreadable ${(await p.hash?.(raw ?? path, !own)) ?? ''}`)
        : digest(
            /^snap[.-]/.test(path.split('/').pop()!)
              ? t.replace(/(snap-[\w-]+?|\/snap\/[\w-]+)([-/])x?\d+(?=\.mount|\/|\s|$)/g, '$1$2N')
              : t,
          );
    const runs = t && !(own && real !== path) ? program(t) : undefined;
    now.push({ kind, path, sha256, ...(runs ? { runs } : {}), real });
  }
  let record = baseline.load();
  if (!record) {
    record = { at: new Date().toISOString(), known: Object.fromEntries(now.map((e) => [e.path, e.sha256])) };
    baseline.save(record);
  }
  const known = new Map(Object.entries(record.known));
  let added = now.filter((e) => known.get(e.path) !== e.sha256);
  if (added.length) {
    const fine = await fromPackages(p, [...new Set(added.map((e) => e.real).filter((x) => x !== null))]);
    const good = added.filter((e) => e.real !== null && fine.has(e.real));
    added = added.filter((e) => !good.includes(e));
    // Remembered, so that an update is looked up once and not every five minutes.
    if (good.length) {
      for (const e of good) known.set(e.path, e.sha256);
      baseline.save({ ...record, known: Object.fromEntries(known) });
    }
  }
  const all = added
    .map(({ real: _r, ...e }) => ({
      ...e,
      path: show(e.path),
      ...(e.runs ? { runs: show(e.runs) } : {}),
      ...(known.has(e.path) ? { changed: true } : {}),
    }))
    .filter((e) => !approved.has(approvalKey(e)));
  return {
    added: all.slice(0, MAX_ADDED),
    ...(all.length > MAX_ADDED ? { more: all.length - MAX_ADDED } : {}),
    baselineAt: record.at,
  };
}
