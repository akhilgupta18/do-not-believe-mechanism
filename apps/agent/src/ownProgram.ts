import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { psQuoted, systemTool, toolEnv } from './collectors.ts';

/**
 * The service runs this program as root or SYSTEM. Whoever may change the program, or a folder on the way to it, could run
 * whatever they like that way. So an administrator can't enroll a computer with a program that others may replace.
 */
export interface Entry {
  path: string;
  owner: string;
  /** Windows, and access lists on macOS: who may do what. */ rules?: {
    sid: string;
    rights: number;
    inheritOnly: boolean;
    allow: boolean;
  }[];
  /** Elsewhere. */ mode?: number;
  gid?: number;
}

/** SYSTEM, Administrators, and Windows' own installer. */
const TRUSTED = new Set(['S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464']);
const CREATE = 0x2 | 0x4;
const REPLACE = 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000; // delete in it, delete, change rights, take over, everything
const GENERIC_WRITE = 0x40000000;

/** `chain`: the program first, then each folder up to the root. The first one that others may change, or undefined. */
export function changeable(chain: Entry[], os: string): string | undefined {
  return chain.find((e, i) => {
    // Linux: also where the group is root's. With an access list (setfacl) this bit is its mask, the most that anybody named in it can
    // have: without the bit nobody else may write, whatever the list says; with it, it could be anyone. So the list itself isn't
    // needed, nor a tool to read it, which often isn't there. macOS keeps its lists apart from the mode: they come as `rules`.
    if (
      os !== 'win32' &&
      (e.owner !== '0' || (e.mode ?? 0) & 0o002 || ((e.mode ?? 0) & 0o020 && (os === 'linux' || e.gid !== 0)))
    )
      return true;
    // New files next to the program count, too (Windows loads libraries from there); a new folder at the top of the disk doesn't.
    const bad = i <= 1 ? CREATE | REPLACE | GENERIC_WRITE : REPLACE;
    return (
      (os === 'win32' && !TRUSTED.has(e.owner)) ||
      (e.rules ?? []).some((r) => r.allow && !r.inheritOnly && !TRUSTED.has(r.sid) && (r.rights & bad) !== 0)
    );
  })?.path;
}

/**
 * macOS: what `ls -lde` lists below a file, such as ` 0: user:bob inherited allow add_file,delete_child`. The mode says nothing about it.
 * Not even the group "admin" counts as root: its people's programs have its rights without asking for a password.
 */
export function macRules(ls: string): NonNullable<Entry['rules']> {
  const BITS: Record<string, number> = {
    write: 0x2,
    add_file: 0x2,
    append: 0x4,
    add_subdirectory: 0x4,
    delete_child: 0x40,
    delete: 0x10000,
    writesecurity: 0x40000,
    chown: 0x80000,
  };
  // Nothing that would let anyone exchange a program.
  const HARMLESS = new Set(
    'read,execute,list,search,readattr,writeattr,readextattr,writeextattr,readsecurity,synchronize,file_inherit,directory_inherit,limit_inherit,only_inherit'.split(
      ',',
    ),
  );
  return ls.split('\n').flatMap((l) => {
    if (!/^\s*\d+: /.test(l)) return [];
    const m = /^\s*\d+: (.+?) (?:inherited )?(allow|deny) (\S+)\s*$/.exec(l);
    if (!m) throw new Error(`an access rule that is not understood: ${l.trim().slice(0, 80)}`);
    const words = m[3]!.split(',');
    const strange = words.find((w) => !Object.hasOwn(BITS, w) && !HARMLESS.has(w));
    if (strange !== undefined && m[2] === 'allow')
      throw new Error(`an access right that is not known: ${strange.slice(0, 40)}`);
    return [
      {
        sid: ['user:root', 'group:wheel'].includes(m[1]!) ? 'S-1-5-18' : m[1]!,
        rights: words.reduce((n, w) => n | (BITS[w] ?? 0), 0),
        inheritOnly: words.includes('only_inherit'),
        allow: m[2] === 'allow',
      },
    ];
  });
}

function parents(path: string): string[] {
  const out = [path];
  for (let d = dirname(path); d !== out.at(-1); d = dirname(d)) out.push(d);
  return out;
}
const powershell = (script: string) =>
  execFileSync(systemTool('powershell'), ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: toolEnv(),
    encoding: 'utf8',
    windowsHide: true,
    timeout: 60_000,
  });
/**
 * Asked of .NET, not with Get-Acl: that needs a module, which may not load. What an administrator copied may belong to their own
 * account: whoever is in the Administrators group (or runs this, elevated) counts as that group.
 */
export const ACL = (paths: string[]) =>
  `$ErrorActionPreference='Stop'; $s=[System.Security.Principal.SecurityIdentifier]; $ag='S-1-5-32-544'; $ad=@([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value); try { $n=(New-Object $s $ag).Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]; foreach($m in @(([ADSI]"WinNT://./$n,group").Invoke('Members'))) { $ad+=(New-Object $s (([byte[]]$m.GetType().InvokeMember('objectSid','GetProperty',$null,$m,$null)),0)).Value } } catch { }; function N($x) { if ($ad -contains $x) { $ag } else { $x } }; $o=foreach($p in @(${paths.map(psQuoted).join(',')})) { if([IO.Directory]::Exists($p)){$a=[IO.Directory]::GetAccessControl($p)}else{$a=[IO.File]::GetAccessControl($p)}; @{path=$p; owner=(N $a.GetOwner($s).Value); rules=@($a.GetAccessRules($true,$true,$s) | ForEach-Object { @{sid=(N $_.IdentityReference.Value); rights=[int]$_.FileSystemRights; inheritOnly=[bool]($_.PropagationFlags -band 2); allow=($_.AccessControlType -eq 'Allow')} })} }; ConvertTo-Json -Compress -Depth 4 @($o)`;

export interface Machine {
  os: string;
  program: string;
  elevated: () => boolean;
  look: (paths: string[]) => Entry[];
  /** Another place for the service's file, and another way to read it (tests). */ service?: string;
  startedBy?: (service: string) => string;
  /** Linux: the folders with units, and what systemd says it would start. */ unitFolders?: string[];
  systemd?: () => string;
}
export const thisMachine = (): Machine => ({
  os: process.platform,
  program: process.execPath,
  elevated: () =>
    process.platform === 'win32'
      ? /S-1-16-(12288|16384)\b/.test(
          execFileSync(systemTool('whoami'), ['/groups', '/fo', 'csv', '/nh'], {
            env: toolEnv(),
            encoding: 'utf8',
            windowsHide: true,
          }),
        )
      : process.getuid?.() === 0,
  look: (paths) =>
    process.platform === 'win32'
      ? (JSON.parse(powershell(ACL(paths))) as Entry[])
      : paths.map((path) => {
          const s = lstatSync(path);
          return {
            path,
            owner: String(s.uid),
            mode: s.mode,
            gid: s.gid,
            ...(process.platform === 'darwin'
              ? { rules: macRules(execFileSync('/bin/ls', ['-lde', path], { encoding: 'utf8', timeout: 10_000 })) }
              : {}),
          };
        }),
});

/** The file that says what is run as root (docs/guides/devices.md). On Windows the installer makes the task from the program it checked. */
const SERVICE: Record<string, string | undefined> = {
  darwin: '/Library/LaunchDaemons/com.donotbelieve.agent.plist',
  linux: '/etc/systemd/system/dnb-agent.service',
};
/** macOS: the program that launchd starts, by its full path. */
export function startedBy(service: string): string {
  const json = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', service], {
    encoding: 'utf8',
    timeout: 10_000,
  });
  const plist = JSON.parse(json) as { Program?: unknown; ProgramArguments?: unknown[] };
  const program = plist.Program ?? plist.ProgramArguments?.[0]; // as launchd does it
  if (typeof program !== 'string' || !program.startsWith('/'))
    throw new Error(`${service} names no program by its full path`);
  return program;
}

const UNIT = 'dnb-agent.service';
/** Where systemd looks for units and for what is added to them (systemd.unit(5)). */
const UNIT_FOLDERS = [
  '/etc/systemd/system.control',
  '/run/systemd/system.control',
  '/run/systemd/transient',
  '/run/systemd/generator.early',
  '/etc/systemd/system',
  '/run/systemd/system',
  '/run/systemd/generator',
  '/usr/local/lib/systemd/system',
  '/usr/lib/systemd/system',
  '/lib/systemd/system',
  '/run/systemd/generator.late',
];
/** Folders whose files change our unit, also the ones for all services and for all whose name begins with "dnb-", and those files. */
function addedTo(folders: string[]): string[] {
  const there = folders
    .flatMap((f) => [`${UNIT}.d`, 'dnb-.service.d', 'service.d'].map((d) => join(f, d)))
    .filter((d) => existsSync(d));
  return there.flatMap((d) => [
    d,
    ...readdirSync(d)
      .filter((x) => x.endsWith('.conf'))
      .map((x) => join(d, x))
      .filter((x) => realpathSync(x) !== '/dev/null'), // switched off
  ]);
}
const askSystemd = () =>
  execFileSync(
    existsSync('/usr/bin/systemctl') ? '/usr/bin/systemctl' : '/bin/systemctl',
    ['show', '--no-pager', '--all', UNIT],
    {
      encoding: 'utf8',
      timeout: 20_000,
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
/**
 * What systemd itself would start, with everything that was added to the unit: the files it read, and the one program.
 * undefined: it has no such service yet.
 */
export function unitAsRead(shown: string): { files: string[]; program: string } | undefined {
  const lines = shown.split('\n').map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)] as const);
  const value = (k: string) => lines.find(([n]) => n === k)?.[1] ?? '';
  const state = value('LoadState');
  if (state === 'not-found') return undefined;
  if (state !== 'loaded') throw new Error(`systemd can't use ${UNIT} (${state || 'no answer'})`);
  if (value('NeedDaemonReload') !== 'no')
    throw new Error(`${UNIT} was changed and systemd hasn't read it yet: run "systemctl daemon-reload"`);
  const all = lines.filter(([n, v]) => /^Exec[A-Z]\w*$/.test(n) && v.startsWith('{'));
  // systemd shows some of them twice, once with more detail (…Ex).
  const others = all.find(([n]) => n !== 'ExecStart' && n !== 'ExecStartEx');
  if (others) throw new Error(`${UNIT} runs more than the agent: ${others[0].replace(/Ex$/, '')}`);
  const starts = all.filter(([n]) => n === 'ExecStart');
  if (starts.length !== 1) throw new Error(`${UNIT} starts ${starts.length} programs, not one`);
  const program = /^\{ path=(\/.*?) ; argv\[\]=/.exec(starts[0]![1])?.[1];
  if (!program) throw new Error(`${UNIT} names no program by its full path`);
  return { files: [value('FragmentPath'), ...value('DropInPaths').split(' ')].filter(Boolean), program };
}

/**
 * Why this program must not become a service, or undefined: it may. What could not be found out counts as a reason, too: `run` only
 * says it, but nobody enrolls a computer on a guess. From a checkout (Node itself), and without full rights, nothing is asked.
 * `running`: this is the service. On Linux it can't ask systemd (packaging/dnb-agent.service), and systemd has just started it: then
 * only who may change the files is looked at.
 */
export function programProblem(m: Machine = thisMachine(), running = false): string | undefined {
  let where: string | undefined;
  let what = 'this program';
  let asking = 'who may change this program';
  let how = '';
  try {
    if (/[\\/]node(\.exe)?$/i.test(m.program) || !m.elevated()) return undefined;
    const look = (chain: string[]) => {
      const seen = m.look(chain);
      if (seen.length !== chain.length) throw new Error(`${seen.length} of ${chain.length} answers`);
      const found = changeable(seen, m.os);
      const e = seen.find((x) => x.path === found);
      if (m.os === 'linux' && e && e.owner === '0' && !((e.mode ?? 0) & 0o002))
        how = ` (its group, or somebody named in an access list; "chmod g-w ${found}" closes it to both)`;
      return found;
    };
    /** The file itself, and the folders on the way to it; where it is a link, also those on the way to the link. */
    const open = (path: string) => {
      const real = realpathSync(path);
      const link = join(realpathSync(dirname(path)), basename(path));
      return look(parents(real)) ?? (link === real ? undefined : look(parents(dirname(link))));
    };
    where = open(m.program);
    const service = m.service ?? SERVICE[m.os];
    const installed = !!service && existsSync(service);
    let files: string[] = [];
    let named: string | undefined;
    if (m.os === 'linux') {
      files = [...(installed ? [service] : []), ...addedTo(m.unitFolders ?? UNIT_FOLDERS)];
      if (!where && !running) {
        asking = 'what the service starts';
        let shown: string | undefined;
        try {
          shown = (m.systemd ?? askSystemd)();
        } catch (e) {
          // No systemd on this computer, and no unit for it either: nothing to look at.
          if (installed)
            throw new Error(`systemd didn't say what it would start: ${(e as Error).message}`, { cause: e });
        }
        const unit = shown === undefined ? undefined : unitAsRead(shown);
        if (!unit && installed && shown !== undefined) throw new Error(`systemd doesn't know ${service}`);
        files = [...new Set([...files, ...(unit?.files ?? [])])];
        named = unit?.program;
        asking = 'who may change this program';
      }
    } else if (installed) files = [service];
    for (const f of files) {
      if (where) break;
      where = open(f);
      if (where) what = 'what this file names';
    }
    // Only this program has been looked at, so it has to be the one that is started: not another copy, nor a shell with a script.
    if (!where && m.os === 'darwin' && installed) named = (m.startedBy ?? startedBy)(service);
    if (!where && named !== undefined) {
      if (realpathSync(named) !== realpathSync(m.program))
        return `${m.os === 'linux' ? UNIT : service} starts ${named} with full rights, and that is not this program. Run this with the program it names, or correct the file`;
      where = open(named);
    }
  } catch (e) {
    return `it could not be checked ${asking} (${(e as Error).message.split('\n')[0]!.slice(0, 200)}). The service runs it with full rights, so only ${m.os === 'win32' ? 'administrators' : 'root'} may be able to change it`;
  }
  return (
    where &&
    `others than ${m.os === 'win32' ? 'administrators' : 'root'} may change ${where}${how}. The service runs ${what} with full rights, so they could take over the computer. Install it as the guide says (${m.os === 'win32' ? 'C:\\Program Files\\DoNotBelieve' : m.os === 'darwin' ? '/Library/PrivilegedHelperTools' : '/usr/local/bin'}), then run this again`
  );
}
