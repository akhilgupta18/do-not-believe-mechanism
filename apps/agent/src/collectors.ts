import { execFile } from 'node:child_process';
import { readFileSync, readdirSync, existsSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { access, realpath, stat } from 'node:fs/promises';
import { hostname as osHostname, release } from 'node:os';
import { findBadFiles, listNames, safeText, sha256File, type BadFileSearch, type Name } from './detect.ts';
import { collectHealth, type Health, type HealthRules } from './health.ts';

/**
 * Device posture collectors (Linux, macOS, Windows). Every probe is a read-only, non-privileged
 * command or file read with a short timeout; anything that cannot be determined reports `false`
 * (fail closed), with the evidence recorded shown by `dnb-agent facts`, so that people can see WHY.
 *
 * Commands and files go through injectable adapters, so platform logic is unit-testable anywhere.
 */
export interface Probe {
  run(cmd: string, args: string[], timeoutMs?: number): Promise<{ ok: boolean; out: string; /** false: cut off (time, output) or never started; `out` is then only a part */ finished?: boolean }>;
  read(path: string): string | null;
  /** The file's bytes (firmware variables are binary: read as text, a byte from 0x80 up would shift the rest). */
  bytes?(path: string): Buffer | null;
  list(dir: string): string[];
  exists(path: string): boolean;
  realpath(path: string): string | null;
  /** Last change, in milliseconds. */
  mtime?(path: string): number | null;
  uid?(): number | undefined;
  /** Where a link points, without following it further. */
  link?(path: string): string | null;
  /** Text of an ordinary file, never waiting for a pipe or device. undefined = not there; null = could not be read (or far too long). */
  /** follow=false: a symlink is not read through (files in people's homes: root must not open what a link points to). */
  text?(path: string | Buffer, follow?: boolean): Promise<string | null | undefined>;
  hash?(path: string | Buffer, follow?: boolean): Promise<string | null>;
  /** For places that can be on a network drive: these never hold up the whole agent. */
  names?(dir: string | Buffer): Promise<Name[]>;
  owner?(path: string): Promise<number | null>;
  real?(path: string): Promise<string | null>;
  there?(path: string): Promise<boolean>;
  badFiles?: BadFileSearch;
}
export interface Facts {
  osType: 'linux' | 'macos' | 'windows' | 'unknown'; osVersion: string; diskEncrypted: boolean; edrRunning: boolean; firewallEnabled: boolean;
  serialNumber?: string; hostname: string;
  evidence: Record<string, string>;
  /** Only the deeper checks the organization asked for (health.ts). */
  health?: Health;
}

/** By its full place: on Windows a bare name is looked for in the current folder first, and macOS' `sudo` keeps the person's PATH. */
export function systemTool(cmd: string, os: NodeJS.Platform = process.platform): string {
  if (/[\\/]/.test(cmd)) return cmd;
  if (os === 'win32') { const at = WINDOWS_TOOLS[cmd.toLowerCase().replace(/\.exe$/, '')]; return at ? `${process.env.SystemRoot ?? 'C:\\Windows'}\\System32\\${at}` : cmd; }
  if (os === 'darwin') return MAC_TOOLS[cmd] ?? cmd;
  return cmd;
}
/**
 * What a tool gets as its environment. Started from PowerShell 7, the agent would hand PowerShell 7's module folders on to Windows
 * PowerShell, which then can't load its own commands (Get-Acl, Get-ScheduledTask…). Without them it uses its own.
 */
export const toolEnv = (env: NodeJS.ProcessEnv = process.env, os: NodeJS.Platform = process.platform): NodeJS.ProcessEnv =>
  (os === 'win32' ? Object.fromEntries(Object.entries(env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')) : env);
const WINDOWS_TOOLS: Record<string, string> = { powershell: 'WindowsPowerShell\\v1.0\\powershell.exe', netsh: 'netsh.exe', certutil: 'certutil.exe', rundll32: 'rundll32.exe', whoami: 'whoami.exe', icacls: 'icacls.exe' };
/** The rules of every nftables chain that sees incoming traffic, one line each. */
function inputChains(ruleset: string): string[][] {
  const chains: string[][] = []; let now: string[] | undefined;
  for (const line of ruleset.split('\n').map((l) => l.trim())) {
    if (line.startsWith('chain ')) { now = []; chains.push(now); }
    else if (line.startsWith('}')) now = undefined;
    else if (line) now?.push(line);
  }
  return chains.filter((c) => c.some((l) => l.includes('hook input')));
}
const MAC_TOOLS: Record<string, string> = { sw_vers: '/usr/bin/sw_vers', fdesetup: '/usr/bin/fdesetup', ps: '/bin/ps', ioreg: '/usr/sbin/ioreg', open: '/usr/bin/open', security: '/usr/bin/security', dscacheutil: '/usr/bin/dscacheutil', launchctl: '/bin/launchctl', sudo: '/usr/bin/sudo' };

export const systemProbe: Probe = {
  run: (cmd, args, timeoutMs = 20_000) => new Promise((resolve) => {
    execFile(systemTool(cmd), args, { env: toolEnv(), timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => resolve({ ok: !err, out: String(stdout ?? ''), finished: !err || (typeof err.code === 'number' && !err.killed && !err.signal) }));
  }),
  read: (p) => { try { return readFileSync(p, 'utf8'); } catch { return null; } },
  bytes: (p) => { try { return readFileSync(p); } catch { return null; } },
  list: (d) => { try { return readdirSync(d); } catch { return []; } },
  exists: (p) => existsSync(p),
  realpath: (p) => { try { return realpathSync(p); } catch { return null; } },
  mtime: (p) => { try { return statSync(p).mtimeMs; } catch { return null; } },
  uid: () => process.getuid?.(),
  link: (p) => { try { return readlinkSync(p); } catch { return null; } },
  text: safeText, hash: sha256File, badFiles: findBadFiles, names: listNames,
  owner: (p) => stat(p).then((s) => s.uid, () => null), real: (p) => realpath(p).catch(() => null), there: (p) => access(p).then(() => true, () => false),
};

/** Well-known EDR / endpoint-protection processes (extend with DNB_AGENT_EDR_PROCESSES=a,b,c). */
export const EDR_PROCESSES = [
  'falcon-sensor', 'falcond', 'com.crowdstrike.falcon.Agent', 'CSFalconService.exe',              // CrowdStrike
  'mdatp', 'wdavdaemon', 'MsSense.exe', 'MsMpEng.exe',                                              // Microsoft Defender
  'sentinelone-agent', 's1-agent', 'SentinelAgent', 'SentinelAgent.exe',                            // SentinelOne
  'cbagentd', 'RepMgr.exe', 'cyserver', 'cytool', 'CortexXDR', 'traps_pmd', 'xagt', 'elastic-endpoint', 'elastic-agent',
];
const edrList = () => [...EDR_PROCESSES, ...(process.env.DNB_AGENT_EDR_PROCESSES ?? '').split(',').map((s) => s.trim()).filter(Boolean)];
const cleanVersion = (v: string) => (/^[0-9][0-9A-Za-z.\-]{0,30}/.exec(v.trim())?.[0] ?? '0');
const firstLine = (s: string) => s.split('\n').map((l) => l.trim()).find(Boolean) ?? '';

// ---- Linux ------------------------------------------------------------------------------------
async function linux(p: Probe): Promise<Facts> {
  const ev: Record<string, string> = {};
  const osr = p.read('/etc/os-release') ?? '';
  const ver = /^VERSION_ID="?([^"\n]+)"?/m.exec(osr)?.[1] ?? release();
  ev.os = (/^PRETTY_NAME="?([^"\n]+)"?/m.exec(osr)?.[1] ?? 'Linux') + ` (kernel ${release()})`;

  // Disk encryption: the device backing "/" must be (or sit on) a dm-crypt mapping (LUKS).
  let encrypted = false;
  const mounts = p.read('/proc/self/mounts') ?? '';
  const rootDev = mounts.split('\n').map((l) => l.split(' ')).find((f) => f[1] === '/')?.[0] ?? '';
  const seen = new Map<string, boolean>();
  const isCrypt = (dev: string, depth = 0): boolean => {
    if (depth > 6) return false; if (seen.has(dev)) return seen.get(dev)!; seen.set(dev, false);
    const answer = cryptBelow(dev, depth); seen.set(dev, answer); return answer;
  };
  const cryptBelow = (dev: string, depth: number): boolean => {
    const name = (p.realpath(dev) ?? dev).split('/').pop() ?? '';
    if (!name) return false;
    const uuid = p.read(`/sys/block/${name}/dm/uuid`)?.trim() ?? '';
    if (/^CRYPT-(LUKS\d*|PLAIN|LOOPAES|TCRYPT|BITLK|FVAULT2)-/.test(uuid)) return true;   // not CRYPT-VERITY: that is checked, not encrypted
    // LVM-on-LUKS etc.: walk the devices this one is built on. All of them: a volume over one plain and one encrypted disk is not encrypted.
    const parts = p.list(`/sys/block/${name}/slaves`);
    return parts.length > 0 && parts.every((s) => isCrypt(`/dev/${s}`, depth + 1));
  };
  if (rootDev.startsWith('/dev/')) encrypted = isCrypt(rootDev);
  ev.disk = encrypted ? `root filesystem ${rootDev} is on dm-crypt (LUKS)` : `root filesystem ${rootDev || 'unknown'} is not on dm-crypt`;

  // Firewall: nftables / iptables rules, ufw or firewalld active.
  let fw = false;
  const ufw = await p.run('ufw', ['status']);
  if (ufw.ok && /Status:\s*active/i.test(ufw.out)) { fw = true; ev.firewall = 'ufw active'; }
  if (!fw) { const fwd = await p.run('firewall-cmd', ['--state']); if (fwd.ok && /running/.test(fwd.out)) { fw = true; ev.firewall = 'firewalld running'; } }
  let unreadable = false;
  if (!fw) {
    const nft = await p.run('nft', ['list', 'ruleset']);
    if (!nft.ok) unreadable = true;
    if (nft.ok && /hook input[^;]*;[^}]*policy drop/s.test(nft.out)) { fw = true; ev.firewall = 'nftables input policy drop'; }
    // …or a last rule that refuses everything not allowed above; not a rule about one address.
    else if (nft.ok && inputChains(nft.out).some((c) => /^(counter( packets \d+ bytes \d+)? )?(drop|reject( with .+)?)( comment ".*")?$/.test(c.at(-1) ?? ''))) { fw = true; ev.firewall = 'nftables input filtering'; }
  }
  if (!fw) {
    const ipt = await p.run('iptables', ['-S', 'INPUT']);
    if (!ipt.ok) unreadable = true;
    if (ipt.ok && (/^-P INPUT (DROP|REJECT)/m.test(ipt.out) || /^-A INPUT -j (DROP|REJECT)( --reject-with \S+)?$/.test(ipt.out.trim().split('\n').at(-1) ?? ''))) {   // everything not allowed above; not a rule about one address
      fw = true; ev.firewall = 'iptables INPUT filtering'; }
  }
  ev.firewall ??= unreadable
    ? 'no active host firewall detected; nftables/iptables rules could not be read (run the agent as a system service)'
    : 'no active host firewall detected (ufw, firewalld, nftables, iptables)';

  // EDR: a known endpoint-protection process is running AS ROOT. Anyone can start a program named like an EDR
  // (cp /bin/sleep ~/falcon-sensor); nobody but root can start one as root.
  const asRoot = (pid: string) => /^Uid:\s+0\s/m.test(p.read(`/proc/${pid}/status`) ?? '');
  const procs = p.list('/proc').filter((d) => /^\d+$/.test(d) && asRoot(d)).map((pid) => p.read(`/proc/${pid}/comm`)?.trim() ?? '').filter(Boolean);
  const edr = edrList().find((n) => procs.includes(n) || procs.includes(n.slice(0, 15)));
  ev.edr = edr ? `${edr} running` : 'no known EDR process running';

  const serial = p.read('/sys/class/dmi/id/product_serial')?.trim() || p.read('/sys/class/dmi/id/product_uuid')?.trim() || undefined;
  return { osType: 'linux', osVersion: cleanVersion(ver), diskEncrypted: encrypted, edrRunning: !!edr, firewallEnabled: fw, serialNumber: serial, hostname: osHostname(), evidence: ev };
}

// ---- macOS ------------------------------------------------------------------------------------
async function macos(p: Probe): Promise<Facts> {
  const ev: Record<string, string> = {};
  const ver = firstLine((await p.run('sw_vers', ['-productVersion'])).out) || '0';
  ev.os = `macOS ${ver}`;
  const fv = await p.run('fdesetup', ['status']);
  const encrypted = fv.ok && /FileVault is On/i.test(fv.out);
  ev.disk = firstLine(fv.out) || 'fdesetup unavailable';
  const fwr = await p.run('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
  const fw = fwr.ok && /enabled|State = [12]/i.test(fwr.out);
  ev.firewall = firstLine(fwr.out) || 'socketfilterfw unavailable';
  // Full executable paths (`ps -c` truncates names to 16 characters, so a long name such as
  // com.crowdstrike.falcon.Agent could never match); compare by basename.
  // Only processes running as root count (a user can name any program like an EDR, but can't run it as root).
  // The REAL user (ruser): a link named like an EDR to a setuid-root program has effective user root, real user the person.
  const ps = await p.run('ps', ['-axo', 'ruser=,comm=']);
  const procs = ps.out.split('\n').map((l) => l.trim()).filter((l) => /^root\s/.test(l)).map((l) => l.replace(/^root\s+/, '').split('/').pop() ?? '').filter(Boolean);
  const edr = edrList().find((n) => procs.includes(n));
  ev.edr = edr ? `${edr} running` : 'no known EDR process running';
  const io = await p.run('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
  const serial = /"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/.exec(io.out)?.[1];
  return { osType: 'macos', osVersion: cleanVersion(ver), diskEncrypted: encrypted, edrRunning: !!edr, firewallEnabled: fw, serialNumber: serial, hostname: osHostname(), evidence: ev };
}

// ---- Windows ----------------------------------------------------------------------------------
async function windows(p: Probe): Promise<Facts> {
  const ev: Record<string, string> = {};
  const ver = release(); // e.g. 10.0.22631
  ev.os = `Windows ${ver}`;
  // Right after a start PowerShell can take long. Cut off, it says nothing about the computer: once more, before "not known" counts as "no".
  const ps = async (cmd: string) => {
    const ask = () => p.run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd], 45_000);
    const r = await ask(); return r.finished === false ? ask() : r;
  };
  // BitLocker on the system drive (ProtectionStatus 1 = On). Readable without admin via the shell.
  const bl = await ps('(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection")');
  const blv = firstLine(bl.out);
  const encrypted = bl.ok && blv === '1'; // on. Not 3 (still encrypting) or 5 (suspended: the key lies open on the disk)
  ev.disk = `BitLocker protection status: ${blv || (bl.finished === false ? 'unknown (PowerShell did not answer in time)' : 'unknown')}`;
  // Locale-independent first (Get-NetFirewallProfile prints True/False on every Windows language);
  // netsh's "State ON" text is only English, kept as a fallback.
  const nfp = await ps('(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { $_.Enabled }) -join ","');
  // The active store is what group policy and the local settings come to; a profile it can't tell about is not "on".
  const said = nfp.ok ? firstLine(nfp.out).split(',').map((x) => x.trim().toUpperCase()) : [];
  let states: string[] = said.every((x) => x === 'TRUE' || x === 'FALSE') ? said.map((x) => (x === 'TRUE' ? 'ON' : 'OFF')) : [];
  if (!states.length) {
    const fwr = await p.run('netsh', ['advfirewall', 'show', 'allprofiles', 'state']);
    states = [...fwr.out.matchAll(/State\s+(ON|OFF)/gi)].map((m) => m[1]!.toUpperCase());
  }
  const fw = states.length >= 3 && states.every((s) => s === 'ON');
  ev.firewall = states.length ? `profiles: ${states.join(', ')}` : 'firewall state unavailable';
  // Only processes running as SYSTEM count (a user can name any program like an EDR, but can't run it as SYSTEM).
  // By the account's fixed SID S-1-5-18: its name is translated ("NT-AUTORITÄT\SYSTEM" in German). Only the
  // known EDR names are looked up, so this stays fast.
  const names = edrList().filter((n) => /^[\w .-]+$/.test(n)).map((n) => `Name='${n}'`).join(' OR ');
  const sys = names ? await ps(`Get-CimInstance Win32_Process -Filter "${names}" | ForEach-Object { if ((Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq 'S-1-5-18') { $_.Name } }`) : { ok: true, out: '', finished: true };
  const procs = sys.out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const edr = edrList().find((n) => procs.includes(n));
  ev.edr = edr ? `${edr} running` : sys.finished === false ? 'unknown (PowerShell did not answer in time)' : 'no known EDR process running';
  const bios = await ps('(Get-CimInstance Win32_BIOS).SerialNumber');
  return { osType: 'windows', osVersion: cleanVersion(ver), diskEncrypted: encrypted, edrRunning: !!edr, firewallEnabled: fw, serialNumber: firstLine(bios.out) || undefined, hostname: osHostname(), evidence: ev };
}

/** One odd BIOS string must not make the server refuse the whole check-in (the device would go stale). */
const clean = (s: string | undefined, max: number) => s?.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').trim().slice(0, max).trim() || undefined;

export async function collectFacts(platform: NodeJS.Platform = process.platform, probe: Probe = systemProbe, want: readonly string[] = [], rules?: HealthRules): Promise<Facts> {
  const f = await collect(platform, probe);
  if (want.length) f.health = await collectHealth(platform, probe, want, rules);
  return { ...f, serialNumber: clean(f.serialNumber, 100), hostname: clean(f.hostname, 253) ?? 'unknown' };
}

async function collect(platform: NodeJS.Platform, probe: Probe): Promise<Facts> {
  if (platform === 'linux') return linux(probe);
  if (platform === 'darwin') return macos(probe);
  if (platform === 'win32') return windows(probe);
  return { osType: 'unknown', osVersion: '0', diskEncrypted: false, edrRunning: false, firewallEnabled: false, hostname: osHostname(), evidence: { os: `unsupported platform ${platform}` } };
}
