import { execFile } from 'node:child_process';
import { readFileSync, readdirSync, existsSync, realpathSync } from 'node:fs';
import { hostname as osHostname, release } from 'node:os';

/**
 * Device posture collectors (Linux, macOS, Windows). Every probe is a read-only, non-privileged
 * command or file read with a short timeout; anything that cannot be determined reports `false`
 * (fail closed), with the evidence recorded so admins can see WHY.
 *
 * Commands and files go through injectable adapters, so platform logic is unit-testable anywhere.
 */
export interface Probe {
  run(cmd: string, args: string[]): Promise<{ ok: boolean; out: string }>;
  read(path: string): string | null;
  list(dir: string): string[];
  exists(path: string): boolean;
  realpath(path: string): string | null;
}
export interface Facts {
  osType: 'linux' | 'macos' | 'windows' | 'unknown'; osVersion: string; diskEncrypted: boolean; edrRunning: boolean; firewallEnabled: boolean;
  serialNumber?: string; hostname: string;
  evidence: Record<string, string>;
}

export const systemProbe: Probe = {
  run: (cmd, args) => new Promise((resolve) => {
    execFile(cmd, args, { timeout: 5000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => resolve({ ok: !err, out: String(stdout ?? '') }));
  }),
  read: (p) => { try { return readFileSync(p, 'utf8'); } catch { return null; } },
  list: (d) => { try { return readdirSync(d); } catch { return []; } },
  exists: (p) => existsSync(p),
  realpath: (p) => { try { return realpathSync(p); } catch { return null; } },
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
  const seen = new Set<string>();
  const isCrypt = (dev: string, depth = 0): boolean => {
    if (depth > 6 || seen.has(dev)) return false; seen.add(dev);
    const name = (p.realpath(dev) ?? dev).split('/').pop() ?? '';
    if (!name) return false;
    const uuid = p.read(`/sys/block/${name}/dm/uuid`)?.trim() ?? '';
    if (uuid.startsWith('CRYPT-')) return true;
    // LVM-on-LUKS etc.: walk the devices this one is built on.
    return p.list(`/sys/block/${name}/slaves`).some((s) => isCrypt(`/dev/${s}`, depth + 1));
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
  }
  if (!fw) {
    const ipt = await p.run('iptables', ['-S', 'INPUT']);
    if (!ipt.ok) unreadable = true;
    if (ipt.ok && (/^-P INPUT (DROP|REJECT)/m.test(ipt.out) || /-j (DROP|REJECT)/.test(ipt.out))) { fw = true; ev.firewall = 'iptables INPUT filtering'; }
  }
  ev.firewall ??= unreadable
    ? 'no active host firewall detected; nftables/iptables rules could not be read (run the agent as a system service)'
    : 'no active host firewall detected (ufw, firewalld, nftables, iptables)';

  // EDR: a known endpoint-protection process is running.
  const procs = p.list('/proc').filter((d) => /^\d+$/.test(d)).map((pid) => p.read(`/proc/${pid}/comm`)?.trim() ?? '').filter(Boolean);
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
  const ps = await p.run('ps', ['-axo', 'comm']);
  const procs = ps.out.split('\n').map((l) => l.trim().split('/').pop() ?? '').filter(Boolean);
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
  const ps = (cmd: string) => p.run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd]);
  // BitLocker on the system drive (ProtectionStatus 1 = On). Readable without admin via the shell.
  const bl = await ps('(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection")');
  const blv = firstLine(bl.out);
  const encrypted = bl.ok && (blv === '1' || blv === '3' || blv === '5'); // 1/3/5 = protection on
  ev.disk = `BitLocker protection status: ${blv || 'unknown'}`;
  // Locale-independent first (Get-NetFirewallProfile prints True/False on every Windows language);
  // netsh's "State ON" text is only English, kept as a fallback.
  const nfp = await ps('(Get-NetFirewallProfile | ForEach-Object { $_.Enabled }) -join ","');
  let states: string[] = nfp.ok ? firstLine(nfp.out).split(',').map((x) => x.trim().toUpperCase()).filter((x) => x === 'TRUE' || x === 'FALSE').map((x) => (x === 'TRUE' ? 'ON' : 'OFF')) : [];
  if (!states.length) {
    const fwr = await p.run('netsh', ['advfirewall', 'show', 'allprofiles', 'state']);
    states = [...fwr.out.matchAll(/State\s+(ON|OFF)/gi)].map((m) => m[1]!.toUpperCase());
  }
  const fw = states.length > 0 && states.every((s) => s === 'ON');
  ev.firewall = states.length ? `profiles: ${states.join(', ')}` : 'firewall state unavailable';
  const tl = await p.run('tasklist', ['/FO', 'CSV', '/NH']);
  const procs = [...tl.out.matchAll(/^"([^"]+)"/gm)].map((m) => m[1]!);
  const edr = edrList().find((n) => procs.includes(n));
  ev.edr = edr ? `${edr} running` : 'no known EDR process running';
  const bios = await ps('(Get-CimInstance Win32_BIOS).SerialNumber');
  return { osType: 'windows', osVersion: cleanVersion(ver), diskEncrypted: encrypted, edrRunning: !!edr, firewallEnabled: fw, serialNumber: firstLine(bios.out) || undefined, hostname: osHostname(), evidence: ev };
}

/** One odd BIOS string must not make the server refuse the whole check-in (the device would go stale). */
const clean = (s: string | undefined, max: number) => s?.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').trim().slice(0, max).trim() || undefined;

export async function collectFacts(platform: NodeJS.Platform = process.platform, probe: Probe = systemProbe): Promise<Facts> {
  const f = await collect(platform, probe);
  return { ...f, serialNumber: clean(f.serialNumber, 100), hostname: clean(f.hostname, 253) ?? 'unknown' };
}

async function collect(platform: NodeJS.Platform, probe: Probe): Promise<Facts> {
  if (platform === 'linux') return linux(probe);
  if (platform === 'darwin') return macos(probe);
  if (platform === 'win32') return windows(probe);
  return { osType: 'unknown', osVersion: '0', diskEncrypted: false, edrRunning: false, firewallEnabled: false, hostname: osHostname(), evidence: { os: `unsupported platform ${platform}` } };
}
