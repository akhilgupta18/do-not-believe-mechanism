import { describe, expect, it } from 'vitest';
import { collectFacts, type Probe } from './collectors.ts';

/** A fake machine: files, directories, symlinks and command outputs. */
function fake(o: { files?: Record<string, string>; dirs?: Record<string, string[]>; links?: Record<string, string>; cmds?: Record<string, string | null> }): Probe {
  return {
    run: async (cmd, args) => { const k = [cmd, ...args].join(' '); const out = o.cmds?.[k]; return out === undefined || out === null ? { ok: false, out: '' } : { ok: true, out }; },
    read: (p) => o.files?.[p] ?? null,
    list: (d) => o.dirs?.[d] ?? [],
    exists: (p) => p in (o.files ?? {}),
    realpath: (p) => o.links?.[p] ?? p,
  };
}

describe('Linux collector', () => {
  const base = { '/etc/os-release': 'PRETTY_NAME="Ubuntu 24.04 LTS"\nVERSION_ID="24.04"\n', '/proc/1/comm': 'systemd\n', '/proc/77/comm': 'falcon-sensor\n' };
  it('detects LVM-on-LUKS root, ufw and a running EDR', async () => {
    const f = await collectFacts('linux', fake({
      files: { ...base, '/proc/self/mounts': '/dev/mapper/vg-root / ext4 rw 0 0\n', '/sys/block/dm-1/dm/uuid': 'LVM-abc', '/sys/block/dm-0/dm/uuid': 'CRYPT-LUKS2-1234-sda3_crypt\n' },
      dirs: { '/proc': ['1', '77', 'self'], '/sys/block/dm-1/slaves': ['dm-0'] },
      links: { '/dev/mapper/vg-root': '/dev/dm-1' },
      cmds: { 'ufw status': 'Status: active\n' },
    }));
    expect(f).toMatchObject({ osType: 'linux', osVersion: '24.04', diskEncrypted: true, firewallEnabled: true, edrRunning: true });
    expect(f.evidence.disk).toMatch(/dm-crypt/);
    expect(f.evidence.edr).toBe('falcon-sensor running');
  });
  it('reports plain disks, no firewall and no EDR as false (fail closed), with evidence', async () => {
    const f = await collectFacts('linux', fake({ files: { ...base, '/proc/77/comm': 'bash', '/proc/self/mounts': '/dev/sda1 / ext4 rw 0 0\n' }, dirs: { '/proc': ['1', '77'] }, cmds: { 'iptables -S INPUT': '-P INPUT ACCEPT\n' } }));
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
    expect(f.evidence.firewall).toMatch(/could not be read/); // nft was unreadable
  });
  it('accepts an nftables input chain with policy drop', async () => {
    const f = await collectFacts('linux', fake({ files: { ...base, '/proc/self/mounts': '' }, cmds: { 'nft list ruleset': 'table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}' } }));
    expect(f.firewallEnabled).toBe(true);
  });
});

describe('macOS collector', () => {
  it('FileVault, application firewall, EDR and serial', async () => {
    const f = await collectFacts('darwin', fake({ cmds: {
      'sw_vers -productVersion': '14.5\n', 'fdesetup status': 'FileVault is On.\n',
      '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': 'Firewall is enabled. (State = 1)\n',
      'ps -axo comm': '/sbin/launchd\n/Library/CS/falcond\n/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\n', 'ioreg -rd1 -c IOPlatformExpertDevice': '  "IOPlatformSerialNumber" = "C02XK1ABJG5H"\n',
    } }));
    expect(f).toMatchObject({ osType: 'macos', osVersion: '14.5', diskEncrypted: true, firewallEnabled: true, edrRunning: true, serialNumber: 'C02XK1ABJG5H' });
  });
  it('FileVault off and firewall disabled', async () => {
    const f = await collectFacts('darwin', fake({ cmds: { 'sw_vers -productVersion': '13.6', 'fdesetup status': 'FileVault is Off.', '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': 'Firewall is disabled. (State = 0)', 'ps -axo comm': '/sbin/launchd' } }));
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
  });
});

describe('Windows collector', () => {
  const bl = 'powershell.exe -NoProfile -NonInteractive -Command (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection")';
  const netsh = 'netsh advfirewall show allprofiles state';
  it('BitLocker on, all firewall profiles on, Defender for Endpoint running', async () => {
    const f = await collectFacts('win32', fake({ cmds: {
      [bl]: '1\r\n', [netsh]: 'Domain Profile Settings:\r\nState                                 ON\r\nPrivate Profile Settings:\r\nState                                 ON\r\nPublic Profile Settings:\r\nState                                 ON\r\n',
      'tasklist /FO CSV /NH': '"System","4","Services","0","144 K"\r\n"MsSense.exe","5120","Services","0","40,112 K"\r\n',
    } }));
    expect(f).toMatchObject({ osType: 'windows', diskEncrypted: true, firewallEnabled: true, edrRunning: true });
  });
  it('one firewall profile off means the firewall check fails; BitLocker off', async () => {
    const f = await collectFacts('win32', fake({ cmds: { [bl]: '2', [netsh]: 'State ON\r\nState OFF\r\nState ON\r\n', 'tasklist /FO CSV /NH': '"System","4"' } }));
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
  });
});
