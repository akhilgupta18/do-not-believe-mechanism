import { describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultRunner } from './browserCert.ts';
import { collectFacts, systemProbe, type Probe } from './collectors.ts';

/** A fake machine: files, directories, symlinks and command outputs. */
function fake(o: {
  files?: Record<string, string>;
  dirs?: Record<string, string[]>;
  links?: Record<string, string>;
  cmds?: Record<string, string | null>;
  rx?: [RegExp, string][];
}): Probe {
  return {
    run: async (cmd, args) => {
      const k = [cmd, ...args].join(' ');
      const out = o.cmds?.[k] ?? o.rx?.find(([re]) => re.test(k))?.[1];
      return out === undefined || out === null ? { ok: false, out: '' } : { ok: true, out };
    },
    read: (p) => o.files?.[p] ?? null,
    list: (d) => o.dirs?.[d] ?? [],
    exists: (p) => p in (o.files ?? {}),
    realpath: (p) => o.links?.[p] ?? p,
  };
}

describe('Linux collector', () => {
  const root = 'Name:\tx\nUid:\t0\t0\t0\t0\n';
  const base = {
    '/etc/os-release': 'PRETTY_NAME="Ubuntu 24.04 LTS"\nVERSION_ID="24.04"\n',
    '/proc/1/comm': 'systemd\n',
    '/proc/1/status': root,
    '/proc/77/comm': 'falcon-sensor\n',
    '/proc/77/status': root,
  };
  it('detects LVM-on-LUKS root, ufw and a running EDR', async () => {
    const f = await collectFacts(
      'linux',
      fake({
        files: {
          ...base,
          '/proc/self/mounts': '/dev/mapper/vg-root / ext4 rw 0 0\n',
          '/sys/block/dm-1/dm/uuid': 'LVM-abc',
          '/sys/block/dm-0/dm/uuid': 'CRYPT-LUKS2-1234-sda3_crypt\n',
        },
        dirs: { '/proc': ['1', '77', 'self'], '/sys/block/dm-1/slaves': ['dm-0'] },
        links: { '/dev/mapper/vg-root': '/dev/dm-1' },
        cmds: {
          'iptables -S': '-P INPUT DROP\n-N ufw-before-input\n-A INPUT -j ufw-before-input\n',
          'ip6tables -S': '-P INPUT DROP\n',
        },
      }),
    );
    expect(f.evidence.firewall).toMatch(/^ufw active/);
    expect(f).toMatchObject({
      osType: 'linux',
      osVersion: '24.04',
      diskEncrypted: true,
      firewallEnabled: true,
      edrRunning: true,
    });
    expect(f.evidence.disk).toMatch(/dm-crypt/);
    expect(f.evidence.edr).toBe('falcon-sensor running');
  });
  it('an EDR name in a process the user started is not an EDR (only root processes count)', async () => {
    const f = await collectFacts(
      'linux',
      fake({
        files: {
          ...base,
          '/proc/77/status': 'Name:\tfalcon-sensor\nUid:\t1000\t1000\t1000\t1000\n',
          '/proc/self/mounts': '/dev/sda1 / ext4 rw 0 0\n',
        },
        dirs: { '/proc': ['1', '77'] },
        cmds: {},
      }),
    );
    expect(f.edrRunning).toBe(false);
  });
  it('reports plain disks, no firewall and no EDR as false (fail closed), with evidence', async () => {
    const f = await collectFacts(
      'linux',
      fake({
        files: { ...base, '/proc/77/comm': 'bash', '/proc/self/mounts': '/dev/sda1 / ext4 rw 0 0\n' },
        dirs: { '/proc': ['1', '77'] },
        cmds: { 'iptables -S': '-P INPUT ACCEPT\n' },
      }),
    );
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
    expect(f.evidence.firewall).toMatch(/could not be read/); // nft was unreadable
  });
  it('accepts an nftables input chain with policy drop', async () => {
    const f = await collectFacts(
      'linux',
      fake({
        files: { ...base, '/proc/self/mounts': '' },
        cmds: {
          'nft list ruleset':
            'table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}',
        },
      }),
    );
    expect(f.firewallEnabled).toBe(true);
  });
});

describe('macOS collector', () => {
  it('FileVault, application firewall, EDR and serial', async () => {
    const f = await collectFacts(
      'darwin',
      fake({
        cmds: {
          'sw_vers -productVersion': '14.5\n',
          'fdesetup status': 'FileVault is On.\n',
          '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': 'Firewall is enabled. (State = 1)\n',
          'ps -axo ruser=,comm=':
            'root /sbin/launchd\nroot /Library/CS/falcond\nalice /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\nalice /Users/alice/falcond\n',
          'ioreg -rd1 -c IOPlatformExpertDevice': '  "IOPlatformSerialNumber" = "C02XK1ABJG5H"\n',
        },
      }),
    );
    expect(f).toMatchObject({
      osType: 'macos',
      osVersion: '14.5',
      diskEncrypted: true,
      firewallEnabled: true,
      edrRunning: true,
      serialNumber: 'C02XK1ABJG5H',
    });
  });
  it('FileVault off and firewall disabled', async () => {
    const f = await collectFacts(
      'darwin',
      fake({
        cmds: {
          'sw_vers -productVersion': '13.6',
          'fdesetup status': 'FileVault is Off.',
          '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': 'Firewall is disabled. (State = 0)',
          'ps -axo comm': '/sbin/launchd',
        },
      }),
    );
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
  });
});

it.runIf(process.platform === 'linux')(
  'acting as somebody else gets a session of its own, away from the terminal',
  async () => {
    const dir = mkdtempSync(join(tmpdir(), 'runuser-'));
    const path = process.env.PATH;
    writeFileSync(join(dir, 'runuser'), '#!/bin/sh\nps -o sid= -p $$\n', { mode: 0o755 });
    process.env.PATH = `${dir}:${path}`;
    try {
      const mine = defaultRunner('ps', ['-o', 'sid=', '-p', String(process.pid)]).stdout.trim();
      const stays = defaultRunner('sh', ['-c', 'ps -o sid= -p $$']).stdout.trim();
      const theirs = defaultRunner('runuser', []).stdout.trim();
      const probed = (await systemProbe.run('runuser', [])).out.trim();
      expect(stays).toBe(mine);
      expect(theirs).toMatch(/^\d+$/);
      expect(theirs).not.toBe(mine);
      expect(probed).toMatch(/^\d+$/);
      expect(probed).not.toBe(mine);
    } finally {
      process.env.PATH = path;
      rmSync(dir, { recursive: true });
    }
  },
);

describe('Windows collector', () => {
  it.each(['cyserver.exe', 'CyServer.exe', 'xagt.exe', 'elastic-endpoint.exe', 'elastic-agent.exe'])(
    'recognises %s, in any capitals, as Windows does',
    async (name) => {
      const asked = (args: string) =>
        [...args.matchAll(/Name='([^']+)'/g)].some((m) => m[1]!.toLowerCase() === name.toLowerCase());
      const p = fake({});
      const f = await collectFacts('win32', {
        ...p,
        run: async (cmd, args, t) =>
          args.join(' ').includes('Win32_Process')
            ? { ok: true, finished: true, out: asked(args.join(' ')) ? `${name}\r\n` : '' }
            : p.run(cmd, args, t),
      });
      expect(f.edrRunning).toBe(true);
    },
  );
  const bl =
    'powershell.exe -NoProfile -NonInteractive -Command (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection")';
  const netsh = 'netsh advfirewall show allprofiles state';
  it('BitLocker on, all firewall profiles on, Defender for Endpoint running', async () => {
    const f = await collectFacts(
      'win32',
      fake({
        cmds: {
          [bl]: '1\r\n',
          [netsh]:
            'Domain Profile Settings:\r\nState                                 ON\r\nPrivate Profile Settings:\r\nState                                 ON\r\nPublic Profile Settings:\r\nState                                 ON\r\n',
        },
        rx: [[/Win32_Process -Filter .*Name='MsSense\.exe'.*S-1-5-18/, 'MsSense.exe\r\n']],
      }),
    );
    expect(f).toMatchObject({ osType: 'windows', diskEncrypted: true, firewallEnabled: true, edrRunning: true });
  });
  it('the firewall: what is in force, and only when all three profiles are on', async () => {
    const fw = async (out: string, more: Record<string, string> = {}) =>
      (
        await collectFacts(
          'win32',
          fake({
            cmds: { ...more },
            rx: [
              [/Get-NetFirewallProfile -PolicyStore ActiveStore/, out],
              [/Win32_Process/, ''],
            ],
          }),
        )
      ).firewallEnabled;
    expect(await fw('True,True,True')).toBe(true);
    for (const x of ['True,NotConfigured,True', 'True,False,True', 'True', '']) expect(await fw(x), x).toBe(false);
  });
  it('a PowerShell that was cut off is asked again, and "not known" is said', async () => {
    let n = 0;
    const slow = fake({ rx: [[/Win32_Process/, '']] });
    const run = slow.run;
    slow.run = async (cmd, args, ms) =>
      /BitLockerProtection/.test(args.join(' '))
        ? ++n === 1
          ? { ok: false, out: '', finished: false }
          : { ok: true, out: '1', finished: true }
        : run(cmd, args, ms);
    expect((await collectFacts('win32', slow)).diskEncrypted).toBe(true);
    expect(n).toBe(2);
    slow.run = async () => ({ ok: false, out: '', finished: false });
    const f = await collectFacts('win32', slow);
    expect(f).toMatchObject({ diskEncrypted: false, edrRunning: false });
    expect(f.evidence.disk).toContain('in time');
    expect(f.evidence.edr).toContain('unknown');
  });
  it('one firewall profile off means the firewall check fails; BitLocker off', async () => {
    const f = await collectFacts(
      'win32',
      fake({ cmds: { [bl]: '2', [netsh]: 'State ON\r\nState OFF\r\nState ON\r\n' }, rx: [[/Win32_Process/, '']] }),
    );
    expect(f).toMatchObject({ diskEncrypted: false, firewallEnabled: false, edrRunning: false });
  });
});

describe('EDR spoofing (review 2026-12-09)', () => {
  it('macOS: a link named like an EDR to a setuid-root program is not root by its REAL user', async () => {
    const f = await collectFacts(
      'darwin',
      fake({
        cmds: {
          'sw_vers -productVersion': '14.5',
          'ps -axo ruser=,comm=': 'root /sbin/launchd\nalice /Users/alice/falcond\n',
        },
      }),
    );
    expect(f.edrRunning).toBe(false);
  });
  it('Windows: the check asks for the SYSTEM account by its SID, not by its (translated) name', async () => {
    let asked = '';
    const p = fake({});
    const run = p.run;
    p.run = async (cmd, args) => {
      const k = [cmd, ...args].join(' ');
      if (k.includes('Win32_Process')) asked = k;
      return run(cmd, args);
    };
    await collectFacts('win32', p);
    expect(asked).toContain("'S-1-5-18'");
    expect(asked).not.toMatch(/NT AUTHORITY/);
  });
});

describe('what does not count (review 2026-12-22)', () => {
  const linux = (o: { uuid?: string; ipt?: string }) =>
    collectFacts(
      'linux',
      fake({
        files: {
          '/etc/os-release': 'VERSION_ID="24.04"',
          '/proc/self/mounts': '/dev/dm-0 / ext4 rw 0 0\n',
          ...(o.uuid ? { '/sys/block/dm-0/dm/uuid': o.uuid } : {}),
        },
        dirs: { '/proc': [], '/sys/block/dm-0/slaves': [] },
        cmds: o.ipt ? { 'iptables -S': o.ipt, 'ip6tables -S': o.ipt } : {},
      }),
    );
  it('a verified (dm-verity) disk is not an encrypted one', async () => {
    expect((await linux({ uuid: 'CRYPT-VERITY-0123-root' })).diskEncrypted).toBe(false);
    expect((await linux({ uuid: 'CRYPT-LUKS2-0123-root' })).diskEncrypted).toBe(true);
  });
  it('a rule about one address is not a firewall; a last rule for everything is', async () => {
    expect((await linux({ ipt: '-P INPUT ACCEPT\n-A INPUT -s 10.0.0.9/32 -j DROP\n' })).firewallEnabled).toBe(false);
    expect(
      (
        await linux({
          ipt: '-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable\n',
        })
      ).firewallEnabled,
    ).toBe(true);
  });
  it('BitLocker that is suspended or still encrypting is not on', async () => {
    const bl =
      'powershell.exe -NoProfile -NonInteractive -Command (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty("System.Volume.BitLockerProtection")';
    for (const [v, on] of [
      ['1', true],
      ['2', false],
      ['3', false],
      ['5', false],
    ] as const)
      expect([v, (await collectFacts('win32', fake({ cmds: { [bl]: v } }))).diskEncrypted]).toEqual([v, on]);
  });
});
