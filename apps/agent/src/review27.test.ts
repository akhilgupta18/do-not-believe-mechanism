/** The device agent: who may read its key, whose browsers, its clock, and facts that are never better than they are. */
import { spawn } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { memoryKeys } from '../../../tests/helpers/certify.ts';
import { makeCert } from '../../../tests/helpers/selfSigned.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import { DeviceAgent, privateOnWindows, type BrowserStore } from './agent.ts';
import { collectFacts, type Probe } from './collectors.ts';
import { enrollCommand } from './enrollCommand.ts';
import { forgetHalfDone } from './windowsPerson.ts';

describe('the state folder on Windows', () => {
  const grants = (level: string) => {
    const ran: string[][] = [];
    privateOnWindows('C:\\x', (cmd, args) => {
      ran.push(args);
      return /powershell/.test(cmd)
        ? 'S-1-5-32-544'
        : args[0] === '/groups'
          ? `"Mandatory Label\\Some Level","Label","${level}",""`
          : '"PC\\anna","S-1-5-21-1-2-3-1001"';
    });
    return ran.at(-1)!.join(' ');
  };
  it("made as administrator: closed to the administrator's own ordinary programs; made without: open to its owner", () => {
    for (const level of ['S-1-16-12288', 'S-1-16-16384']) {
      expect(grants(level)).not.toContain('1001');
      expect(grants(level)).toContain('S-1-5-18:(OI)(CI)F');
      expect(grants(level)).toContain('S-1-5-32-544:(OI)(CI)F');
    }
    expect(grants('S-1-16-8192')).toContain('*S-1-5-21-1-2-3-1001:(OI)(CI)F');
  });
  it("the folder's name is no part of the script, whatever is in it", () => {
    const name = "C:\\a'; calc; \u2019; calc; $(calc)";
    const asked: { script: string; env?: Record<string, string> }[] = [];
    privateOnWindows(name, (cmd, args, env) => {
      if (/powershell/.test(cmd)) asked.push({ script: args.at(-1)!, env });
      return /powershell/.test(cmd) ? 'S-1-5-18' : '"PC\\anna","S-1-5-21-1-2-3-1001"';
    });
    expect(asked).toHaveLength(1);
    expect(asked[0]!.script).not.toContain('calc');
    expect(asked[0]!.script).toContain('GetAccessControl($env:DNB_FOLDER)');
    expect(asked[0]!.env).toEqual({ DNB_FOLDER: name });
  });
  it("two processes that save at the same moment do not get in each other's way; what a crash left goes, what another one writes stays", async () => {
    const dir = tempDir('dnb-save-');
    const file = (x: string) => join(dir, x);
    const old = new Date(Date.now() - 3_600_000);
    for (const x of ['state.json.tmp', 'state.json.1.tmp', 'state.json.2.tmp', 'state.json.x.tmp'])
      writeFileSync(file(x), 'x');
    utimesSync(file('state.json.1.tmp'), old, old);
    const program = `
      const { DeviceAgent } = await import(${JSON.stringify(new URL('./agent.ts', import.meta.url).href)});
      const a = new DeviceAgent({ stateDir: ${JSON.stringify(dir)}, secureDir: () => undefined });
      console.log('ready');
      await new Promise((r) => process.stdin.once('data', r));
      for (let i = 0; i < 100; i++) { a.state = { deviceId: 'd', token: String(process.pid), n: i }; a.save(); }`;
    const all = [1, 2, 3].map(() => {
      const p = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', program]);
      let err = '';
      p.stderr.on('data', (d) => (err += d));
      return {
        ready: new Promise((r) => p.stdout.once('data', r)),
        go: () => p.stdin.end('go'),
        end: new Promise<string>((r) => p.on('exit', (code) => r(`${code} ${err}`.trim()))),
      };
    });
    await Promise.all(all.map((x) => x.ready));
    for (const x of all) x.go();
    const ends = await Promise.all(all.map((x) => x.end));
    expect(ends).toEqual(['0', '0', '0']);
    expect(JSON.parse(readFileSync(file('state.json'), 'utf8'))).toMatchObject({ n: 99 });
    expect(readdirSync(dir).sort((a, b) => a.localeCompare(b))).toEqual([
      'state.json',
      'state.json.2.tmp',
      'state.json.x.tmp',
    ]);
  }, 60_000);
  it('a certificate left behind by a power cut goes, and nothing else', () => {
    const dir = tempDir('dnb-half-');
    mkdirSync(join(dir, 'browser-aB3dE6'));
    writeFileSync(join(dir, 'browser-aB3dE6', 'device.p12'), 'x');
    mkdirSync(join(dir, 'browser-notes-of-mine'));
    writeFileSync(join(dir, 'state.json'), '{}');
    forgetHalfDone(dir);
    expect(readdirSync(dir).sort((a, b) => a.localeCompare(b))).toEqual(['browser-notes-of-mine', 'state.json']);
    forgetHalfDone(join(dir, 'nowhere'));
  });
});

describe('whose browsers', () => {
  const agentFor = async () => {
    const { keyPem, certPem } = await makeCert();
    const put: (number | string | undefined)[] = [];
    const took: (number | string | undefined)[] = [];
    const store: BrowserStore = {
      makeKey: memoryKeys().makeKey,
      install: (i) => {
        put.push(i.uid ?? i.sid);
        return [{ store: 'x', ok: true }];
      },
      remove: (i) => {
        took.push(i.uid ?? i.sid);
        return [];
      },
    };
    const a = new DeviceAgent({ stateDir: tempDir('dnb-who-'), browserStore: store, log: () => undefined });
    vi.spyOn(a as unknown as { post(): Promise<object> }, 'post').mockResolvedValue({ certificate: certPem });
    a.state = {
      url: 'http://localhost',
      deviceId: 'dev_1',
      token: 't',
      keyPem,
      certPem,
      enrolledAt: new Date().toISOString(),
    } as never;
    return { a, put, took };
  };
  // Root and sudo: Windows has neither (process.getuid isn't there); the test after this one is its counterpart.
  it.skipIf(process.platform === 'win32')(
    "named once, it stays that person's, whichever administrator runs the command; another name moves it",
    async () => {
      const { a, put, took } = await agentFor();
      const root = vi.spyOn(process, 'getuid').mockReturnValue(0);
      vi.stubEnv('SUDO_UID', '1000');
      try {
        await a.browserCert(true);
        await a.browserCert(true, '1001');
        await a.browserCert(true);
        await a.browserCert(true, '1002');
        await a.browserCert(false);
        expect(put).toEqual([1000, 1001, 1001, 1002]);
        expect(took).toEqual([1000, 1001, 1002]);
      } finally {
        root.mockRestore();
        vi.unstubAllEnvs();
      }
    },
  );
  it("on Windows by identifier: it stays that person's, and another one moves it", async () => {
    const { a, put, took } = await agentFor();
    await a.browserCert(true, 'S-1-5-21-1-2-3-1001');
    await a.browserCert(true);
    await a.browserCert(true, 'S-1-5-21-1-2-3-1002');
    await a.browserCert(false);
    expect(put).toEqual(['S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002']);
    expect(took).toEqual(['S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002']);
  });
});

it("whether the certificate is due is decided by the control plane's clock, not by a wrong one here", async () => {
  const { keyPem, certPem } = await makeCert();
  const make = (behindDays: number) => {
    const a = new DeviceAgent({
      stateDir: tempDir('dnb-due-'),
      log: () => undefined,
      clock: () => Date.now() - behindDays * 86_400_000,
    });
    a.state = {
      url: 'http://localhost:1',
      deviceId: 'd',
      token: 't',
      keyPem,
      certPem,
      certNotAfter: new Date(Date.now() + 10_000).toISOString(),
    } as never;
    (a as unknown as { ahead: number; reload: () => void }).ahead = behindDays * 86_400;
    (a as unknown as { reload: () => void }).reload = () => undefined;
    return a;
  };
  await expect(make(15).renewIfDue(), 'due: it tries, and nobody answers').rejects.toThrow();
  await expect(make(0).renewIfDue()).rejects.toThrow();
});

it('`enroll --begin` prints the second command with all of the wishes of the first', async () => {
  const agent = { beginEnroll: async () => 'https://dnb.example.com/portal/device?enroll=x' } as unknown as DeviceAgent;
  const said = async (o: object) => {
    const out: string[] = [];
    expect(
      await enrollCommand(agent, { url: 'https://dnb.example.com', begin: true, ...o }, { print: (l) => out.push(l) }),
    ).toBeNull();
    return out.at(-1)!;
  };
  expect(await said({ tpm: false, browserCert: false, name: 'Ann\'s "box"', person: '1001' })).toBe(
    'Then run: dnb-agent enroll --url https://dnb.example.com --code <the code the portal shows> --no-tpm --no-browser-cert --name "Ann\'s box" --person 1001',
  );
  expect(await said({})).toMatch(/shows>$/);
  expect(await said({ tpm: true, browserCert: false })).toMatch(/shows> --tpm$/);
  expect(await said({ program: 'sudo /opt/dnb/dnb-agent', stateDir: '/srv/my agent' })).toBe(
    'Then run: sudo /opt/dnb/dnb-agent enroll --url https://dnb.example.com --code <the code the portal shows> --state-dir "/srv/my agent"',
  );
});

describe('facts', () => {
  const probe = (o: {
    files?: Record<string, string>;
    dirs?: Record<string, string[]>;
    cmds?: [RegExp, string][];
  }): Probe => ({
    run: async (cmd, args) => {
      const out = o.cmds?.find(([re]) => re.test([cmd, ...args].join(' ')))?.[1];
      return out === undefined ? { ok: false, out: '' } : { ok: true, out };
    },
    read: (p) =>
      o.files?.[p] ?? o.cmds?.find(([re]) => re.test(p.replace('/run/systemd/sessions/', 'logind file ')))?.[1] ?? null,
    list: (d) =>
      d === '/run/systemd/sessions'
        ? (o.cmds?.find(([re]) => re.test('logind files'))?.[1].split(' ') ?? [])
        : (o.dirs?.[d] ?? []),
    exists: (p) => p in (o.files ?? {}),
    realpath: (p) => p,
    uid: () => 0,
  });
  const passwd = 'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n';
  it('a firewall that is on but lets everything in is no firewall', async () => {
    const fw = async (cmds: [RegExp, string][]) => (await collectFacts('linux', probe({ cmds }))).firewallEnabled;
    // ufw as it is, and after "ufw default allow incoming" (all of it: firewall.test.ts).
    const ufw = (policy: string): [RegExp, string][] => [
      [/^ip6?tables -S$/, `-P INPUT ${policy}\n-N ufw-user-input\n-A INPUT -j ufw-user-input\n`],
    ];
    expect(await fw(ufw('DROP'))).toBe(true);
    expect(await fw(ufw('ACCEPT'))).toBe(false);
  });
  it('FileVault counts when it is done', async () => {
    const fv = async (out: string) =>
      (
        await collectFacts(
          'darwin',
          probe({
            cmds: [
              [/sw_vers/, '26.1'],
              [/fdesetup/, out],
            ],
          }),
        )
      ).diskEncrypted;
    expect(await fv('FileVault is On.\n')).toBe(true);
    expect(await fv('FileVault is On.\nEncryption in progress: Percent completed = 3\n')).toBe(false);
  });
  const check = async (o: Parameters<typeof probe>[0], what: string) =>
    ((await collectFacts('linux', probe(o), [what])) as unknown as { health: Record<string, unknown> }).health[what];
  const session: [RegExp, string][] = [
    [/^logind files$/, '2 2.ref'],
    [/^logind file 2$/, 'UID=1000\nUSER=alice\nTYPE=wayland\nCLASS=user\nDESKTOP=sway\n'],
  ];
  it('someone sits at a desktop that is installed elsewhere: not "no desktop"', async () => {
    expect(await check({ files: { '/etc/passwd': passwd }, cmds: session }, 'screenLock')).toMatchObject({
      locks: null,
    });
    expect(await check({ files: { '/etc/passwd': passwd } }, 'screenLock')).toMatchObject({
      locks: true,
      note: expect.stringMatching(/no desktop/),
    });
  });
  it("GNOME told never to lock doesn't lock", async () => {
    const gnome = (off: string): [RegExp, string][] => [
      [/^logind files$/, '2'],
      [/^logind file 2$/, 'UID=1000\nUSER=alice\nTYPE=wayland\nCLASS=user\nDESKTOP=GNOME\n'],
      [/disable-lock-screen/, off],
      [/lock-enabled/, 'true\n'],
      [/idle-delay/, 'uint32 300\n'],
      [/lock-delay/, 'uint32 0\n'],
    ];
    expect(await check({ files: { '/etc/passwd': passwd }, cmds: gnome('true\n') }, 'screenLock')).toEqual({
      locks: false,
    });
    expect(await check({ files: { '/etc/passwd': passwd }, cmds: gnome('false\n') }, 'screenLock')).toEqual({
      locks: true,
      afterMinutes: 5,
    });
  });
  it("sudo rules for this computer's name are read; rules in a directory are said to be missing", async () => {
    expect(
      await check(
        {
          files: {
            '/etc/passwd': passwd,
            '/etc/hostname': 'box.corp.example\n',
            '/etc/sudoers': '@include /etc/sudoers.%h\n',
            '/etc/sudoers.box': 'alice ALL=(ALL) ALL\n',
            '/etc/nsswitch.conf': 'sudoers: files sss\n',
          },
        },
        'localAdmins',
      ),
    ).toEqual({ accounts: [{ name: 'alice', via: 'sudo rule' }], note: expect.stringMatching(/from a directory/) });
  });
});
