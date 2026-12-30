import { fileURLToPath } from 'node:url';
import { chmodSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import {
  ACL,
  changeable,
  macRules,
  programProblem,
  startedBy,
  unitAsRead,
  type Entry,
  type Machine,
} from './ownProgram.ts';

const SYSTEM = 'S-1-5-18';
const ADMINS = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';
const AUTH = 'S-1-5-11';
const INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
const rule = (sid: string, rights: number, o = {}) => ({ sid, rights, inheritOnly: false, allow: true, ...o });
const FULL = 0x1f01ff;
const READ = 0x1200a9;
const MODIFY = 0x1301bf;
/** As Windows sets them up. */
const windows = (): Entry[] => [
  {
    path: 'C:\\Program Files\\DoNotBelieve\\dnb-agent.exe',
    owner: ADMINS,
    rules: [rule(SYSTEM, FULL), rule(ADMINS, FULL), rule(USERS, READ)],
  },
  {
    path: 'C:\\Program Files\\DoNotBelieve',
    owner: ADMINS,
    rules: [
      rule(SYSTEM, FULL),
      rule(ADMINS, FULL),
      rule(USERS, READ),
      rule('S-1-3-0', 0x10000000, { inheritOnly: true }),
    ],
  },
  {
    path: 'C:\\Program Files',
    owner: INSTALLER,
    rules: [rule(INSTALLER, FULL), rule(SYSTEM, MODIFY), rule(ADMINS, MODIFY), rule(USERS, READ)],
  },
  {
    path: 'C:\\',
    owner: INSTALLER,
    rules: [
      rule(SYSTEM, FULL),
      rule(ADMINS, FULL),
      rule(USERS, READ),
      rule(AUTH, 0x4),
      rule(AUTH, MODIFY, { inheritOnly: true }),
    ],
  },
];
describe('who may change the program', () => {
  it('Windows: Program Files is fine; a folder or file that users may write to, delete from or own is not', () => {
    expect(changeable(windows(), 'win32')).toBeUndefined();
    for (const [i, r] of [
      [0, MODIFY],
      [0, 0x2],
      [1, 0x2],
      [1, 0x4],
      [1, 0x40000000],
      [2, 0x40],
      [2, 0x40000],
      [3, 0x10000000],
    ] as const) {
      const w = windows();
      w[i]!.rules!.push(rule(USERS, r));
      expect(changeable(w, 'win32'), `${i} ${r.toString(16)}`).toBe(w[i]!.path);
    }
    const own = windows();
    own[1]!.owner = 'S-1-5-21-1-2-3-1001';
    expect(changeable(own, 'win32')).toBe(own[1]!.path);
    const no = windows();
    no[0]!.rules!.push(rule(USERS, MODIFY, { allow: false }));
    expect(changeable(no, 'win32')).toBeUndefined();
  });
  it('Linux and macOS: owned by root all the way, and nobody else may write', () => {
    const chain = (o: object[] = []): Entry[] =>
      ['/usr/local/bin/dnb-agent', '/usr/local/bin', '/usr/local', '/usr', '/'].map((path, i) => ({
        path,
        owner: '0',
        mode: 0o755,
        gid: 0,
        ...o[i],
      }));
    expect(changeable(chain(), 'linux')).toBeUndefined();
    // The group is root, but with an access list the same bit stands for everybody named in it.
    expect(changeable(chain([{}, { mode: 0o775 }]), 'linux')).toBe('/usr/local/bin');
    expect(changeable(chain([{ mode: 0o775 }]), 'linux')).toBe('/usr/local/bin/dnb-agent');
    expect(changeable(chain([{}, { mode: 0o755 }]), 'linux')).toBeUndefined();
    expect(changeable(chain([{}, { mode: 0o775 }]), 'darwin'), 'its lists come as rules').toBeUndefined();
    expect(changeable(chain([{}, { mode: 0o775, gid: 50 }]), 'linux')).toBe('/usr/local/bin');
    expect(changeable(chain([{ owner: '1000' }]), 'darwin')).toBe('/usr/local/bin/dnb-agent');
    expect(changeable(chain([{}, {}, { mode: 0o777 }]), 'darwin')).toBe('/usr/local');
  });
});
describe('access lists on macOS, which the mode says nothing about', () => {
  const at = (i: number, ...lines: string[]) => {
    const chain: Entry[] = [
      '/Library/PrivilegedHelperTools/dnb-agent',
      '/Library/PrivilegedHelperTools',
      '/Library',
      '/',
    ].map((path) => ({ path, owner: '0', mode: 0o755, gid: 0, rules: [] }));
    chain[i]!.rules = macRules(`drwxr-xr-x+ 3 root  wheel  96 Dec  1 10:00 ${chain[i]!.path}\n${lines.join('\n')}\n`);
    return changeable(chain, 'darwin');
  };
  it('count where they let someone but root change the program or replace it', () => {
    expect(at(1, ' 0: user:bob allow add_file,delete_child')).toBe('/Library/PrivilegedHelperTools');
    expect(at(0, ' 0: group:everyone allow write')).toBe('/Library/PrivilegedHelperTools/dnb-agent');
    expect(at(1, ' 0: group:admin inherited allow list,add_file,search')).toBe('/Library/PrivilegedHelperTools');
    expect(at(2, ' 0: user:A Name allow delete_child')).toBe('/Library');
    expect(at(2, ' 0: user:bob allow writesecurity')).toBe('/Library');
    for (const l of [
      ' 0: group:everyone deny delete',
      ' 0: user:bob allow list,search,readattr',
      ' 0: user:root allow write,delete',
      ' 0: user:bob allow add_file,file_inherit,only_inherit',
      '',
    ])
      expect(at(1, l), l).toBeUndefined();
    expect(at(2, ' 0: user:bob allow add_subdirectory'), 'a new folder next to it changes nothing').toBeUndefined();
  });
});
describe('enrolling as administrator', () => {
  const dir = realpathSync(tempDir('dnb-own-')); // on macOS /var is a link
  mkdirSync(join(dir, 'x'));
  const program = join(dir, 'x', 'dnb-agent');
  writeFileSync(program, '');
  chmodSync(program, 0o755);
  const m = (o: Partial<Machine> = {}): Machine => ({
    os: 'linux',
    program,
    elevated: () => true,
    look: (p) => p.map((path) => ({ path, owner: '0', mode: 0o755, gid: 0 })),
    unitFolders: [],
    systemd: () => 'LoadState=not-found\nNeedDaemonReload=no\n',
    ...o,
  });
  it('is refused with a program others may replace, and where that could not be found out; people enrolling for themselves, and a checkout, are not asked', () => {
    expect(programProblem(m())).toBeUndefined();
    const theirs = (over: Partial<Machine> = {}) =>
      programProblem(m({ look: (p) => p.map((path) => ({ path, owner: '1000', mode: 0o755, gid: 0 })), ...over }));
    expect(theirs()).toMatch(/others than root may change .*dnb-agent\. .*\/usr\/local\/bin/);
    expect(theirs({ os: 'win32', look: (p) => p.map((path) => ({ path, owner: USERS, rules: [] })) })).toMatch(
      /others than administrators.*Program Files/,
    );
    const fails = () => {
      throw new Error('access denied\nmore');
    };
    expect(programProblem(m({ look: fails }))).toMatch(
      /^it could not be checked who may change this program \(access denied\)\. .* only root may be able to change it$/,
    );
    expect(programProblem(m({ elevated: fails, os: 'win32' }))).toMatch(/could not be checked.*only administrators/);
    expect(programProblem(m({ program: join(dir, 'gone') }))).toMatch(/could not be checked/);
    expect(programProblem(m({ look: () => [] })), 'no answer is not a good answer').toMatch(/0 of \d+ answers/);
    expect(programProblem(m({ elevated: () => false, look: fails }))).toBeUndefined();
    expect(programProblem(m({ program: '/home/me/.nvm/bin/node', look: fails }))).toBeUndefined();
  });
  it('macOS: an access rule that is not understood is never taken for harmless', () => {
    for (const l of [' 0: user:bob', ' 0: user:bob maybe write', ' 1: group:everyone allow'])
      expect(() => macRules(`-rw-r--r--@ 1 root wheel 0 x\n${l}`), l).toThrow(/not understood/);
    expect(macRules('-rw-r--r--@ 1 root wheel 0 x: allow write\n')).toEqual([]); // the file's own line, whatever its name
    expect(macRules(' 0: group:Domain Users inherited allow write,append')).toMatchObject([
      { sid: 'group:Domain Users', rights: 0x6 },
    ]);
  });
  it('macOS: each access right is known, or it stops the enrollment', () => {
    const of = (words: string, kind = 'allow') => macRules(` 0: user:bob inherited ${kind} ${words}`)[0]!;
    for (const w of [
      'read',
      'execute',
      'list',
      'search',
      'readattr',
      'writeattr',
      'readextattr',
      'writeextattr',
      'readsecurity',
      'file_inherit',
      'directory_inherit',
    ])
      expect(of(w).rights, w).toBe(0);
    for (const w of [
      'write',
      'append',
      'add_file',
      'add_subdirectory',
      'delete',
      'delete_child',
      'writesecurity',
      'chown',
    ])
      expect(of(`read,${w}`).rights, w).toBeGreaterThan(0);
    for (const w of ['replace', 'read,rename', 'toString', '__proto__', ''])
      expect(() => macRules(` 0: user:bob allow ${w || ','}`), w).toThrow(/not known/);
    expect(of('something_new', 'deny').allow).toBe(false); // forbids only
    // As the enrollment says it.
    expect(programProblem(m({ os: 'darwin', look: () => macRules(' 0: user:bob allow replace') as never }))).toMatch(
      /could not be checked who may change this program \(an access right that is not known: replace\)/,
    );
  });
  it('macOS: nor when others may change the file that tells launchd what to run', () => {
    const plist = join(dir, 'agent.plist');
    const mac = (look: (path: string) => Partial<Entry> = () => ({})) =>
      programProblem(
        m({
          os: 'darwin',
          service: plist,
          startedBy: () => program,
          look: (p) => p.map((path) => ({ path, owner: '0', mode: 0o644, gid: 0, rules: [], ...look(path) })),
        }),
      );
    const only = (o: Partial<Entry>) => (path: string) => (path.endsWith('.plist') ? o : {});
    expect(mac(only({ owner: '501' })), 'not installed yet').toBeUndefined();
    writeFileSync(plist, '');
    expect(mac()).toBeUndefined();
    for (const o of [
      { owner: '501' },
      { mode: 0o666 },
      { mode: 0o664, gid: 20 },
      { rules: macRules(' 0: user:bob allow write') },
    ])
      expect(mac(only(o)), JSON.stringify(o)).toMatch(
        /others than root may change .*agent\.plist\. The service runs what this file names/,
      );
  });
  // Paths as Linux and macOS have them; on Windows the installer makes the task from the program it checked.
  describe.skipIf(process.platform === 'win32')('what the service really starts', () => {
    const other = join(dir, 'x', 'other');
    const link = join(dir, 'x', 'link');
    const folder = join(dir, 'units');
    const unit = join(folder, 'dnb-agent.service');
    const added = `${unit}.d`;
    beforeAll(() => {
      writeFileSync(other, '');
      symlinkSync(program, link);
      mkdirSync(added, { recursive: true });
      writeFileSync(unit, '');
    });
    const exec = (path: string, kind = 'ExecStart') =>
      `${kind}={ path=${path} ; argv[]=${path} run --interval 300 ; ignore_errors=no ; start_time=[n/a] ; pid=0 }`;
    /** As `systemctl show` answers. */
    const shown = (o: { commands?: string[]; files?: string[]; state?: string; reload?: string } = {}) =>
      [
        ...(o.commands ?? [exec(program), exec(program, 'ExecStartEx')]),
        'ExecPaths=/usr',
        `LoadState=${o.state ?? 'loaded'}`,
        `FragmentPath=${unit}`,
        `DropInPaths=${(o.files ?? []).join(' ')}`,
        `NeedDaemonReload=${o.reload ?? 'no'}`,
        '',
      ].join('\n');
    const ask = (o: Parameters<typeof shown>[0] = {}, more: Partial<Machine> = {}, running = false) =>
      programProblem(m({ service: unit, unitFolders: [folder], systemd: () => shown(o), ...more }), running);
    const ownedBy =
      (theirs: (path: string) => boolean): Machine['look'] =>
      (p) =>
        p.map((path) => ({ path, owner: theirs(path) ? '1000' : '0', mode: 0o755, gid: 0 }));

    it('this program, also by a link or with other options: fine', () => {
      expect(ask()).toBeUndefined();
      expect(ask({ commands: [exec(link)] })).toBeUndefined();
      expect(unitAsRead(shown({ commands: [exec('/opt/a b/agent')] }))?.program).toBe('/opt/a b/agent');
    });
    it('another program, put there by an added file: refused', () => {
      const conf = join(added, 'x.conf');
      writeFileSync(conf, '');
      expect(ask({ commands: [exec(other)], files: [conf] })).toMatch(
        /dnb-agent\.service starts .*other with full rights, and that is not this program/,
      );
      rmSync(conf);
      expect(ask({ commands: [exec('/bin/sh')] })).toMatch(/starts \/bin\/sh/);
    });
    it('more than one command, or any besides the agent: refused, the same program included', () => {
      expect(ask({ commands: [exec(program), exec(other)] })).toMatch(/starts 2 programs, not one/);
      expect(ask({ commands: [exec(program), exec(program)] })).toMatch(/starts 2 programs, not one/);
      expect(ask({ commands: [] })).toMatch(/starts 0 programs/);
      for (const k of [
        'ExecStartPre',
        'ExecStartPreEx',
        'ExecStartPost',
        'ExecCondition',
        'ExecReload',
        'ExecStop',
        'ExecStopPost',
      ])
        expect(ask({ commands: [exec(program), exec(other, k)] }), k).toMatch(
          new RegExp(`runs more than the agent: ${k.replace(/Ex$/, '')}\\)`),
        );
    });
    it('what systemd has not read yet, cannot use, or does not say: refused', () => {
      expect(ask({ reload: 'yes' })).toMatch(/could not be checked.*systemctl daemon-reload/);
      for (const state of ['masked', 'bad-setting', 'error', ''])
        expect(ask({ state }), state).toMatch(/could not be checked.*systemd can't use/);
      expect(ask({ state: 'not-found' })).toMatch(/could not be checked.*doesn't know/);
      const silent = {
        systemd: () => {
          throw new Error('System has not been booted with systemd');
        },
      };
      expect(ask({}, silent)).toMatch(/could not be checked.*has not been booted/);
      expect(ask({}, { systemd: () => '' })).toMatch(/could not be checked/);
      expect(ask({ commands: [exec('dnb-agent')] })).toMatch(/could not be checked.*full path/);
      expect(ask({ commands: [exec(`${dir}/gone`)] })).toMatch(/could not be checked/);
      // No systemd and no unit: nothing would start it.
      expect(programProblem(m(silent))).toBeUndefined();
    });
    it('an added file or folder that others may change: refused, also an empty folder, one for all services, and while the service runs', () => {
      const conf = join(added, '10-proxy.conf');
      writeFileSync(conf, '[Service]\nEnvironment=A=b\n');
      expect(ask({ files: [conf] }), 'a harmless one of root').toBeUndefined();
      for (const running of [false, true]) {
        expect(ask({ files: [conf] }, { look: ownedBy((x) => x === conf) }, running)).toMatch(
          /others than root may change .*10-proxy\.conf\. The service runs what this file names/,
        );
        expect(ask({}, { look: ownedBy((x) => x === added) }, running)).toMatch(
          /others than root may change .*service\.d/,
        );
      }
      rmSync(conf);
      expect(ask({}, { look: ownedBy((x) => x === added) }), 'nothing in it yet').toMatch(/may change .*service\.d/);
      for (const all of ['service.d', 'dnb-.service.d']) {
        mkdirSync(join(folder, all));
        expect(ask()).toBeUndefined();
        expect(ask({}, { look: ownedBy((x) => x.endsWith(`/${all}`)) }), all).toMatch(/others than root may change/);
        rmSync(join(folder, all), { recursive: true });
      }
      // One that only systemd knows of, in a folder of its own.
      expect(ask({ files: [other] }, { look: ownedBy((x) => x === other) })).toMatch(/may change .*other/);
      // Switched off with a link to nothing: not read by systemd either.
      symlinkSync('/dev/null', conf);
      expect(ask()).toBeUndefined();
      rmSync(conf);
    });
    it("a file of root's that is reached through somebody else's folder: refused", () => {
      const theirs = join(dir, 'theirs');
      mkdirSync(theirs);
      symlinkSync(program, join(theirs, 'agent'));
      const look = ownedBy((x) => x === theirs);
      expect(ask({ commands: [exec(join(theirs, 'agent'))] })).toBeUndefined();
      expect(ask({ commands: [exec(join(theirs, 'agent'))] }, { look })).toMatch(
        /others than root may change .*theirs/,
      );
    });
    it("the running service doesn't ask systemd, which it can't reach", () => {
      const never = () => {
        throw new Error('asked');
      };
      expect(ask({}, { systemd: never }, true)).toBeUndefined();
    });
    it('macOS: the program that launchd starts', () => {
      const mac = (named: () => string) => programProblem(m({ os: 'darwin', service: unit, startedBy: named }));
      expect(mac(() => program)).toBeUndefined();
      expect(mac(() => other)).toMatch(/is not this program/);
      expect(
        mac(() => {
          throw new Error('not a property list');
        }),
      ).toMatch(/could not be checked .*not a property list/);
    });
  });
  it.runIf(process.platform === 'darwin')('macOS: what launchd would start, read from real property lists', () => {
    const file = join(dir, 'real.plist');
    const of = (body: string) => {
      writeFileSync(file, `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>${body}</dict></plist>`);
      return () => startedBy(file);
    };
    const args = '<key>ProgramArguments</key><array><string>/a/b c</string><string>run</string></array>';
    expect(of(args)()).toBe('/a/b c');
    expect(of(`<key>Program</key><string>/other</string>${args}`)()).toBe('/other'); // it goes first
    expect(of('<key>ProgramArguments</key><array><string>dnb-agent</string></array>')).toThrow(/full path/);
    expect(of('<key>Label</key><string>x</string>')).toThrow(/full path/);
    expect(of('<key>')).toThrow();
    expect(startedBy(fileURLToPath(new URL('../packaging/com.donotbelieve.agent.plist', import.meta.url)))).toBe(
      '/Library/PrivilegedHelperTools/dnb-agent',
    );
  });
  it('asks Windows about names with quotes without running them', () => {
    expect(ACL(["C:\\it's; calc\\x.exe"])).toContain("@('C:\\it''s; calc\\x.exe')");
    expect(ACL(['C:\\O\u2019Neil\\x.exe'])).toContain("@('C:\\O\u2019\u2019Neil\\x.exe')");
  });
});

it('the Linux service can do what the agent needs, and no more', () => {
  const unit = readFileSync(new URL('../packaging/dnb-agent.service', import.meta.url), 'utf8');
  const of = (k: string) => new RegExp(`^${k}=(.*)$`, 'm').exec(unit)?.[1];
  expect(of('CapabilityBoundingSet')!.split(' ').sort()).toEqual([
    'CAP_DAC_OVERRIDE',
    'CAP_NET_ADMIN',
    'CAP_SETGID',
    'CAP_SETUID',
  ]);
  // Each one has its reason next to it.
  for (const c of of('CapabilityBoundingSet')!.split(' ')) expect(unit).toMatch(new RegExp(`^# .*\\b${c}\\b`, 'm'));
  // Whoever may talk to these is root on this computer. Nothing dropped into /tmp, /var or a home folder can be started.
  const hidden = [...unit.matchAll(/^InaccessiblePaths=(.*)$/gm)].flatMap((m) => m[1]!.split(' '));
  expect(hidden).toEqual(
    expect.arrayContaining(['-/run/dbus', '-/run/systemd/private', '-/run/docker.sock', '-/run/snapd.socket']),
  );
  // "/" doesn't cover what systemd mounts for the service itself, so every place it may write to is named.
  const noExec = of('NoExecPaths')!
    .split(' ')
    .map((x) => x.replace(/^-/, ''));
  expect(noExec).toEqual(
    expect.arrayContaining(['/', '/tmp', '/var/tmp', '/home', '/run/dnb-agent', '/var/lib/dnb-agent']),
  );
  for (const p of of('ReadWritePaths')!.split(' ')) expect(noExec).toContain(p.replace(/^-/, ''));
  for (const p of of('BindReadOnlyPaths')!.split(' ')) expect(noExec).toContain(p.split(':')[1]); // what people put into the real /tmp
  expect(of('ExecPaths')).not.toMatch(/tmp|var|home|run/);
  // The real /tmp is there to be searched, never to be written.
  expect(of('BindReadOnlyPaths')).toBe('/tmp:/run/dnb-agent/real/tmp /var/tmp:/run/dnb-agent/real/var/tmp');
  expect(unit).toMatch(/^Environment=DNB_AGENT_REAL_TMP=\/run\/dnb-agent\/real$/m);
  expect(of('ReadOnlyPaths')).toBe('/proc -/root');
  // Or it could write to the disk itself, past ProtectSystem=strict.
  expect(of('DevicePolicy')).toBe('closed');
  expect(unit.match(/^DeviceAllow=.*$/gm)).toEqual(['DeviceAllow=/dev/tpmrm0 rw']);
  expect(of('SystemCallFilter')).toMatch(/^~.*\bptrace\b.*process_vm_writev/);
  expect(of('ExecStart')).toMatch(/^\/usr\/local\/bin\/dnb-agent /);
  // These would hide the firewall's rules, or the browsers it has to reach.
  expect(of('PrivateNetwork')).toBeUndefined();
  expect(of('ProtectHome')).toBe('no');
});

it('the Windows scripts can be read by the PowerShell that comes with Windows (5.1), not only by version 7', () => {
  /** What stands in $( … ), brackets inside included. */
  const inner = (line: string) =>
    [...line.matchAll(/\$\(/g)].map((m) => {
      let depth = 0;
      for (let i = m.index + 1; i < line.length; i++) {
        if (line[i] === '(') depth++;
        else if (line[i] === ')' && --depth === 0) return line.slice(m.index, i + 1);
      }
      return line.slice(m.index);
    });
  const bad = (text: string) =>
    text.split(/\r?\n/).filter((l) => !/^\s*#/.test(l) && inner(l).some((x) => x.includes('`"')));
  expect(bad('Write-Output "Run it$(if ($P) { " -Person `"$P`"" })"')).toHaveLength(1); // stopped every installation on 2026-12-31
  expect(bad('Write-Output "Run `"$P`" $(Get-Content "$work\\out" -Raw)"')).toEqual([]);
  for (const f of ['../packaging/install-windows.ps1', '../../../tests/windows/install.ps1'])
    expect(bad(readFileSync(new URL(f, import.meta.url), 'utf8')), f).toEqual([]);
});
