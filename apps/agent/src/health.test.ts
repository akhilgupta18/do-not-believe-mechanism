import { describe, expect, it } from 'vitest';
import { collectHealth, HEALTH_CHECKS, matcher, newerKernel } from './health.ts';
import type { Probe } from './collectors.ts';

type Fake = {
  links?: Record<string, string>;
  files?: Record<string, string | null>;
  dirs?: Record<string, string[]>;
  cmds?: [RegExp, string][];
  mtimes?: Record<string, number>;
  uid?: number;
};
/** A fake computer. Command outputs below were copied from real Debian, Ubuntu, Rocky and Fedora systems. */
function fake(o: Fake) {
  const ran: string[] = [];
  const p: Probe = {
    run: async (cmd, args) => {
      const k = [cmd, ...args].join(' ');
      ran.push(k);
      const hit = o.cmds?.find(([re]) => re.test(k));
      return hit ? { ok: true, out: hit[1] } : { ok: false, out: '' };
    },
    read: (f) =>
      o.files?.[f] ?? o.cmds?.find(([re]) => re.test(f.replace('/run/systemd/sessions/', 'logind file ')))?.[1] ?? null,
    list: (d) =>
      d === '/run/systemd/sessions'
        ? (o.cmds?.find(([re]) => re.test('logind files'))?.[1].split(' ') ?? [])
        : (o.dirs?.[d] ?? []),
    exists: (f) => f in (o.files ?? {}),
    realpath: (f) => f,
    mtime: (f) => o.mtimes?.[f] ?? null,
    uid: () => o.uid ?? 0,
    link: (f) => o.links?.[f] ?? null,
  };
  return { p, ran };
}
const get = async <T>(o: Fake, check: string) =>
  ((await collectHealth('linux', fake(o).p, [check])) as Record<string, T>)[check]!;
const passwd =
  'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:27::/home/carol:/bin/bash\n';

it('collects only what was asked for', async () => {
  const { p, ran } = fake({ files: { '/etc/passwd': passwd } });
  expect(await collectHealth('linux', p, [])).toEqual({});
  expect(ran).toEqual([]);
  expect(Object.keys(await collectHealth('linux', p, ['secureBoot', 'made-up']))).toEqual(['secureBoot']);
  expect(ran).toEqual([]);
});
it('macOS and Windows say they cannot check yet', async () => {
  for (const os of ['darwin', 'win32'] as const) {
    const h = await collectHealth(os, fake({}).p, HEALTH_CHECKS, { required: ['abc'], forbidden: ['def'] });
    expect(Object.keys(h)).toHaveLength(HEALTH_CHECKS.length - 1);
    expect(h.requiredSoftware).toMatchObject({ checked: ['abc'], missing: null });
    expect(h.secureBoot).toEqual({
      on: null,
      note: `the device agent can't check this on ${os === 'darwin' ? 'macOS' : 'Windows'} yet`,
    });
  }
});

describe('security updates', () => {
  const fresh = Date.now() - 3_600_000;
  const apt = (n: number, over: Partial<Fake> = {}): Fake => ({
    files: { '/var/lib/dpkg/status': '' },
    mtimes: { '/var/lib/apt/lists': fresh - n },
    cmds: [
      [
        /apt-get -s/,
        'Inst base-files [12.4+deb12u4] (12.4+deb12u15 Debian:12.15/oldstable [amd64])\nInst bsdutils [1:2.38.1-5+b1] (1:2.38.1-5+deb12u4 Debian-Security:12/oldstable-security [amd64])\nInst libc6 [2.35-0ubuntu3.6] (2.35-0ubuntu3.19 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])\nInst openssl [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.20 Ubuntu:22.04/jammy-updates [amd64])\nConf openssl (x)\n',
      ],
      [
        /apt-cache policy base-files openssl/,
        'base-files:\n  Installed: 12.4+deb12u4\n  Candidate: 12.4+deb12u15\n  Version table:\n     12.4+deb12u15 500\n        500 http://deb.debian.org/debian bookworm/main amd64 Packages\n *** 12.4+deb12u4 100\n        100 /var/lib/dpkg/status\nopenssl:\n  Installed: 3.0.2-0ubuntu1.10\n  Candidate: 3.0.2-0ubuntu1.20\n  Version table:\n     3.0.2-0ubuntu1.20 500\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n     3.0.2-0ubuntu1.19 500\n        500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n *** 3.0.2-0ubuntu1.10 100\n        100 /var/lib/dpkg/status\n     3.0.2-0ubuntu1 500\n        500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n',
      ],
    ],
    ...over,
  });
  it('apt: counts security updates, also one hidden behind a newer ordinary update', async () => {
    expect(await get(apt(1), 'securityUpdates')).toEqual({ pending: 3 });
  });
  it('apt: held packages are missing their fixes too', async () => {
    const held = apt(6);
    held.cmds = [
      [
        /apt-get -s/,
        'Calculating upgrade...\nThe following packages have been kept back:\n  bash\n  openssl\nThe following packages will be upgraded:\n  tar\n',
      ],
      [/apt-cache policy bash openssl$/, held.cmds![1]![1]],
    ];
    expect(await get(held, 'securityUpdates')).toEqual({ pending: 1 });
  });
  it('is not computed again until something changed', async () => {
    const a = fake(apt(2));
    await collectHealth('linux', a.p, ['securityUpdates']);
    const n = a.ran.length;
    expect((await collectHealth('linux', a.p, ['securityUpdates'])).securityUpdates).toEqual({ pending: 3 });
    expect(a.ran).toHaveLength(n);
  });
  it('an update that brings nothing new does not make old lists fresh', async () => {
    const day = 86_400_000;
    const old = Date.now() - 60 * day;
    const L = '/var/lib/apt/lists';
    const f = 'security.ubuntu.com_ubuntu_dists_noble-security_InRelease';
    const main = 'x_dists_noble_InRelease';
    const lists = (date: number, n: number) =>
      apt(n, {
        files: {
          '/var/lib/dpkg/status': '',
          [`${L}/${f}`]: `Origin: Ubuntu\nDate: ${new Date(date).toUTCString()}\n`,
          [`${L}/${main}`]: 'Date: Thu, 25 Apr 2024 15:10:33 UTC\n',
        },
        dirs: { [L]: [f, main] },
        mtimes: { [L]: Date.now(), [`${L}/partial`]: Date.now() },
      });
    expect(await get(lists(old, 21), 'securityUpdates')).toMatchObject({
      pending: null,
      note: expect.stringContaining('60 days old'),
    });
    expect(
      ((await get(lists(Date.now() - 6 * day, 22), 'securityUpdates')) as { pending: number }).pending,
    ).not.toBeNull();
    expect(await get(apt(23, { mtimes: { [L]: old, [`${L}/partial`]: Date.now() } }), 'securityUpdates')).toMatchObject(
      { pending: null, note: expect.stringContaining('60 days old') },
    );
    expect(
      await get(
        {
          files: { '/usr/bin/dnf': '' },
          dirs: { '/var/cache/dnf': ['baseos-1'], '/var/cache/dnf/baseos-1/repodata': ['repomd.xml'] },
          mtimes: {
            '/var/cache/dnf': Date.now(),
            '/var/cache/dnf/baseos-1': Date.now(),
            '/var/cache/dnf/baseos-1/repodata/repomd.xml': old,
          },
        },
        'securityUpdates',
      ),
    ).toMatchObject({ pending: null, note: expect.stringContaining('60 days old') });
  });
  it('old or missing package lists, and a failing tool, are "unknown", not "none"', async () => {
    expect(
      await get(apt(3, { mtimes: { '/var/lib/apt/lists': Date.now() - 12 * 86_400_000 } }), 'securityUpdates'),
    ).toEqual({ pending: null, note: 'the package lists are 12 days old (run apt update)' });
    expect(await get(apt(4, { mtimes: {} }), 'securityUpdates')).toMatchObject({ pending: null });
    expect(await get(apt(5, { cmds: [] }), 'securityUpdates')).toEqual({
      pending: null,
      note: 'apt-get could not list the updates',
    });
    expect(await get({ files: {} }, 'securityUpdates')).toMatchObject({
      pending: null,
      note: expect.stringMatching(/not supported yet/),
    });
  });
  it.each([
    [
      'dnf v4.22',
      'RLSA-2025:23343  Moderate/Sec.  binutils-2.35.2-67.el9_7.1.x86_64\nRLSA-2023:6593   Moderate/Sec.  binutils-2.35.2-72.el9.x86_64\nRLSA-2025:23343  Moderate/Sec.  binutils-gold-2.35.2-67.el9_7.1.x86_64\n',
      2,
    ],
    [
      'dnf 5',
      'Name                   Type     Severity                              Package              Issued\nFEDORA-2026-11d7d4d8f3 security Moderate     vim-data-2:9.2.390-1.fc42.noarch 2026-05-07 01:26:58\nFEDORA-2026-6c99aaa6d3 security Important      krb5-libs-1.21.3-7.fc42.x86_64 2026-05-14 04:02:29\n',
      2,
    ],
    ['no updates', '', 0],
  ])('%s: one package in several advisories counts once', async (what, out, n) => {
    expect(
      await get(
        {
          files: { '/usr/bin/dnf': '' },
          dirs: {
            '/var/cache/dnf': [what],
            [`/var/cache/dnf/${what}/repodata`]: ['repomd.xml', '1a2b-updateinfo.xml.gz'],
          },
          mtimes: { [`/var/cache/dnf/${what}/repodata/repomd.xml`]: fresh - 10 - what.length },
          cmds: [[/dnf -C -q --disableexcludes=all updateinfo/, out]],
        },
        'securityUpdates',
      ),
    ).toEqual({ pending: n });
  });
  it('package sources without security information are "unknown", not "none" (CentOS Stream, a mirror without -security)', async () => {
    expect(
      await get(
        {
          files: { '/usr/bin/dnf': '' },
          dirs: { '/var/cache/dnf': ['stream'], '/var/cache/dnf/stream/repodata': ['repomd.xml'] },
          mtimes: { '/var/cache/dnf/stream/repodata/repomd.xml': fresh - 77 },
          cmds: [[/updateinfo/, '']],
        },
        'securityUpdates',
      ),
    ).toMatchObject({ pending: null, note: expect.stringContaining('package sources') });
    expect(await get(apt(78, { cmds: [[/apt-get -s/, '']] }), 'securityUpdates')).toMatchObject({
      pending: null,
      note: expect.stringContaining('package sources'),
    });
  });
});

it('restart: a newer kernel of the same family, or the system asks for it', async () => {
  expect(newerKernel('6.8.0-31-generic', ['6.8.0-31-generic', '6.8.0-45-generic'])).toBe('6.8.0-45-generic');
  expect(newerKernel('6.8.0-45-generic', ['6.8.0-31-generic', '6.8.0-99-cloud'])).toBeUndefined();
  expect(newerKernel('5.14.0-427.13.1.el9_4.x86_64', ['5.14.0-503.11.1.el9_5.x86_64'])).toBe(
    '5.14.0-503.11.1.el9_5.x86_64',
  );
  expect(newerKernel('4.18.0-553.el8_10.x86_64', ['4.18.0-553.5.1.el8_10.x86_64'])).toBe(
    '4.18.0-553.5.1.el8_10.x86_64',
  );
  expect(newerKernel('4.18.0-553.5.1.el8_10.x86_64', ['4.18.0-553.el8_10.x86_64'])).toBeUndefined();
  expect(newerKernel('6.1.0-21-amd64', ['6.1.0-22-amd64'])).toBe('6.1.0-22-amd64');
  // Left behind by a removed kernel (this happened on a real server): no restart could ever start it.
  const { release } = await import('node:os');
  const next = release().replace(/^(\d+)/, (n) => String(Number(n) + 1));
  expect(
    await get(
      { dirs: { '/lib/modules': [release(), next] }, files: { [`/boot/vmlinuz-${release()}`]: '' } },
      'restart',
    ),
  ).toEqual({ needed: false });
  expect(
    await get(
      {
        dirs: { '/lib/modules': [release(), next] },
        files: { [`/boot/vmlinuz-${release()}`]: '', [`/lib/modules/${next}/vmlinuz`]: '' },
      },
      'restart',
    ),
  ).toMatchObject({ needed: true });
  expect(await get({ files: { '/run/reboot-required': '' } }, 'restart')).toMatchObject({ needed: true });
  expect(await get({}, 'restart')).toMatchObject({ needed: null });
});

describe('screen lock', () => {
  const desk = { '/usr/share/wayland-sessions': ['gnome.desktop'] };
  const session = (desktop: string): [RegExp, string][] => [
    [/^logind files$/, '2 2.ref'],
    [/^logind file 2$/, `UID=1000\nUSER=alice\nTYPE=wayland\nCLASS=user\nDESKTOP=${desktop}\n`],
  ];
  const gs = (on: string, idle: string): [RegExp, string][] => [
    [/gsettings get \S+screensaver lock-enabled/, `${on}\n`],
    [/gsettings get \S+session idle-delay/, `uint32 ${idle}\n`],
    [/gsettings get \S+screensaver lock-delay/, 'uint32 30\n'],
  ];
  it('GNOME: read as the person at the screen, never as root', async () => {
    const f = fake({
      files: { '/etc/passwd': passwd },
      dirs: desk,
      cmds: [...session('ubuntu'), ...gs('true', '300')],
    });
    expect((await collectHealth('linux', f.p, ['screenLock'])).screenLock).toEqual({ locks: true, afterMinutes: 6 });
    expect(
      f.ran
        .filter((c) => c.includes('gsettings'))
        .every((c) => c.startsWith('runuser -u alice -- env HOME=/home/alice ')),
    ).toBe(true);
  });
  it('off, or never idle, does not lock', async () => {
    for (const g of [gs('false', '300'), gs('true', '0')])
      expect(
        await get({ files: { '/etc/passwd': passwd }, dirs: desk, cmds: [...session('GNOME'), ...g] }, 'screenLock'),
      ).toEqual({ locks: false });
  });
  it('KDE: its own file, with its defaults; "could not look" is not "not there"', async () => {
    const yes: [RegExp, string] = [/alice .* true$/, ''];
    const there: [RegExp, string] = [/alice .* test -e .*kscreenlockerrc$/, ''];
    const kde = (text?: string, over: Fake = {}) =>
      get(
        {
          files: { '/etc/passwd': passwd },
          dirs: desk,
          cmds: [
            ...session('KDE'),
            yes,
            ...(text === undefined ? [] : [there, [/cat .*kscreenlockerrc/, text] as [RegExp, string]]),
          ],
          ...over,
        },
        'screenLock',
      );
    expect(await kde(undefined, { cmds: session('KDE') })).toMatchObject({ locks: null }); // runuser failed
    expect(await kde(undefined, { cmds: [...session('KDE'), yes, there] })).toMatchObject({ locks: null }); // it is there, but unreadable
    expect(await kde(undefined, { uid: 1001 })).toMatchObject({ locks: null }); // the agent runs as somebody else
    expect(
      await kde(undefined, {
        files: { '/etc/passwd': passwd, '/etc/xdg/kscreenlockerrc': '[Daemon]\nAutolock=false\n' },
      }),
    ).toEqual({ locks: false });
    for (const off of [
      'Autolock=0',
      'Autolock=False',
      'Autolock[$i]=false',
      'Autolock=true\n[Greeter]\nx=1\n[Daemon]\nAutolock=no',
    ])
      expect(await kde(`[Daemon]\n${off}\n`), off).toEqual({ locks: false });
    expect(await kde('[Daemon]\nAutolock=maybe\n')).toMatchObject({ locks: null });
    expect(await kde('[Daemon]\nTimeout=99999999999\n')).toEqual({ locks: true, afterMinutes: 1_000_000 }); // the server accepts no more
    expect(await kde()).toEqual({ locks: true, afterMinutes: 5 });
    expect(await kde('[Daemon]\nTimeout=20\n')).toEqual({ locks: true, afterMinutes: 20 });
    expect(await kde('[Daemon]\nAutolock=false\n')).toEqual({ locks: false });
  });
  it("someone from a directory at the screen is judged by their own settings, never by a local account's", async () => {
    const ad = (extra: [RegExp, string][]) =>
      get(
        {
          files: { '/etc/passwd': passwd, '/home/alice/.config/dconf/user': '' },
          dirs: desk,
          cmds: [
            [/^logind files$/, '7'],
            [/^logind file 7$/, 'UID=90001\nUSER=zoe\nTYPE=wayland\nCLASS=user\nDESKTOP=GNOME\n'],
            ...extra,
          ],
        },
        'screenLock',
      );
    expect(await ad(gs('true', '300'))).toMatchObject({
      locks: null,
      note: expect.stringMatching(/could not be looked up/),
    });
    expect(
      await ad([
        [/getent passwd zoe$/, 'zoe:*:90001:90001:Zoe:/home/AD/zoe:/bin/bash\n'],
        [/runuser -u zoe .*HOME=\/home\/AD\/zoe .*lock-enabled/, 'false\n'],
        ...gs('true', '300').slice(1),
      ]),
    ).toEqual({ locks: false });
  });
  it("with nobody signed in, people are judged by the desktop they use; unknown if that can't be told", async () => {
    const night = (o: { sessions: string[]; files?: Record<string, string> }) =>
      get(
        {
          files: { '/etc/passwd': passwd, '/home/alice/.config/dconf/user': '', ...o.files },
          dirs: { '/usr/share/xsessions': o.sessions },
          cmds: [
            [/alice .* true$/, ''],
            [/alice .* test -e .*kscreenlockerrc$/, ''],
            [/cat .*kscreenlockerrc/, '[Daemon]\nAutolock=false\n'],
            ...gs('true', '300'),
          ],
        },
        'screenLock',
      );
    expect(await night({ sessions: ['gnome.desktop'] })).toEqual({ locks: true, afterMinutes: 6 });
    expect(await night({ sessions: ['plasma.desktop'] })).toEqual({ locks: false });
    const both = ['gnome.desktop', 'plasma.desktop'];
    expect(await night({ sessions: both })).toMatchObject({ locks: null });
    expect(
      await night({ sessions: both, files: { '/var/lib/AccountsService/users/alice': '[User]\nSession=plasma\n' } }),
    ).toEqual({ locks: false });
    expect(
      await night({ sessions: both, files: { '/var/lib/AccountsService/users/alice': '[User]\nXSession=ubuntu\n' } }),
    ).toEqual({ locks: true, afterMinutes: 6 });
  });
  it("no desktop needs no lock; unknown desktops, nobody yet, and other people's settings are unknown", async () => {
    expect(await get({}, 'screenLock')).toMatchObject({ locks: true, note: expect.stringMatching(/no desktop/) });
    expect(
      await get({ files: { '/etc/passwd': passwd }, dirs: desk, cmds: session('sway') }, 'screenLock'),
    ).toMatchObject({ locks: null, note: expect.stringMatching(/sway/) });
    expect(await get({ files: { '/etc/passwd': passwd }, dirs: desk }, 'screenLock')).toMatchObject({ locks: null });
    expect(
      await get(
        {
          uid: 1001,
          files: { '/etc/passwd': passwd },
          dirs: desk,
          cmds: [...session('ubuntu'), ...gs('true', '300')].slice(0, 2),
        },
        'screenLock',
      ),
    ).toMatchObject({ locks: null });
  });
});

describe('administrators', () => {
  const group: [RegExp, string][] = [
    [/getent group sudo$/, 'sudo:x:27:alice\n'],
    [/getent group docker$/, 'docker:x:999:dave\n'],
    [/getent group ops$/, 'ops:x:500:erin,frank\n'],
  ];
  const names = async (
    rules: string | null,
    d: Record<string, string> = {},
    pw = passwd,
    more: [RegExp, string][] = [],
  ) => {
    const sudoers = rules === null ? null : `${rules}\n@includedir /etc/sudoers.d\n`;
    const r = await get<{ accounts: { name: string; via: string }[] | null; note?: string }>(
      {
        files: {
          '/etc/passwd': pw,
          '/etc/sudoers': sudoers,
          ...Object.fromEntries(Object.entries(d).map(([k, v]) => [`/etc/sudoers.d/${k}`, v])),
        },
        dirs: { '/etc/sudoers.d': Object.keys(d) },
        cmds: [...group, ...more],
      },
      'localAdmins',
    );
    return r.accounts === null ? r.note : r.accounts.map((a) => `${a.name}: ${a.via}`).sort();
  };
  const byGroup = ['alice: group sudo', 'carol: group sudo', 'dave: group docker'];
  it('finds them by group (also the main group), user id 0 and sudo rules', async () => {
    expect(await names('root ALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n')).toEqual(byGroup);
    expect(await names('', {}, `${passwd}toor:x:0:0::/:/bin/sh\n`)).toContain('toor: user id 0');
    expect(
      await names(
        'User_Alias OPS = gina, henry : DBA = jane\nOPS , DBA ALL = NOPASSWD: ALL\n#1001 ALL=(ALL) ALL\n%ops ALL=(ALL) \\\n  NOPASSWD:ALL # everything\n',
      ),
    ).toEqual(
      [
        ...byGroup,
        'bob: sudo rule',
        'erin: group ops',
        'frank: group ops',
        'gina: sudo rule',
        'henry: sudo rule',
        'jane: sudo rule',
      ].sort(),
    );
  });
  it('reads the files sudo reads: "~" inside a name counts, at the end it does not', async () => {
    const rule = 'bob ALL=(ALL) ALL\n';
    expect(await names('', { 'x~y': rule })).toEqual(['bob: sudo rule', ...byGroup].sort());
    expect(await names('', { 'x~': rule, 'x.bak': rule })).toEqual(byGroup);
  });
  it('a name that stands for every command counts, and a lookup that fails does not hide who is in the file', async () => {
    expect(await names('Cmnd_Alias EVERY = ALL : MORE = EVERY\nbob ALL=(ALL) MORE\n')).toEqual(
      ['bob: sudo rule', ...byGroup].sort(),
    );
    const r = await get<{ accounts: { name: string }[] }>(
      { files: { '/etc/passwd': passwd, '/etc/sudoers': '', '/etc/group': 'sudo:x:27:bob\n' }, cmds: [] },
      'localAdmins',
    );
    expect(r.accounts.map((a) => a.name)).toContain('bob');
  });
  it('a rule for single commands, a comment or an ignored file makes nobody an administrator', async () => {
    expect(
      await names('bob ALL=(root) /usr/bin/systemctl restart nginx\n# bob ALL=(ALL) ALL\nDefaults:bob !requiretty\n', {
        'bob.bak': 'bob ALL=(ALL) ALL',
      }),
    ).toEqual(byGroup);
  });
  it('group names with spaces, backslashes or quotes, and groups nobody can list', async () => {
    const domain: [RegExp, string][] = [[/getent group domain admins$/, 'domain admins:*:90512:zoe,CORP\\yan\n']];
    const want = [...byGroup, 'CORP\\yan: group domain admins', 'zoe: group domain admins'].sort();
    for (const rule of ['%domain\\ admins ALL=(ALL) ALL', '"%domain admins" ALL=(ALL) ALL'])
      expect(await names('', { ad: rule }, passwd, domain), rule).toEqual(want);
    // The directory can't be reached: the rule itself is shown, never silence.
    expect(await names('', { ad: '%domain\\ admins ALL=(ALL) ALL\n%:nonunix ALL=ALL\n' })).toEqual(
      [
        ...byGroup,
        "%:nonunix: sudo rule for a group we can't look up",
        "%domain admins: sudo rule for a group we can't look up",
      ].sort(),
    );
    expect(await names('%admin ALL=(ALL) ALL')).toEqual(byGroup); // in Ubuntu's default rules, without existing
  });
  it('follows included files, wherever they are', async () => {
    const r = await get<{ accounts: { name: string }[] }>(
      {
        files: {
          '/etc/passwd': passwd,
          '/etc/sudoers': '@include local.conf\n#includedir /opt/sudo\n',
          '/etc/local.conf': 'gina ALL=(ALL) ALL',
          '/opt/sudo/x': 'henry ALL=(ALL) ALL',
          '/etc/sudoers.d/not-included': 'ivan ALL=(ALL) ALL',
        },
        dirs: { '/opt/sudo': ['x'], '/etc/sudoers.d': ['not-included'] },
      },
      'localAdmins',
    );
    expect(r.accounts.map((a) => a.name).sort()).toEqual(['carol', 'gina', 'henry'].filter((n) => n !== 'carol'));
  });
  it('a long list is never cut silently', async () => {
    const many = (n: number) =>
      names('', {}, 'root:x:0:0::/:/bin/sh\n', [
        [/getent group wheel$/, `wheel:x:10:${Array.from({ length: n }, (_, i) => `u${i}`).join(',')}\n`],
      ]);
    expect(await many(400)).toHaveLength(402);
    expect(await many(600)).toBe('more than 500 accounts have administrator rights');
  });
  it('rules that cannot be read are "unknown"', async () => {
    expect(await names(null)).toMatch(/could not be read/);
  });
});

it('application protection and Secure Boot', async () => {
  expect(await get({ files: { '/sys/fs/selinux/enforce': '1' } }, 'appProtection')).toEqual({
    on: true,
    note: 'SELinux',
  });
  expect(await get({ files: { '/sys/fs/selinux/enforce': '0' } }, 'appProtection')).toMatchObject({ on: false });
  const aa = (profiles: string | null) =>
    get(
      {
        files: { '/sys/module/apparmor/parameters/enabled': 'Y\n', '/sys/kernel/security/apparmor/profiles': profiles },
      },
      'appProtection',
    );
  expect(await aa('/usr/bin/man (enforce)\n')).toEqual({ on: true, note: 'AppArmor' });
  expect(await aa('/usr/bin/man (complain)\n')).toMatchObject({ on: false });
  expect(await aa(null)).toMatchObject({ on: null });
  const sb = (v: string | null) =>
    get(
      {
        dirs: { '/sys/firmware/efi': ['efivars'] },
        files: { '/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c': v },
      },
      'secureBoot',
    );
  const b = (n: number) => String.fromCharCode(6, 0, 0, 0, n);
  expect(await sb(b(1))).toEqual({ on: true });
  expect(await sb(b(0))).toEqual({ on: false });
  expect(await sb(null)).toMatchObject({ on: null });
  // Attribute bytes from 0x80 up: read as bytes, the fifth one is still the setting (as UTF-8 text it would shift).
  expect(await sb(String.fromCharCode(0x87, 0, 0, 0, 1))).toEqual({ on: true });
  expect(await get({}, 'secureBoot')).toMatchObject({ on: false, note: expect.stringMatching(/UEFI/) });
});
describe('software', () => {
  const status = (uid: number) => `Name:\tx\nUid:\t${uid}\t${uid}\t${uid}\t${uid}\n`;
  const pc: Fake = {
    files: {
      '/etc/passwd': passwd,
      '/var/lib/dpkg/status': '',
      '/proc/10/comm': 'falcon-sensor\n',
      '/proc/10/status': status(0),
      '/proc/20/comm': 'openvpn\n',
      '/proc/20/status': status(1000),
      '/proc/21/comm': 'anydesk-portabl\n',
      '/proc/21/status': status(1000),
    },
    links: { '/proc/21/exe': '/home/alice/Downloads/anydesk-portable-x86_64 (deleted)' },
    dirs: {
      '/proc': ['10', '20', '21', 'self'],
      '/snap': ['bin', 'README', 'slack'],
      '/var/lib/flatpak/app': ['org.mozilla.firefox'],
      '/home/alice/.local/share/flatpak/app': ['com.spotify.Client'],
    },
    cmds: [[/dpkg-query/, 'installed curl\ninstalled teamviewer-host\nconfig-files cron\ninstalled python3.11\n']],
  };
  const ask = async (required: string[], forbidden: string[], o: Fake = pc) =>
    collectHealth('linux', fake(o).p, ['requiredSoftware', 'forbiddenSoftware'], { required, forbidden });
  it('required: installed, or running as root; a program someone named like it, or a removed package, does not count', async () => {
    expect(
      (await ask(['curl', 'slack', 'firefox', 'falcon-sensor', 'openvpn', 'cron', 'CURL'], [])).requiredSoftware,
    ).toMatchObject({ missing: ['openvpn', 'cron'] });
  });
  it('forbidden: also what a person installed for themselves or just runs, under its full name', async () => {
    expect(
      (await ask([], ['teamviewer*', 'spotify', 'anydesk-portable-*', 'openvpn', 'cron', 'python3', 'wireshark']))
        .forbiddenSoftware!.found,
    ).toEqual([
      { name: 'teamviewer*', via: 'package' },
      { name: 'spotify', via: 'Flatpak app' },
      { name: 'anydesk-portable-*', via: 'running program' },
      { name: 'openvpn', via: 'running program' },
    ]);
  });
  it('the answer speaks only about the names asked for, never what they matched', async () => {
    const r = JSON.stringify(await ask(['curl'], ['teamviewer*']));
    expect(r).not.toMatch(/teamviewer-host|python|spotify|slack/);
    expect(await ask([], [])).toEqual({}); // nothing to look for: nothing is even listed
  });
  it('snaps on Fedora and Red Hat live elsewhere', async () => {
    expect(
      (
        await ask([], ['spotify'], {
          files: { '/usr/bin/rpm': '', '/etc/passwd': passwd },
          dirs: { '/var/lib/snapd/snap': ['bin', 'spotify'] },
          cmds: [[/rpm -qa/, 'bash\n']],
        })
      ).forbiddenSoftware!.found,
    ).toEqual([{ name: 'spotify', via: 'snap' }]);
  });
  it('a name full of * is matched at once', () => {
    const t = Date.now();
    const long = 'a'.repeat(5000);
    expect(matcher(`${'a*'.repeat(31)}b`)(long)).toBe(false);
    expect(matcher(`abc${'*'.repeat(60)}d`)(long)).toBe(false);
    expect(Date.now() - t).toBeLessThan(500);
    for (const [p, x, ok] of [
      ['team*', 'TeamViewer', true],
      ['*viewer*', 'teamviewer-host', true],
      ['a*b*c', 'aXbXbc', true],
      ['a*b*c', 'aXbXb', false],
      ['abc', 'abcd', false],
      ['*abc', 'ababc', true],
    ] as const)
      expect(matcher(p)(x), `${p} ${x}`).toBe(ok);
  });
  it('no regular expressions, and an unknown package manager is "unknown"', async () => {
    expect((await ask([], ['cu.l', 'curl+'])).forbiddenSoftware!.found).toEqual([]);
    expect(await ask(['curl'], ['nano'], { files: { '/etc/passwd': passwd } })).toMatchObject({
      requiredSoftware: { missing: null },
      forbiddenSoftware: { found: null, note: expect.stringMatching(/dpkg and rpm/) },
    });
    expect(
      (await ask(['bash'], [], { files: { '/usr/bin/rpm': '' }, cmds: [[/rpm -qa/, 'bash\nlibgcc\n']] }))
        .requiredSoftware,
    ).toMatchObject({ missing: [] });
  });
});

it('one check that breaks does not stop the others', async () => {
  const { p } = fake({});
  p.list = () => {
    throw new Error('boom');
  };
  expect(await collectHealth('linux', p, ['restart', 'appProtection'])).toEqual({
    restart: { needed: null, note: 'the check failed' },
    appProtection: { on: false, note: 'neither SELinux nor AppArmor is on' },
  });
});
