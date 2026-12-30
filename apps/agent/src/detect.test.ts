import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, renameSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import { homes } from './accounts.ts';
import { systemProbe, type Probe } from './collectors.ts';
import {
  approvalKey,
  badFilePlaces,
  findBadFiles,
  listNames,
  nameOf,
  safeText,
  searching,
  sha256File,
  startupEntries,
  type StartupRecord,
} from './detect.ts';
import { collectHealth } from './health.ts';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const bad = new Set([sha('evil'), sha('worse')]);

describe('known-bad files (real files)', () => {
  it('finds them by content at any name, also deep down and hidden, and nothing else', async () => {
    const d = tempDir('dnb-bad-');
    mkdirSync(join(d, 'a/b'), { recursive: true });
    writeFileSync(join(d, 'a/b/holiday.jpg'), 'evil');
    writeFileSync(join(d, '.x'), 'worse');
    writeFileSync(join(d, 'fine'), 'fine');
    writeFileSync(join(d, 'empty'), '');
    const r = await findBadFiles([{ path: d, depth: 3, as: '/home/alice/Downloads' }], bad);
    expect(r.found!.sort((a, b) => a.path.localeCompare(b.path))).toEqual([
      { sha256: sha('worse'), path: '/home/alice/Downloads/.x' },
      { sha256: sha('evil'), path: '/home/alice/Downloads/a/b/holiday.jpg' },
    ]);
    expect(await findBadFiles([{ path: d, depth: 2 }], new Set([sha('evil')]))).toEqual({ found: [] }); // deeper than it looks
    expect(await findBadFiles([{ path: join(d, 'not-there'), depth: 2 }], bad)).toEqual({ found: [] });
  });
  it('notices new content, also when size and date are the same as before', async () => {
    const d = tempDir('dnb-bad-');
    const f = join(d, 'tool');
    const t = new Date('2026-01-01T00:00:00Z');
    writeFileSync(f, 'good');
    utimesSync(f, t, t);
    expect((await findBadFiles([{ path: d, depth: 1 }], bad)).found).toEqual([]);
    writeFileSync(f, 'evil');
    utimesSync(f, t, t);
    expect((await findBadFiles([{ path: d, depth: 1 }], bad)).found).toHaveLength(1);
  });
  it('forgets checksums of files that are gone, also when there are always too many files to look at all of them', async () => {
    let kept: Record<string, string> = {};
    const cache = {
      load: () => ({}),
      save: (x: Record<string, string>) => {
        kept = x;
      },
    };
    const search = async (n: number, name: string) => {
      const d = tempDir('dnb-many-');
      const old = new Date(Date.now() - 60_000);
      for (let i = 0; i < n; i++) {
        writeFileSync(join(d, `f${i}`), `${name} ${i}`);
        utimesSync(join(d, `f${i}`), old, old);
      }
      await new Promise((r) => setTimeout(r, 2100));
      return findBadFiles([{ path: d, depth: 1 }], bad, { files: 5, cache });
    };
    const sizes: number[] = [];
    for (const k of ['a', 'b', 'c', 'd']) {
      expect((await search(8, k)).found).toBeNull();
      sizes.push(Object.keys(kept).length);
    }
    expect(sizes[0]).toBe(5);
    expect(Math.max(...sizes)).toBeLessThanOrEqual(10);
    expect((await search(3, 'all')).found).toEqual([]);
    expect(Object.keys(kept)).toHaveLength(3); // a complete one: only what is there
  }, 30_000);
  it('a file changed with its old time, size and place is read again (threat model A132)', async () => {
    const d = tempDir('dnb-hash-');
    const f = join(d, 'x');
    const at = new Date(Date.now() - 60_000);
    const digest = (t: string) => createHash('sha256').update(t).digest('hex');
    writeFileSync(f, 'good');
    utimesSync(f, at, at);
    await new Promise((r) => setTimeout(r, 2100));
    expect(await sha256File(f)).toBe(digest('good'));
    expect(await sha256File(f)).toBe(digest('good')); // settled: now from the cache
    writeFileSync(f, 'evil');
    utimesSync(f, at, at);
    expect(await sha256File(f)).toBe(digest('evil'));
  });
  it('a pipe does not make it wait, links are not followed, but the place itself may be one', async () => {
    const d = tempDir('dnb-bad-');
    const other = tempDir('dnb-bad-');
    writeFileSync(join(other, 'x'), 'evil');
    execFileSync('mkfifo', [join(d, 'pipe')]);
    symlinkSync(other, join(d, 'dir'));
    symlinkSync(join(other, 'x'), join(d, 'file'));
    symlinkSync('/proc', join(d, 'proc'));
    expect(
      await findBadFiles(
        [
          { path: d, depth: 4 },
          { path: join(d, 'proc'), depth: 3 },
        ],
        bad,
      ),
    ).toEqual({ found: [] });
    expect((await findBadFiles([{ path: join(d, 'dir'), depth: 1 }], bad)).found).toHaveLength(1);
    expect((await findBadFiles([{ path: join(d, 'file'), depth: 0, as: '/opt/x' }], bad)).found).toEqual([
      { sha256: sha('evil'), path: '/opt/x' },
    ]);
    expect(await safeText(join(d, 'pipe'))).toBeUndefined();
    expect(await safeText(d)).toBeUndefined();
    expect(await safeText(join(d, 'none'))).toBeUndefined();
    expect(await safeText(join(d, 'file'))).toBe('evil');
  }, 5000);
  it('"nothing found" only after looking everywhere; a find counts even when it had to stop', async () => {
    const d = tempDir('dnb-bad-');
    for (let i = 0; i < 5; i++) writeFileSync(join(d, `f${i}`), `ok ${i}`);
    expect(await findBadFiles([{ path: d, depth: 1 }], bad, { files: 3 })).toEqual({
      found: null,
      note: 'there are more than 3 files to look through',
    });
    const e = tempDir('dnb-bad-');
    writeFileSync(join(e, 'x'), 'evil');
    expect(
      (
        await findBadFiles(
          [
            { path: e, depth: 1 },
            { path: d, depth: 1 },
          ],
          bad,
          { files: 3 },
        )
      ).found,
    ).toHaveLength(1);
  });
  it('goes on behind the check-ins: "unfinished" first, never two at once, then the answer', async () => {
    const d = tempDir('dnb-bad-');
    writeFileSync(join(d, 'x'), 'evil');
    let go = () => {
      /* set below */
    };
    let begun = 0;
    const slow = async () => {
      begun++;
      await new Promise<void>((r) => {
        go = r;
      });
      return [{ path: d, depth: 1 }];
    };
    expect(await findBadFiles(slow, bad, { waitMs: 20 })).toMatchObject({ found: null, unfinished: true });
    expect(await findBadFiles(slow, bad, { waitMs: 20 })).toMatchObject({ unfinished: true });
    expect(begun).toBe(1);
    expect(searching()).toBe(true);
    // A new list while the old search hangs: no second one behind it, and no old answer to the new question.
    expect(await findBadFiles(slow, new Set([sha('worse')]), { waitMs: 20 })).toMatchObject({ unfinished: true });
    expect(begun).toBe(1);
    go();
    expect(await findBadFiles([{ path: d, depth: 1 }], bad)).toEqual({
      found: [{ sha256: sha('evil'), path: `${d}/x` }],
    });
    expect(searching()).toBe(false);
  });
  it('remembers checksums across restarts, without names, and never of a file that was just changed', async () => {
    const d = tempDir('dnb-bad-');
    writeFileSync(join(d, 'secret-name'), 'some content');
    let kept: Record<string, string> = {};
    const cache = {
      load: () => kept,
      save: (x: Record<string, string>) => {
        kept = x;
      },
    };
    await findBadFiles([{ path: d, depth: 1 }], bad, { cache });
    expect(Object.values(kept)).not.toContain(sha('some content'));
    await new Promise((r) => setTimeout(r, 2100));
    await findBadFiles([{ path: d, depth: 1 }], bad, { cache });
    expect(Object.values(kept)).toContain(sha('some content'));
    expect(JSON.stringify(kept)).not.toContain('secret');
    // A new process: what it loads is used instead of reading the file (shown by a wrong checksum that it believes).
    vi.resetModules();
    const fresh = await import('./detect.ts');
    const k = Object.entries(kept).find(([, v]) => v === sha('some content'))![0];
    kept = { [k]: sha('evil'), broken: 'x' };
    expect((await fresh.findBadFiles([{ path: d, depth: 1 }], bad, { cache })).found).toHaveLength(1);
  });
  it('a name that is not valid text hides nothing', async (ctx) => {
    const d = tempDir('dnb-bad-');
    const odd = Buffer.concat([Buffer.from(`${d}/evil`), Buffer.from([0xff])]);
    writeFileSync(join(d, 'plain'), 'evil');
    // macOS (APFS) and Windows refuse such names, so nobody can plant one there: only Linux file systems take them.
    try {
      renameSync(join(d, 'plain'), odd);
    } catch {
      ctx.skip();
    }
    expect((await findBadFiles([{ path: d, depth: 1, as: '~/Downloads' }], bad)).found).toEqual([
      { sha256: sha('evil'), path: '~/Downloads/evil\\xff' },
    ]);
    const [n] = await listNames(d);
    expect(n).toEqual({ name: 'evil\\xff', raw: Buffer.from([...Buffer.from('evil'), 0xff]) });
    expect(await safeText(odd)).toBe('evil');
    expect(nameOf(Buffer.from('Téléchargements'))).toEqual({ name: 'Téléchargements' });
  });
  it.skipIf(process.getuid?.() === 0 || process.platform === 'win32')(
    'what it was not allowed to read is said, not passed over',
    async () => {
      const d = tempDir('dnb-bad-');
      mkdirSync(join(d, 'closed'), { mode: 0 });
      writeFileSync(join(d, 'locked'), 'evil', { mode: 0 });
      try {
        expect(await findBadFiles([{ path: d, depth: 3 }], bad)).toEqual({
          found: [],
          note: '2 files or folders could not be read',
        });
      } finally {
        chmodSync(join(d, 'closed'), 0o700);
      } // or the folder can't be removed afterwards
    },
  );
});

/** A computer with these files. pkg: what came with packages; altered: … and was changed afterwards. */
function computer(
  files: Record<string, string | null>,
  o: { pkg?: string[]; altered?: string[]; rpm?: boolean; uid?: number; cut?: boolean } = {},
) {
  const ran: string[][] = [];
  let saved: StartupRecord | null = null;
  let saves = 0;
  const p: Probe = {
    run: async (cmd, args) => {
      ran.push([cmd, ...args]);
      if (cmd === 'dpkg-query') {
        const hits = args.slice(1).filter((f) => o.pkg?.includes(f));
        return {
          ok: hits.length === args.length - 1,
          out: hits.map((f) => `cron, cron-daemon: ${f}\n`).join('') + 'diversion by dash from: /bin/sh\n',
        };
      }
      if (cmd === 'rpm' && args[0] === '-qf') {
        const f = args.at(-1)!;
        return o.pkg?.includes(f)
          ? { ok: true, out: 'cronie-1.5.7-11.el9.x86_64\n' }
          : { ok: false, out: `file ${f} is not owned by any package\n` };
      }
      if (cmd === 'dpkg' || cmd === 'rpm') {
        const out = (o.altered ?? [])
          .map((f) => (cmd === 'rpm' ? `S.5....T.  c ${f}\n` : `??5?????? c ${f}\n`))
          .join('');
        return o.cut
          ? { ok: false, out: '??5?????? c /etc/other\n', finished: false }
          : { ok: !out, out, finished: true };
      }
      return { ok: false, out: '' };
    },
    read: (f) =>
      f === '/etc/passwd' ? 'root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n' : (files[f] ?? null),
    list: (d) => [
      ...new Set(
        Object.keys(files)
          .filter((f) => f.startsWith(`${d}/`))
          .map((f) => f.slice(d.length + 1).split('/')[0]!),
      ),
    ],
    exists: (f) => (o.rpm ? f === '/usr/bin/rpm' : f === '/var/lib/dpkg/status'),
    realpath: (f) => (f === '/lib' ? '/usr/lib' : f),
    uid: () => o.uid ?? 0,
    text: async (f) => (String(f) in files ? files[String(f)]! : undefined),
    hash: async () => sha('x'),
  };
  const baseline = {
    load: () => saved,
    save: (r: StartupRecord) => {
      saved = r;
      saves++;
    },
  };
  const look = async (approved?: string[], checkMs?: number) =>
    (
      await collectHealth('linux', p, ['startupEntries'], {
        required: [],
        forbidden: [],
        baseline,
        approved: new Set(approved),
        checkMs,
      })
    ).startupEntries!;
  return {
    look,
    files,
    ran,
    o,
    p,
    get record() {
      return saved;
    },
    get saves() {
      return saves;
    },
  };
}
const unit = (cmd: string) => `[Service]\nExecStart=-${cmd}\n`;

describe('new startup entries', () => {
  it("in a person's home a symlink is never read through (root would open its target); elsewhere links are followed", async () => {
    const d = tempDir('dnb-link-');
    writeFileSync(join(d, 'secret'), 'root only');
    symlinkSync(join(d, 'secret'), join(d, 'link'));
    expect(await safeText(join(d, 'link'), false)).toBeNull();
    expect(await safeText(join(d, 'link'))).toBe('root only');
    const c = computer({
      '/etc/cron.d/job': 'job',
      '/home/alice/.config/autostart/x.desktop': '[Desktop Entry]\nExec=/x\n',
    });
    const follows: Record<string, boolean | undefined> = {};
    const text = c.p.text!;
    c.p.text = async (f, follow) => {
      follows[String(f)] = follow;
      return text(f, follow);
    };
    await c.look();
    expect(follows['/home/alice/.config/autostart/x.desktop']).toBe(false);
    expect(follows['/etc/cron.d/job']).toBe(true);
  });
  // systemd's folders: this check runs on Linux only (macOS has the same paths and links; Windows has neither).
  it.skipIf(process.platform === 'win32')(
    'a link in a home counts with where it leads and what is there: re-pointed or changed, it is new again',
    async () => {
      const home = tempDir('dnb-home-');
      const units = join(home, '.config/systemd/user');
      mkdirSync(units, { recursive: true });
      mkdirSync(join(home, 'dot'));
      const at = join(units, 'a.service');
      const write = (f: string, cmd: string) => writeFileSync(join(home, 'dot', f), unit(cmd));
      write('good', '/usr/bin/good');
      write('evil', '/tmp/evil');
      symlinkSync(join(home, 'dot/good'), at);
      const p = {
        ...systemProbe,
        run: async () => ({ ok: false, out: '' }),
        exists: () => false,
        names: undefined,
        list: (d: string) => (d === units ? ['a.service'] : []),
      } as Probe;
      let record: StartupRecord | null = null;
      const look = async (approved = new Set<string>()) =>
        (
          await startupEntries(
            p,
            [home],
            {
              load: () => record,
              save: (r) => {
                record = r;
              },
            },
            (x) => x,
            approved,
          )
        ).added.filter((e) => e.path === at);
      expect(await look()).toEqual([]);
      expect(await look()).toEqual([]);
      unlinkSync(at);
      symlinkSync(join(home, 'dot/evil'), at);
      const [evil] = await look();
      expect(evil).toMatchObject({ changed: true });
      expect(await look(new Set([approvalKey(evil!)]))).toEqual([]);
      write('evil', '/tmp/worse');
      expect(await look(new Set([approvalKey(evil!)]))).toHaveLength(1); // the approval was for that content
      unlinkSync(at);
      symlinkSync('/etc/hostname', at);
      expect(await look()).toHaveLength(1);
      expect(await safeText(at, false)).toBeNull();
    },
  );
  it('a folder in a home that leads out of it is not read, but reported; one that stays in the home is fine', async () => {
    const c = computer({ '/etc/crontab': 'a\n' });
    await c.look();
    c.files['/home/alice/.config/systemd/user/x.service.d/a.conf'] = unit('/tmp/x');
    const read: string[] = [];
    const text = c.p.text!;
    c.p.text = async (f, follow) => {
      read.push(String(f));
      return text(f, follow);
    };
    const real = c.p.real ?? (async (x: string) => c.p.realpath(x));
    let to = '/root/secret';
    c.p.real = async (x) =>
      x === '/home/alice/.config/systemd/user/x.service.d' ? to : x.startsWith('/home/') ? x : real(x);
    const out = await c.look();
    expect(out.added!.map((e) => e.path)).toEqual([expect.stringMatching(/x\.service\.d$/)]);
    expect(read.some((f) => f.includes('x.service.d/'))).toBe(false);
    to = '/home/alice/dotfiles/x';
    expect((await c.look()).added!.map((e) => e.path)).toEqual([expect.stringMatching(/a\.conf$/)]);
  });
  it('the first look is the record; later only what is new or changed is reported, without arguments or whose folder it is', async () => {
    const c = computer({
      '/etc/systemd/system/backup.service': unit('/usr/bin/backup --password hunter2'),
      '/etc/crontab': '0 1 * * * root /x\n',
      '/etc/cron.d/empty': '\n',
    });
    expect(await c.look()).toEqual({ added: [], baselineAt: c.record!.at });
    expect(Object.keys(c.record!.known).sort()).toEqual(['/etc/crontab', '/etc/systemd/system/backup.service']);
    c.files['/home/alice/.config/autostart/x.desktop'] = '[Desktop Entry]\nName=x\nExec="/home/alice/x" --token abc\n';
    c.files['/etc/systemd/system/backup.service'] = unit('/tmp/evil --password hunter2');
    c.files['/etc/cron.d/job.dpkg-old'] = 'x';
    c.files['/etc/systemd/system/notes.txt'] = 'x';
    c.files['/etc/systemd/system/ssh.service.d/10.conf'] = unit('/tmp/y');
    const r = await c.look();
    expect(JSON.stringify(r)).not.toMatch(/hunter2|abc|alice/);
    expect(r.added!.map((e) => [e.kind, e.path, e.changed ?? false, e.runs])).toEqual([
      ['system service', '/etc/systemd/system/backup.service', true, '/tmp/evil'],
      ['system service', '/etc/systemd/system/ssh.service.d/10.conf', false, '/tmp/y'],
      ['sign-in program', '~/.config/autostart/x.desktop', false, '~/x'],
    ]);
    expect((await c.look()).added).toHaveLength(3); // until someone approves them, not just once
  });
  it.each([false, true])(
    'what an installed package brought is fine and looked up once; changed by hand it is not (rpm: %s)',
    async (rpm) => {
      const c = computer(
        { '/etc/crontab': 'a\n' },
        { rpm, pkg: ['/etc/cron.d/new', '/etc/crontab', '/etc/cron.d/edited'], altered: ['/etc/cron.d/edited'] },
      );
      await c.look();
      expect(c.ran).toEqual([]);
      c.files['/etc/cron.d/new'] = 'n';
      c.files['/etc/crontab'] = 'updated';
      c.files['/etc/cron.d/edited'] = 'e';
      c.files['/etc/cron.d/mine'] = 'm';
      expect((await c.look()).added!.map((e) => e.path)).toEqual(['/etc/cron.d/edited', '/etc/cron.d/mine']);
      c.ran.length = 0;
      delete c.files['/etc/cron.d/edited'];
      delete c.files['/etc/cron.d/mine'];
      expect((await c.look()).added).toEqual([]);
      expect(c.ran).toEqual([]);
      c.o.altered = ['/etc/crontab'];
      c.files['/etc/crontab'] = 'evil';
      expect((await c.look()).added).toMatchObject([{ path: '/etc/crontab', changed: true }]);
    },
  );
  it('a snap that was only refreshed is not a change; a snap that starts something else is', async () => {
    const snap = (rev: number, cmd = 'foo') =>
      `[Unit]\nRequires=snap-foo-${rev}.mount\nAfter=snap-foo-${rev}.mount\n[Service]\nExecStart=/usr/bin/snap run ${cmd}\nWorkingDirectory=/var/snap/foo/${rev}\n`;
    const c = computer({ '/etc/systemd/system/snap.foo.daemon.service': snap(12) });
    await c.look();
    c.files['/etc/systemd/system/snap.foo.daemon.service'] = snap(130);
    expect((await c.look()).added).toEqual([]);
    c.files['/etc/systemd/system/snap.foo.daemon.service'] = snap(130, 'bar');
    expect((await c.look()).added).toHaveLength(1);
  });
  it("an entry that can't be read still counts, and without root it says so", async () => {
    const c = computer({});
    await c.look();
    c.files['/etc/rc.local'] = null;
    expect((await c.look()).added).toMatchObject([{ path: '/etc/rc.local', kind: 'start script' }]);
    const u = computer({}, { uid: 1000 });
    expect(await u.look()).toEqual({ added: null, note: 'run the agent as a system service' });
    expect(u.saves).toBe(0);
  });
  it('a package check that was cut off proves nothing; a finished one later does', async () => {
    const c = computer({ '/etc/crontab': 'a\n' }, { pkg: ['/etc/crontab'], altered: ['/etc/crontab'], cut: true });
    await c.look();
    c.files['/etc/crontab'] = 'edited';
    expect((await c.look()).added).toHaveLength(1);
    c.o.cut = false;
    expect((await c.look()).added).toHaveLength(1);
    c.o.altered = [];
    expect((await c.look()).added).toEqual([]);
    // Cut off after 10 s: enough for a slow shell start (Git's bash on a busy Windows runner took more than 2) to print its first line.
    expect(await systemProbe.run('sh', ['-c', 'echo part; exec sleep 30'], 10_000)).toEqual({
      ok: false,
      out: 'part\n',
      finished: false,
    });
    expect(await systemProbe.run('sh', ['-c', 'echo x; exit 1'])).toEqual({ ok: false, out: 'x\n', finished: true });
  });
  it("a cron job can't hide behind its ending: only what that system's cron leaves out is left out", async () => {
    const seen = async (o: object, ...f: string[]) => {
      const c = computer({}, o);
      await c.look();
      for (const x of f) c.files[`/etc/cron.d/${x}`] = `job ${x}`;
      return (await c.look()).added!.map((e) => e.path.split('/').pop());
    };
    expect(await seen({ rpm: true }, 'backup.swp', 'x.dpkg-old', 'y.rpmsave', 'z~', '.h', 'job')).toEqual([
      'backup.swp',
      'x.dpkg-old',
      'job',
    ]);
    expect(await seen({}, 'backup.swp', 'job')).toEqual(['job']);
    const g = computer({});
    await g.look();
    g.files['/etc/systemd/system-generators/a.dpkg-evil'] = 'x';
    g.files['/etc/systemd/system-generators/b.dpkg-old'] = 'x';
    expect((await g.look()).added!.map((e) => e.path)).toEqual(['/etc/systemd/system-generators/a.dpkg-evil']);
  });
  it('more than 100: the first 100 and how many more; approved ones make room', async () => {
    const c = computer({});
    await c.look();
    for (let i = 0; i < 130; i++) c.files[`/etc/cron.d/j${i}`] = `x${i}`;
    const r = await c.look();
    expect(r.added).toHaveLength(100);
    expect(r.more).toBe(30);
    const next = await c.look(r.added!.map(approvalKey));
    expect(next.added!.map((e) => e.path)).toContain('/etc/cron.d/j129');
    expect(next.added).toHaveLength(30);
    expect(next.more).toBeUndefined();
  });
  it('a check that hangs is given up, not started again behind itself, and works again once it is free', async () => {
    const c = computer({});
    await c.look();
    let free = () => {
      /* set below */
    };
    const names = vi.fn(async (d: string | Buffer) => {
      if (String(d) === '/home/alice/.config/autostart')
        await new Promise<void>((r) => {
          free = r;
        });
      return [];
    });
    c.p.names = names;
    expect(await c.look([], 30)).toEqual({ added: null, note: 'the check took too long' });
    const n = names.mock.calls.length;
    expect(await c.look([], 30)).toMatchObject({ added: null, note: expect.stringMatching(/did not finish/) });
    expect(names.mock.calls).toHaveLength(n);
    c.p.names = undefined;
    free();
    await new Promise((r) => setTimeout(r, 20));
    expect((await c.look([], 1000)).added).toEqual([]);
  });
});

describe('whose folders', () => {
  const passwd = 'root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n';
  it('also people from a directory: below /home/COMPANY, and anywhere else when they run something', async () => {
    const asked: string[] = [];
    const owners: Record<string, number> = {
      '/home/alice': 1000,
      '/home/CORP': 0,
      '/home/CORP/zoe': 90001,
      '/home/CORP/zoe/Downloads': 90001,
    };
    const p = {
      read: (f) =>
        f === '/etc/passwd'
          ? passwd
          : f === '/proc/7/status'
            ? 'Name:\tx\nUid:\t90002\t90002\n'
            : f === '/proc/8/status'
              ? 'Uid:\t100999\t1\n'
              : null,
      list: (d) =>
        d === '/home' ? ['alice', 'CORP'] : d === '/home/CORP' ? ['zoe'] : d === '/proc' ? ['7', '8', 'self'] : [],
      run: async (_c, a) => {
        asked.push(a[1]!);
        return a[1] === '90002'
          ? { ok: true, out: 'yan:*:90002:9::/export/yan:/bin/sh\n' }
          : a[1] === '90001'
            ? { ok: true, out: 'zoe:*:90001:9::/home/CORP/zoe:/bin/sh\n' }
            : { ok: false, out: '' };
      },
      exists: () => false,
      realpath: (f) => f,
      owner: async (f) => owners[f] ?? null,
    } satisfies Probe;
    expect(await homes(p)).toEqual(['/home/CORP/zoe', '/export/yan', '/home/alice', '/home/CORP', '/root']);
    await homes(p);
    expect(asked.sort()).toEqual(['100999', '90001', '90002']); // looked up once
  });
  it("known-bad files, as the service: each user's programs are looked at as that user, and the real /tmp where the unit puts it", async () => {
    const ran: string[] = [];
    const id = (uid: number, gid = uid) =>
      `Uid:\t${uid}\t${uid}\t${uid}\t${uid}\nGid:\t${gid}\t${gid}\t${gid}\t${gid}\n`;
    const files: Record<string, string> = {
      '/proc/1/status': id(0),
      '/proc/1/cmdline': '/usr/lib/systemd/systemd\0--system\0',
      '/proc/2/status': id(0), // a kernel thread: no command line
      '/proc/2/cmdline': '',
      '/proc/42/status': id(1000),
      '/proc/42/cmdline': 'harmless\0',
      '/proc/43/status': id(1000),
      '/proc/44/status': 'Uid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n', // sudo and the like: nobody's to look at
      '/proc/44/cmdline': 'sudo\0-i\0',
    };
    const p = {
      run: async (cmd: string, args: string[]) => {
        const k = [cmd, ...args].join(' ');
        ran.push(k);
        if (!k.startsWith('setpriv --reuid=1000 --regid=1000 --clear-groups -- ')) return { ok: false, out: '' };
        // 43 has ended meanwhile. That the command then fails doesn't matter.
        if (args.includes('find'))
          return { ok: false, out: '/proc/42/exe /home/ann/my miner (deleted)\n/etc/shadow x\n' };
        if (args.includes('stat')) return { ok: false, out: '/proc/42/exe 7:8:9:1:2\n/proc/99/exe 1:1:1:1:1\n' };
        return { ok: true, out: `${sha('miner')}  /proc/42/exe\nnonsense\n` };
      },
      read: (f: string) => files[f] ?? null,
      list: (d: string) => (d === '/proc' ? ['1', '2', '42', '43', '44', 'self'] : []),
      exists: () => false,
      realpath: (f: string) => f,
      uid: () => 0,
      link: () => null, // not allowed to see it
    } satisfies Probe;
    vi.stubEnv('DNB_AGENT_REAL_TMP', '/run/x/real');
    try {
      const places = await badFilePlaces(p, ['/home/ann']);
      expect(places.filter((x) => x.depth === 0)).toEqual([
        { path: '/usr/lib/systemd/systemd', depth: 0, as: '/usr/lib/systemd/systemd' },
        { path: '/proc/42/exe', depth: 0, as: '~/my miner', sha256: sha('miner') },
      ]);
      expect(places.filter((x) => x.depth === 4).slice(0, 3)).toEqual([
        { path: '/run/x/real/tmp', depth: 4, as: '/tmp' },
        { path: '/run/x/real/var/tmp', depth: 4, as: '/var/tmp' },
        { path: '/dev/shm', depth: 4, as: '/dev/shm' },
      ]);
      const sums = () => ran.filter((x) => x.includes('sha256sum')).length;
      expect(sums()).toBe(1);
      await badFilePlaces(p, ['/home/ann']);
      expect(sums()).toBe(1); // the same file is not read again
      // Not root: becoming somebody else is not even tried.
      ran.length = 0;
      expect((await badFilePlaces({ ...p, uid: () => 1000 }, [])).some((x) => x.sha256)).toBe(false);
      expect(ran).toEqual([]);
    } finally {
      vi.unstubAllEnvs();
    }
  });
  it("known-bad files: running programs, the real /tmp, and the desktop's own folder names; without a list, or at enrollment, it waits", async () => {
    const dirs =
      'XDG_DESKTOP_DIR="$HOME/Bureau"\nXDG_DOWNLOAD_DIR="$HOME/T\u00e9l\u00e9chargements"\nXDG_MUSIC_DIR="$HOME/Musique"\n';
    const p = {
      run: async () => ({ ok: false, out: '' }),
      read: () => null,
      list: (d: string) => (d === '/proc' ? ['42', 'self'] : d === '/home' ? ['ann', 'ben'] : []),
      exists: () => false,
      realpath: (f: string) => f,
      uid: () => 0,
      link: () => '/home/ann/miner (deleted)',
      text: async (f: string | Buffer) =>
        f === '/home/ann/.config/user-dirs.dirs'
          ? dirs
          : f === '/home/ben/.config/user-dirs.dirs'
            ? 'XDG_DOWNLOAD_DIR="$HOME/"\nXDG_DESKTOP_DIR="/data/../etc"\n'
            : undefined,
    } satisfies Probe;
    const places = await badFilePlaces(p, ['/home/ann', '/home/ben']);
    expect(places).toEqual(
      expect.arrayContaining([
        { path: '/proc/42/exe', depth: 0, as: '~/miner' },
        { path: '/tmp', depth: 4, as: '/tmp' },
        { path: '/var/tmp', depth: 4, as: '/var/tmp' },
        { path: '/home/ann/Downloads', depth: 4, as: '~/Downloads' },
        { path: '/home/ann/T\u00e9l\u00e9chargements', depth: 4, as: '~/T\u00e9l\u00e9chargements' },
        { path: '/home/ann/Bureau', depth: 4, as: '~/Bureau' },
      ]),
    );
    expect(places.filter((x) => x.path.startsWith('/home/ben')).map((x) => x.path)).not.toContain('/home/ben/');
    expect(places.some((x) => x.path.includes('Musique') || x.path.includes('..'))).toBe(false);
    // Filled with junk to keep the agent busy: done at once, and nothing taken from it.
    const t = Date.now();
    const junk = await badFilePlaces(
      {
        ...p,
        text: async () => `XDG_DOWNLOAD_DIR="/a${'/'.repeat(3_000_000)}b"\n${'XDG_DESKTOP_DIR="/x"'.repeat(1000)}\n`,
      },
      ['/home/ann'],
    );
    expect(Date.now() - t).toBeLessThan(500);
    expect(junk.some((x) => x.path.startsWith('/a') || x.path.startsWith('/x'))).toBe(false);
    const q: Probe = { ...p, badFiles: async () => ({ found: [{ sha256: sha('evil'), path: '~/a' }] }) };
    const ask = (o: object) => collectHealth('linux', q, ['knownBadFiles'], { required: [], forbidden: [], ...o });
    expect(await ask({})).toEqual({});
    expect(await ask({ badFiles: [sha('evil')] })).toEqual({
      knownBadFiles: { found: [{ sha256: sha('evil'), path: '~/a' }] },
    });
    expect((await ask({ badFiles: [sha('evil')], searchMs: 0 })).knownBadFiles).toMatchObject({
      found: null,
      unfinished: true,
    });
  });
});
