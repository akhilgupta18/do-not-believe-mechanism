import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeCert } from '../../../tests/helpers/selfSigned.ts';
import {
  browserStores,
  defaultRunner,
  dropBrowserKey,
  forgetOldTransfers,
  friendlyName,
  installBrowserCert,
  makeBrowserKey,
  removeBrowserCert,
  type Runner,
} from './browserCert.ts';

const work = mkdtempSync(join(process.env.DNB_TEST_NSS_TMP ?? tmpdir(), 'dnb-bct-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));
// Root, sudo and file owners: POSIX only (Windows has no process.getuid).
const posix = process.platform !== 'win32';
describe('installing per operating system (commands checked, not run)', () => {
  const recorder = () => {
    const calls: string[][] = [];
    const run: Runner = (cmd, args) => {
      calls.push([cmd, ...args]);
      return { status: 0, stdout: '', stderr: '' };
    };
    return { calls, run };
  };

  it('Windows: the key is made in the store; the certificate goes in for it, then the previous one goes', async () => {
    const prev = await makeCert();
    const c = await makeCert();
    const { calls, run } = recorder();
    const answers =
      (said: string): Runner =>
      (cmd, args) => ({ ...run(cmd, args), ...(cmd === 'powershell' ? { stdout: said } : {}) });
    const key = makeBrowserKey({}, { run: answers(`${'QUJD'.repeat(40)}\r\n`), os: 'win32' });
    expect(key).toMatchObject({
      csr: expect.stringContaining('BEGIN CERTIFICATE REQUEST'),
      keyName: expect.stringMatching(/^DoNotBelieve-/),
    });
    const name = (key as { keyName: string }).keyName;
    expect(calls.at(-1)!.at(-1)).toContain('CngExportPolicies]::None');
    calls.length = 0;
    const r = installBrowserCert(
      { certPem: c.certPem, keyName: name, deviceId: 'dev_1', previousCertPem: prev.certPem },
      { run: answers('stored\r\n'), os: 'win32' },
    );
    expect(r).toEqual([{ store: expect.any(String), ok: true }]);
    expect(calls[0]!.at(-1)).toContain(`CngKey]::Open('${name}', `);
    expect(calls.at(-1)).toEqual([
      'certutil',
      '-user',
      '-delstore',
      'My',
      new X509Certificate(prev.certPem).serialNumber,
    ]);
    expect(installBrowserCert({ ...c, keyName: 'x', deviceId: 'dev_1' }, { run, os: 'win32' })[0]!.ok).toBe(false);
    expect(makeBrowserKey({}, { run, os: 'win32' }), 'no answer').toMatchObject({ ok: false });
  });

  it('macOS: the certificate goes in for the key that is there, as a file without secrets; then the previous one goes', async () => {
    const prev = await makeCert();
    const c = await makeCert();
    const { calls, run: record } = recorder();
    let filled = false;
    let file = '';
    const run: Runner = (cmd, args) => {
      if (args[0] === 'add-certificates') {
        filled = true;
        file = readFileSync(args.at(-1)!, 'utf8');
      }
      const has = args[0] === 'find-identity' && filled ? `  1) ${sha1(c.certPem)} "dev_1"` : '';
      return { ...record(cmd, args), stdout: has };
    };
    const sha1 = (pem: string) => new X509Certificate(pem).fingerprint.replaceAll(':', '');
    const input = { certPem: c.certPem, keyName: `DoNotBelieve-${'a1'.repeat(12)}`, deviceId: 'dev_1' };
    expect(installBrowserCert({ ...input, previousCertPem: prev.certPem }, { run, os: 'darwin' })[0]!.ok).toBe(true);
    expect(calls.map((x) => x[1])).toEqual(['find-identity', 'add-certificates', 'find-identity', 'delete-identity']);
    expect(calls[3]!.slice(0, 4)).toEqual(['security', 'delete-identity', '-Z', sha1(prev.certPem)]);
    expect(file).toBe(c.certPem);
    // Already there: left alone.
    calls.length = 0;
    expect(installBrowserCert(input, { run, os: 'darwin' })[0]!.ok).toBe(true);
    expect(calls.map((x) => x[1])).toEqual(['find-identity']);
  });
  it.each(['darwin', 'win32'])(
    "%s: the new one can't be put in: the previous one stays; and one that wasn't there counts as removed",
    async (os) => {
      const prev = await makeCert();
      const c = await makeCert();
      const calls: string[] = [];
      const run: Runner = (cmd, args) => {
        const x = [cmd, ...args].join(' ');
        calls.push(x);
        return { status: /add-certificates|\$s\.Add/i.test(x) ? 1 : 0, stdout: '', stderr: 'no' };
      };
      expect(
        installBrowserCert(
          { ...c, keyName: 'DoNotBelieve-x', deviceId: 'dev_1', previousCertPem: prev.certPem },
          { run, os },
        )[0]!.ok,
      ).toBe(false);
      const id = (pem: string) =>
        os === 'win32'
          ? new X509Certificate(pem).serialNumber
          : new X509Certificate(pem).fingerprint.replaceAll(':', '');
      expect(calls.some((x) => x.includes(id(prev.certPem)))).toBe(false);
      const gone =
        (left: string): Runner =>
        (_cmd, args) =>
          /del/.test(args.join(' '))
            ? { status: 1, stdout: '', stderr: 'not found' }
            : { status: 0, stdout: left, stderr: '' };
      expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: gone('others'), os })[0]!.ok).toBe(true);
      expect(
        removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: gone(`x ${id(c.certPem)} y`), os })[0]!.ok,
      ).toBe(false);
    },
  );
});

describe('browser store: other paths', () => {
  const ok = { status: 0, stdout: '', stderr: '' };
  it.skipIf(!posix)(
    'as root: refuses without a known user or with an odd user name, and reports an unknown user',
    async () => {
      const { vi } = await import('vitest');
      const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
      try {
        const c = await makeCert();
        const asked: string[][] = [];
        const named =
          (name: string): Runner =>
          (cmd, args) => {
            asked.push([cmd, ...args]);
            return cmd === 'getent' && name
              ? { ...ok, stdout: `${name}:x:1000:1000::/home/x:/bin/sh\n` }
              : { ...ok, status: cmd === 'getent' ? 2 : 0 };
          };
        const run = named('');
        expect(installBrowserCert({ ...c, keyName: 'x', deviceId: 'd' }, { run, os: 'linux' })[0]!.detail).toMatch(
          /without a known user/,
        );
        expect(
          installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: 0 }, { run, os: 'linux' })[0]!.detail,
        ).toMatch(/without a known user/);
        expect(
          installBrowserCert(
            { ...c, keyName: 'x', deviceId: 'd', uid: 1000 },
            { run: named('a;rm -rf /'), os: 'linux' },
          )[0]!.detail,
        ).toMatch(/unexpected user name/);
        expect(
          installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: 1000 }, { run: named('-G'), os: 'linux' })[0]!
            .detail,
        ).toMatch(/unexpected user name/);
        // Somebody from a company directory: their home is used (and holds no browser here).
        asked.length = 0;
        const directory = (() => {
          try {
            return removeBrowserCert({ deviceId: 'd', uid: 1000 }, { run: named('anna@corp.example'), os: 'linux' })
              .map((r) => r.detail)
              .join();
          } catch (e) {
            return (e as NodeJS.ErrnoException).code; // giving a file to that person needs the root we only pretend to be
          }
        })();
        expect(directory).not.toMatch(/unexpected user name/);
        expect(
          installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: 4242 }, { run, os: 'linux' })[0]!.detail,
        ).toMatch(/no such user: 4242/);
        // A saved state that was tampered with: never reaches a command.
        asked.length = 0;
        expect(
          installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: '-G' as never }, { run, os: 'linux' })[0]!
            .detail,
        ).toMatch(/without a known user/);
        expect(asked).toEqual([]);
        expect(removeBrowserCert({ deviceId: 'd', uid: 4242 }, { run, os: 'linux' })[0]!.detail).toMatch(
          /no such user/,
        );
      } finally {
        spy.mockRestore();
      }
    },
  );

  it.skipIf(!posix)(
    "as root: acts as the enrolling user (runuser on Linux, launchctl asuser on macOS) in that user's home",
    async () => {
      const { vi } = await import('vitest');
      const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
      const me = String(process.geteuid!());
      const home = join(work, 'alice-home');
      mkdirSync(join(home, '.pki', 'nssdb'), { recursive: true });
      try {
        const c = await makeCert();
        const calls: string[][] = [];
        const run: Runner = (cmd, args) => {
          calls.push([cmd, ...args]);
          if (cmd === 'getent')
            return { status: 0, stdout: `alice:x:${me}:${process.getgid!()}::${home}:/bin/bash\n`, stderr: '' };
          if (cmd === 'dscacheutil')
            return {
              status: 0,
              stdout: `name: alice\npassword: ********\nuid: ${me}\ngid: ${process.getgid!()}\ndir: ${home}\nshell: /bin/zsh\ngecos: Alice\n`,
              stderr: '',
            };
          return ok;
        };
        // Every command of every step, as her: root itself writes nothing there and reads nothing with its own rights.
        const uid = Number(me);
        const o = { run, os: 'linux' };
        const store = join(home, '.pki', 'nssdb');
        for (const step of [
          () => expect(browserStores({ uid }, o)).toEqual([store]),
          () => makeBrowserKey({ uid, store }, o),
          () => dropBrowserKey({ uid, store, keyName: 'a'.repeat(40) }, o),
          () => installBrowserCert({ ...c, keyName: 'a'.repeat(40), deviceId: 'd', uid, store }, o),
        ]) {
          calls.length = 0;
          step();
          const all = calls.filter((x) => x[0] !== 'getent');
          expect(all.length).toBeGreaterThan(0);
          for (const x of all) expect(x.slice(0, 6)).toEqual(['runuser', '-u', 'alice', '--', 'env', `HOME=${home}`]);
        }
        calls.length = 0;
        installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: Number(me) }, { run, os: 'darwin' });
        const mac = calls.filter((x) => x[0] === 'launchctl');
        expect(mac[0]!.slice(0, 7)).toEqual(['launchctl', 'asuser', me, '/usr/bin/sudo', '-u', 'alice', '-H']);
        expect(mac.at(-1)).toContain(join(home, 'Library', 'Keychains', 'login.keychain-db'));
      } finally {
        spy.mockRestore();
      }
    },
  );

  it('reports failures from the store commands, and removes on macOS and Windows', async () => {
    const c = await makeCert();
    const fail: Runner = () => ({ status: 1, stdout: '', stderr: 'boom' });
    expect(installBrowserCert({ ...c, keyName: 'x', deviceId: 'd' }, { run: fail, os: 'darwin' })[0]).toMatchObject({
      ok: false,
      detail: 'boom',
    });
    expect(
      installBrowserCert({ ...c, keyName: 'DoNotBelieve-x', deviceId: 'd' }, { run: fail, os: 'win32' })[0],
    ).toMatchObject({
      ok: false,
      detail: 'boom',
    });
    expect(installBrowserCert({ ...c, keyName: 'x', deviceId: 'd' }, { run: fail, os: 'freebsd' })[0]).toMatchObject({
      ok: false,
      detail: expect.stringMatching(/not supported/),
    });
    const calls: string[][] = [];
    const rec: Runner = (cmd, args) => {
      calls.push([cmd, ...args]);
      return ok;
    };
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'darwin' })).toEqual([
      { store: 'login keychain', ok: true },
    ]);
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'win32' })).toEqual([
      { store: 'Windows user store', ok: true },
    ]);
    expect(calls.map((x) => x.slice(0, 2).join(' '))).toEqual([
      'security delete-identity',
      'powershell -NoProfile',
      'certutil -user',
    ]);
    expect(removeBrowserCert({ deviceId: 'd' }, { run: rec, os: 'darwin' })[0]).toMatchObject({
      ok: true,
      detail: 'none was put in',
    });
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'freebsd' })).toEqual([]);
  });
});

describe('root acting for a user: no window to plant links', () => {
  it.skipIf(!posix)(
    'macOS: writes every file before the folder is handed to the user and the first command runs',
    async () => {
      const { vi } = await import('vitest');
      const { readdirSync } = await import('node:fs');
      const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
      const me = String(process.geteuid!());
      const home = join(work, 'race-home');
      mkdirSync(join(home, '.pki', 'nssdb'), { recursive: true });
      const tmp = join(work, 'race-tmp');
      mkdirSync(tmp, { recursive: true });
      const oldTmp = process.env.TMPDIR;
      process.env.TMPDIR = tmp;
      try {
        const c = await makeCert();
        let seen: string[] | null = null;
        const run: Runner = (cmd, args) => {
          if (cmd === 'dscacheutil')
            return {
              status: 0,
              stdout: `name: alice\nuid: ${me}\ngid: ${process.getgid!()}\ndir: ${home}\n`,
              stderr: '',
            };
          if (seen === null && args.includes('add-certificates')) {
            const d = readdirSync(tmp).find((x) => x.startsWith('dnb-bc-'));
            seen = d ? readdirSync(join(tmp, d)).sort() : [];
          }
          return { status: 0, stdout: args.includes('-L') ? '' : '', stderr: '' };
        };
        installBrowserCert({ ...c, keyName: 'x', deviceId: 'd', uid: Number(me) }, { run, os: 'darwin' });
        expect(seen).toEqual(['device.pem']);
      } finally {
        spy.mockRestore();
        if (oldTmp === undefined) delete process.env.TMPDIR;
        else process.env.TMPDIR = oldTmp;
      }
    },
  );
  it.skipIf(!posix)(
    'what a crash left in the temporary folder goes, by whoever it belongs to; never a link, nothing new, nothing of others',
    async () => {
      const { existsSync, symlinkSync, utimesSync } = await import('node:fs');
      const { vi } = await import('vitest');
      const dir = mkdtempSync(join(work, 'left-'));
      const old = new Date(Date.now() - 3_600_000);
      const make = (name: string, when = old) => {
        mkdirSync(join(dir, name));
        writeFileSync(join(dir, name, 'pw'), 'secret');
        utimesSync(join(dir, name), when, when);
      };
      make('dnb-bc-abc123');
      make('dnb-bc-abcdefghij');
      make('dnb-bc-new123', new Date());
      make('dnb-bc-not_ours!');
      make('somebody-elses');
      mkdirSync(join(dir, 'home'));
      symlinkSync(join(dir, 'home'), join(dir, 'dnb-bc-link12'));
      const left = () =>
        ['abc123', 'abcdefghij', 'new123', 'not_ours!', 'link12'].filter((x) => existsSync(join(dir, `dnb-bc-${x}`)));
      symlinkSync(dir, `${dir}-link`); // as /tmp is one on macOS
      // As root, for a folder of the person: they remove it, not root.
      const ran: string[][] = [];
      const me = process.getuid!();
      const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
      const run: Runner = (cmd, args) => {
        ran.push([cmd, ...args]);
        return { status: 0, stdout: cmd === 'getent' ? `alice:x:${me}:${me}::/home/alice:/bin/sh\n` : '', stderr: '' };
      };
      try {
        if (me !== 0) {
          forgetOldTransfers({ dirs: [`${dir}-link`], run, os: 'linux' });
          const asThem = ran.filter((x) => x[0] === 'runuser');
          expect(asThem).toHaveLength(1); // once for each person
          expect(asThem[0]!.slice(0, 3)).toEqual(['runuser', '-u', 'alice']);
          expect(asThem[0]!.slice(6)).toEqual(
            expect.arrayContaining(['find', '-H', `${dir}-link`, '-user', String(me), '-mmin', '+10']),
          );
          expect(asThem[0]!.join(' ')).not.toMatch(/abc123|abcdefghij/); // no name that somebody chose
          expect(left()).toHaveLength(5); // nothing by root itself
        }
      } finally {
        spy.mockRestore();
      }
      if (me !== 0) {
        const theirs = ran.find((x) => x[0] === 'runuser')!.slice(6);
        expect(defaultRunner(theirs[0]!, theirs.slice(1)).status).toBe(0);
        expect(left()).toEqual(['new123', 'not_ours!', 'link12']);
        make('dnb-bc-abc123');
      }
      forgetOldTransfers({ dirs: [dir, join(dir, 'nowhere')], run });
      expect(left()).toEqual(['new123', 'not_ours!', 'link12']);
      expect(existsSync(join(dir, 'home')) && existsSync(join(dir, 'somebody-elses'))).toBe(true);
    },
  );
});
