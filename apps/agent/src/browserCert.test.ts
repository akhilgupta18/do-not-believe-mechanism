import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as x509 from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { buildPkcs12, defaultRunner, friendlyName, installBrowserCert, removeBrowserCert, type Runner } from './browserCert.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
async function makeCert(cn = 'dev_test') {
  const keys = await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify']) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: '0a' + Math.floor(Math.random() * 1e8).toString(16), name: `CN=${cn}`, notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + 86_400_000), keys, signingAlgorithm: ALG });
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
  return { certPem: cert.toString('pem'), keyPem: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n` };
}
const work = mkdtempSync(join(process.env.DNB_TEST_NSS_TMP ?? tmpdir(), 'dnb-bct-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));
const hasOpenssl = !spawnSync('openssl', ['version']).error;
// Some OpenSSL builds (Git for Windows, for one) ship without the legacy provider that 3DES files need.
const hasLegacy = hasOpenssl && spawnSync('openssl', ['list', '-providers', '-provider', 'legacy']).status === 0;
// Root, sudo and file owners: POSIX only (Windows has no process.getuid).
const posix = process.platform !== 'win32';

describe('PKCS#12 for browser stores', () => {
  it.skipIf(!hasOpenssl)('modern (AES-256, SHA-256 MAC) and legacy (3DES, SHA-1 MAC) files open with the password and hold the same key', async () => {
    const c = await makeCert();
    const spki = (_pem: string) => createHash('sha256').update(new X509Certificate(c.certPem).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    for (const legacy of hasLegacy ? [false, true] : [false]) {
      const f = join(work, legacy ? 'l.p12' : 'm.p12');
      writeFileSync(f, buildPkcs12({ ...c, password: 'pw-1', friendlyName: 'Do Not Believe device dev_test', legacy }));
      const args = ['pkcs12', '-in', f, '-passin', 'pass:pw-1', '-nodes', ...(legacy ? ['-legacy'] : [])];
      const out = spawnSync('openssl', [...args, '-info'], { encoding: 'utf8' });
      expect(out.status, out.stderr).toBe(0);
      expect(out.stderr + out.stdout).toContain(legacy ? 'MAC: sha1' : 'MAC: sha256');
      expect(out.stderr + out.stdout).toContain(legacy ? 'pbeWithSHA1And3-KeyTripleDES-CBC' : 'AES-256-CBC');
      expect(out.stdout).toContain('friendlyName: Do Not Believe device dev_test');
      // The private key inside matches the certificate.
      const key = spawnSync('openssl', [...args, '-nocerts'], { encoding: 'utf8' }).stdout;
      const pub = spawnSync('openssl', ['pkey', '-pubout', '-outform', 'DER'], { input: key });
      expect(createHash('sha256').update(pub.stdout).digest('hex')).toBe(spki(''));
      expect(spawnSync('openssl', ['pkcs12', '-in', f, '-passin', 'pass:wrong', '-nokeys', ...(legacy ? ['-legacy'] : [])]).status).not.toBe(0);
    }
  });

  it('works with RSA keys too', async () => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const c = await makeCert();
    expect(() => buildPkcs12({ keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, certPem: c.certPem, password: 'x', friendlyName: 'n' })).not.toThrow();
  });
});

describe('installing per operating system (commands checked, not run)', () => {
  const recorder = () => { const calls: string[][] = []; const run: Runner = (cmd, args) => { calls.push([cmd, ...args]); return { status: 0, stdout: '', stderr: '' }; }; return { calls, run }; };

  it('Windows: replaces the previous certificate in the user store and imports the key as not exportable', async () => {
    const prev = await makeCert(); const c = await makeCert();
    const { calls, run } = recorder();
    const r = installBrowserCert({ ...c, deviceId: 'dev_1', previousCertPem: prev.certPem }, { run, os: 'win32' });
    expect(r.every((x) => x.ok)).toBe(true);
    // The previous AND the current certificate are removed first, so running it again never duplicates.
    expect(calls[0]).toEqual(['certutil', '-user', '-delstore', 'My', new X509Certificate(prev.certPem).serialNumber]);
    expect(calls[1]).toEqual(['certutil', '-user', '-delstore', 'My', new X509Certificate(c.certPem).serialNumber]);
    expect(calls[2]!.slice(0, 5)).toEqual(['certutil', '-f', '-user', '-p', calls[2]![4]]);
    expect(calls[2]!.slice(5, 7)).toEqual(['-importPFX', 'My']);
    expect(calls[2]![8]).toBe('NoExport,NoRoot');
  });

  it('macOS: removes the previous identity from the login keychain, then imports (legacy format)', async () => {
    const prev = await makeCert(); const c = await makeCert();
    const { calls, run } = recorder();
    installBrowserCert({ ...c, deviceId: 'dev_1', previousCertPem: prev.certPem }, { run, os: 'darwin' });
    const sha1 = (pem: string) => { const f = new X509Certificate(pem).fingerprint.replaceAll(':', ''); expect(f).toMatch(/^[0-9A-F]{40}$/); return f; };
    expect(calls[0]!.slice(0, 4)).toEqual(['security', 'delete-identity', '-Z', sha1(prev.certPem)]);
    // The current one too: `dnb-agent browser-cert` run again must not fail with "already exists".
    expect(calls[1]!.slice(0, 4)).toEqual(['security', 'delete-identity', '-Z', sha1(c.certPem)]);
    expect(calls[2]!.slice(0, 2)).toEqual(['security', 'import']);
    expect(calls[2]).toContain('pkcs12');
  });

  it('the temporary PKCS#12 file and its password file are gone afterwards', async () => {
    const c = await makeCert();
    let seen = '';
    const run: Runner = (cmd, args) => { if (cmd === 'certutil' && args.includes('-importPFX')) seen = args[6]!; return { status: 0, stdout: '', stderr: '' }; };
    installBrowserCert({ ...c, deviceId: 'dev_1' }, { run, os: 'win32' });
    expect(seen).toMatch(/device\.p12$/);
    expect(spawnSync('test', ['-e', seen]).status).not.toBe(0);
  });
});

/**
 * Real NSS databases (Chrome's and a Firefox profile). Runs where pk12util exists, or in a
 * container: DNB_TEST_NSS_CONTAINER=<name> (with DNB_TEST_NSS_TMP mounted at the same path in it).
 */
const container = process.env.DNB_TEST_NSS_CONTAINER;
const nssRun: Runner = container
  ? (cmd, args) => { const r = spawnSync('docker', ['exec', '-u', `${process.getuid!()}:${process.getgid!()}`, '-e', `HOME=${process.env.HOME}`, container, cmd, ...args], { encoding: 'utf8' }); return { status: r.status, stdout: r.stdout, stderr: r.stderr, error: r.error }; }
  : defaultRunner;
const hasNss = !!container || !spawnSync('pk12util', ['-h']).error;

describe.skipIf(!hasNss || process.platform !== 'linux')('Linux: Chrome and Firefox NSS databases (real pk12util)', () => {
  // Where Chrome keeps them: the newer folder, or the old one if a person already has it.
  it.each([['.local/share/pki/nssdb', 'new'], ['.pki/nssdb', 'old']])('installs, replaces on renewal (never two), and removes: ~/%s', async (place, which) => {
    const home = join(work, `home-${which}`); const chrome = join(home, place); if (which === 'old') mkdirSync(chrome, { recursive: true }); const oldHome = process.env.HOME; const oldTmp = process.env.TMPDIR;
    mkdirSync(join(home, '.config', 'google-chrome'), { recursive: true });
    const ff = join(home, '.mozilla', 'firefox', 'abc.default-release'); mkdirSync(ff, { recursive: true });
    process.env.HOME = home; process.env.TMPDIR = work;
    try {
      expect(nssRun('certutil', ['-N', '-d', `sql:${ff}`, '--empty-password']).status).toBe(0);
      const list = (db: string) => nssRun('certutil', ['-L', '-d', `sql:${db}`]).stdout;
      const keys = (db: string) => nssRun('certutil', ['-K', '-d', `sql:${db}`]).stdout;
      const nick = friendlyName('dev_1');
      const c1 = await makeCert('dev_1');
      const r1 = installBrowserCert({ ...c1, deviceId: 'dev_1' }, { run: nssRun, os: 'linux' });
      expect(r1.map((x) => x.store).sort()).toEqual([chrome, ff].sort());
      expect(r1.every((x) => x.ok), JSON.stringify(r1)).toBe(true);
      for (const db of [chrome, ff]) { expect(list(db)).toContain(nick); expect(keys(db)).toContain(nick); }
      // Renewal: the new certificate replaces the old one.
      const c2 = await makeCert('dev_1');
      expect(installBrowserCert({ ...c2, deviceId: 'dev_1', previousCertPem: c1.certPem }, { run: nssRun, os: 'linux' }).every((x) => x.ok)).toBe(true);
      for (const db of [chrome, ff]) {
        expect(list(db).split('\n').filter((l) => l.includes(nick))).toHaveLength(1);
        const pem = nssRun('certutil', ['-L', '-d', `sql:${db}`, '-n', nick, '-a']).stdout;
        expect(new X509Certificate(pem).fingerprint256).toBe(new X509Certificate(c2.certPem).fingerprint256);
        expect(keys(db).split('\n').filter((l) => l.includes(nick))).toHaveLength(1);
      }
      removeBrowserCert({ deviceId: 'dev_1' }, { run: nssRun, os: 'linux' });
      for (const db of [chrome, ff]) { expect(list(db)).not.toContain(nick); expect(keys(db)).not.toContain(nick); }
    } finally {
      process.env.HOME = oldHome; if (oldTmp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = oldTmp;
    }
  });

  it('removal reports a certificate it could not remove (for example a Firefox primary password)', async () => {
    const home = join(work, 'home2'); const oldHome = process.env.HOME;
    const ff = join(home, '.mozilla', 'firefox', 'p.default'); mkdirSync(ff, { recursive: true }); writeFileSync(join(ff, 'cert9.db'), '');
    process.env.HOME = home;
    try {
      const run: Runner = (cmd, args) => cmd === 'certutil' && args[0] === '-L' ? { status: 0, stdout: `${friendlyName('dev_1')}   u,u,u\n`, stderr: '' } : { status: 255, stdout: '', stderr: 'SEC_ERROR_BAD_PASSWORD' };
      const r = removeBrowserCert({ deviceId: 'dev_1' }, { run, os: 'linux' });
      expect(r).toEqual([{ store: ff, ok: false, detail: expect.stringMatching(/still installed/) }]);
    } finally { process.env.HOME = oldHome; }
  });

  it('says what to install when pk12util is missing', async () => {
    const c = await makeCert();
    const run: Runner = (cmd) => cmd === 'pk12util' ? { status: null, stdout: '', stderr: '', error: new Error('ENOENT') } : { status: 0, stdout: '', stderr: '' };
    const r = installBrowserCert({ ...c, deviceId: 'dev_1' }, { run, os: 'linux' });
    expect(r[0]!.ok).toBe(false); expect(r[0]!.detail).toMatch(/libnss3-tools/);
  });
});

describe('browser store: other paths', () => {
  const ok = { status: 0, stdout: '', stderr: '' };
  it.skipIf(!posix)('as root: refuses without a known user or with an odd user name, and reports an unknown user', async () => {
    const { vi } = await import('vitest');
    const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
    try {
      const c = await makeCert();
      const asked: string[][] = []; const named = (name: string): Runner => (cmd, args) => { asked.push([cmd, ...args]); return cmd === 'getent' && name ? { ...ok, stdout: `${name}:x:1000:1000::/home/x:/bin/sh\n` } : { ...ok, status: cmd === 'getent' ? 2 : 0 }; }; const run = named('');
      expect(installBrowserCert({ ...c, deviceId: 'd' }, { run, os: 'linux' })[0]!.detail).toMatch(/without a known user/);
      expect(installBrowserCert({ ...c, deviceId: 'd', uid: 0 }, { run, os: 'linux' })[0]!.detail).toMatch(/without a known user/);
      expect(installBrowserCert({ ...c, deviceId: 'd', uid: 1000 }, { run: named('a;rm -rf /'), os: 'linux' })[0]!.detail).toMatch(/unexpected user name/);
      expect(installBrowserCert({ ...c, deviceId: 'd', uid: 1000 }, { run: named('-G'), os: 'linux' })[0]!.detail).toMatch(/unexpected user name/);
      expect(installBrowserCert({ ...c, deviceId: 'd', uid: 4242 }, { run, os: 'linux' })[0]!.detail).toMatch(/no such user: 4242/);
      // A saved state that was tampered with: never reaches a command.
      asked.length = 0; expect(installBrowserCert({ ...c, deviceId: 'd', uid: '-G' as never }, { run, os: 'linux' })[0]!.detail).toMatch(/without a known user/); expect(asked).toEqual([]);
      expect(removeBrowserCert({ deviceId: 'd', uid: 4242 }, { run, os: 'linux' })[0]!.detail).toMatch(/no such user/);
    } finally { spy.mockRestore(); }
  });

  it.skipIf(!posix)('as root: acts as the enrolling user (runuser on Linux, launchctl asuser on macOS) in that user\'s home', async () => {
    const { vi } = await import('vitest');
    const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
    const me = String(process.geteuid!()); const home = join(work, 'alice-home');
    mkdirSync(join(home, '.pki', 'nssdb'), { recursive: true });
    try {
      const c = await makeCert(); const calls: string[][] = [];
      const run: Runner = (cmd, args) => {
        calls.push([cmd, ...args]);
        if (cmd === 'getent') return { status: 0, stdout: `alice:x:${me}:${process.getgid!()}::${home}:/bin/bash\n`, stderr: '' };
        if (cmd === 'dscacheutil') return { status: 0, stdout: `name: alice\npassword: ********\nuid: ${me}\ngid: ${process.getgid!()}\ndir: ${home}\nshell: /bin/zsh\ngecos: Alice\n`, stderr: '' };
        return ok;
      };
      const r = installBrowserCert({ ...c, deviceId: 'd', uid: Number(me) }, { run, os: 'linux' });
      expect(r[0]).toMatchObject({ store: join(home, '.pki', 'nssdb'), ok: true });
      const wrapped = calls.filter((x) => x[0] === 'runuser');
      expect(wrapped.length).toBeGreaterThan(0);
      expect(wrapped[0]!.slice(0, 5)).toEqual(['runuser', '-u', 'alice', '--', 'env']);
      expect(wrapped[0]).toContain(`HOME=${home}`);
      calls.length = 0;
      installBrowserCert({ ...c, deviceId: 'd', uid: Number(me) }, { run, os: 'darwin' });
      const mac = calls.filter((x) => x[0] === 'launchctl');
      expect(mac[0]!.slice(0, 7)).toEqual(['launchctl', 'asuser', me, '/usr/bin/sudo', '-u', 'alice', '-H']);
      expect(mac.at(-1)).toContain(join(home, 'Library', 'Keychains', 'login.keychain-db'));
    } finally { spy.mockRestore(); }
  });

  it('reports failures from the store commands, and removes on macOS and Windows', async () => {
    const c = await makeCert();
    const fail: Runner = () => ({ status: 1, stdout: '', stderr: 'boom' });
    expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: fail, os: 'darwin' })[0]).toMatchObject({ ok: false, detail: 'boom' });
    expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: fail, os: 'win32' })[0]).toMatchObject({ ok: false, detail: 'boom' });
    expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: fail, os: 'freebsd' })[0]).toMatchObject({ ok: false, detail: expect.stringMatching(/not supported/) });
    const calls: string[][] = []; const rec: Runner = (cmd, args) => { calls.push([cmd, ...args]); return ok; };
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'darwin' })).toEqual([{ store: 'login keychain', ok: true }]);
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'win32' })).toEqual([{ store: 'Windows user store', ok: true }]);
    expect(calls.map((x) => x.slice(0, 2).join(' '))).toEqual(['security delete-identity', 'certutil -user']);
    expect(removeBrowserCert({ deviceId: 'd' }, { run: rec, os: 'darwin' })[0]).toMatchObject({ ok: false, detail: 'no certificate on record' });
    expect(removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, { run: rec, os: 'freebsd' })).toEqual([]);
  });

  it.skipIf(!posix)('Linux: says so when no browser profile exists, and creates a missing Chrome database', async () => {
    const c = await makeCert(); const home = join(work, 'empty-home'); mkdirSync(home, { recursive: true });
    const oldHome = process.env.HOME; process.env.HOME = home;
    try {
      const calls: string[][] = []; const rec: Runner = (cmd, args) => { calls.push([cmd, ...args]); return ok; };
      expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: rec, os: 'linux' })[0]!.detail).toMatch(/no Chrome, Chromium or Firefox profile/);
      mkdirSync(join(home, '.config', 'chromium'), { recursive: true });
      expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: rec, os: 'linux' })[0]).toMatchObject({ ok: true });
      expect(calls.some((x) => x[0] === 'certutil' && x[1] === '-N')).toBe(true);
      const noDb: Runner = (cmd, args) => cmd === 'certutil' && args[0] === '-N' ? { status: 1, stdout: '', stderr: 'denied' } : ok;
      expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: noDb, os: 'linux' })[0]).toMatchObject({ ok: false, detail: expect.stringMatching(/cannot create the NSS database: denied/) });
      const badImport: Runner = (cmd) => cmd === 'pk12util' ? { status: 1, stdout: '', stderr: 'pk12util: import failed' } : ok;
      mkdirSync(join(home, '.pki', 'nssdb'), { recursive: true }); writeFileSync(join(home, '.pki', 'nssdb', 'cert9.db'), '');
      expect(installBrowserCert({ ...c, deviceId: 'd' }, { run: badImport, os: 'linux' })[0]).toMatchObject({ ok: false, detail: 'pk12util: import failed' });
    } finally { process.env.HOME = oldHome; }
  });
});

describe('root acting for a user: no window to plant links', () => {
  it.skipIf(!posix)('writes every file before the folder is handed to the user and the first command runs', async () => {
    const { vi } = await import('vitest');
    const { readdirSync } = await import('node:fs');
    const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
    const me = String(process.geteuid!()); const home = join(work, 'race-home'); mkdirSync(join(home, '.pki', 'nssdb'), { recursive: true });
    const tmp = join(work, 'race-tmp'); mkdirSync(tmp, { recursive: true }); const oldTmp = process.env.TMPDIR; process.env.TMPDIR = tmp;
    try {
      const c = await makeCert(); let seen: string[] | null = null;
      const run: Runner = (cmd, args) => {
        if (cmd === 'getent') return { status: 0, stdout: `alice:x:${me}:${process.getgid!()}::${home}:/bin/bash\n`, stderr: '' };
        if (seen === null) { const d = readdirSync(tmp).find((x) => x.startsWith('dnb-bc-')); seen = d ? readdirSync(join(tmp, d)).sort() : []; }
        return { status: 0, stdout: args.includes('-L') ? '' : '', stderr: '' };
      };
      installBrowserCert({ ...c, deviceId: 'd', uid: Number(me) }, { run, os: 'linux' });
      expect(seen).toEqual(['device.p12', 'empty', 'pw']);
    } finally { spy.mockRestore(); if (oldTmp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = oldTmp; }
  });
});
