import { createCipheriv, createHash, createHmac, createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, chownSync, existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, platform as osPlatform, tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';

/**
 * Put the device certificate into the browsers' certificate store, so that a browser on this computer
 * can prove which device it is on (mTLS at the ingress) and a stolen session cookie is useless elsewhere.
 *
 *  - Linux: the NSS databases of Chrome/Chromium (~/.pki/nssdb) and of every Firefox profile, with
 *    pk12util/certutil (package libnss3-tools or nss-tools).
 *  - macOS: the user's login keychain (Safari, Chrome, Edge; Firefox reads it too), with `security`.
 *  - Windows: the user's personal store (Edge, Chrome; Firefox reads it too), with certutil, key not exportable.
 *
 * The browser store belongs to a person, not to the service account: run as root/SYSTEM, the agent acts
 * as the user who enrolled the device (Linux, macOS), or asks that user to run `dnb-agent browser-cert`.
 * The PKCS#12 file only exists for the import: random password, private folder, deleted right after.
 */

// ---- Minimal DER encoder (only what PKCS#12 needs) ------------------------------------------------
const len = (n: number) => { if (n < 0x80) return Buffer.from([n]); const b: number[] = []; for (let x = n; x; x >>= 8) b.unshift(x & 0xff); return Buffer.from([0x80 | b.length, ...b]); };
const tlv = (tag: number, ...parts: Buffer[]) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag]), len(body.length), body]); };
const seq = (...p: Buffer[]) => tlv(0x30, ...p);
const set = (...p: Buffer[]) => tlv(0x31, ...p);
const oct = (b: Buffer) => tlv(0x04, b);
const ctx0 = (...p: Buffer[]) => tlv(0xa0, ...p);
const bmp = (s: string) => tlv(0x1e, Buffer.from(s, 'utf16le').swap16());
const int = (n: number) => { const b: number[] = []; for (let x = n; x; x = Math.floor(x / 256)) b.unshift(x & 0xff); if (!b.length || b[0]! & 0x80) b.unshift(0); return tlv(0x02, Buffer.from(b)); };
const oid = (s: string) => {
  const [a, b, ...rest] = s.split('.').map(Number);
  const out = [a! * 40 + b!];
  for (const n of rest) { const bytes = [n & 0x7f]; for (let x = n >> 7; x; x >>= 7) bytes.unshift((x & 0x7f) | 0x80); out.push(...bytes); }
  return tlv(0x06, Buffer.from(out));
};
const NULL = Buffer.from([0x05, 0x00]);
const OID = {
  data: '1.2.840.113549.1.7.1', keyBag: '1.2.840.113549.1.12.10.1.2', certBag: '1.2.840.113549.1.12.10.1.3', x509Cert: '1.2.840.113549.1.9.22.1',
  friendlyName: '1.2.840.113549.1.9.20', localKeyId: '1.2.840.113549.1.9.21', sha1: '1.3.14.3.2.26', sha256: '2.16.840.1.101.3.4.2.1',
  pbeSha1TripleDes: '1.2.840.113549.1.12.1.3',
};

/** RFC 7292 appendix B key derivation (MAC key; legacy PBE key and IV). */
export function p12Kdf(hash: 'sha1' | 'sha256', password: string, salt: Buffer, id: 1 | 2 | 3, iterations: number, n: number): Buffer {
  const u = hash === 'sha1' ? 20 : 32; const v = 64;
  const fill = (b: Buffer) => { const out = Buffer.alloc(b.length ? v * Math.ceil(b.length / v) : 0); for (let i = 0; i < out.length; i++) out[i] = b[i % b.length]!; return out; };
  const pw = Buffer.concat([Buffer.from(password, 'utf16le').swap16(), Buffer.alloc(2)]);
  const I = Buffer.concat([fill(salt), fill(pw)]);
  const D = Buffer.alloc(v, id); const out: Buffer[] = []; let have = 0;
  for (;;) {
    let A = createHash(hash).update(D).update(I).digest();
    for (let j = 1; j < iterations; j++) A = createHash(hash).update(A).digest();
    out.push(A); have += u;
    if (have >= n) return Buffer.concat(out).subarray(0, n);
    const B = Buffer.alloc(v); for (let i = 0; i < v; i++) B[i] = A[i % u]!;
    for (let j = 0; j < I.length; j += v) { let carry = 1; for (let k = v - 1; k >= 0; k--) { const s = I[j + k]! + B[k]! + carry; I[j + k] = s & 0xff; carry = s >> 8; } }
  }
}

/**
 * A PKCS#12 file with the certificate and its private key.
 * modern: PBES2 (PBKDF2-SHA256, AES-256-CBC) and an HMAC-SHA256 MAC (Windows 10+, NSS, OpenSSL 3).
 * legacy: SHA-1/3DES and an HMAC-SHA1 MAC, the only kind macOS's keychain import reliably accepts.
 */
export function buildPkcs12(o: { keyPem: string; certPem: string; password: string; friendlyName: string; legacy?: boolean }): Buffer {
  const certDer = new X509Certificate(o.certPem).raw;
  const key = createPrivateKey(o.keyPem);
  const iterations = 2048;
  let encryptedKey: Buffer;
  if (o.legacy) {
    const salt = randomBytes(8);
    const c = createCipheriv('des-ede3-cbc', p12Kdf('sha1', o.password, salt, 1, iterations, 24), p12Kdf('sha1', o.password, salt, 2, iterations, 8));
    const enc = Buffer.concat([c.update(key.export({ format: 'der', type: 'pkcs8' })), c.final()]);
    encryptedKey = seq(seq(oid(OID.pbeSha1TripleDes), seq(oct(salt), int(iterations))), oct(enc));
  } else {
    encryptedKey = key.export({ format: 'der', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: o.password });
  }
  const attrs = set(
    seq(oid(OID.friendlyName), set(bmp(o.friendlyName))),
    seq(oid(OID.localKeyId), set(oct(createHash('sha256').update(certDer).digest()))), // only pairs the two bags
  );
  const certBag = seq(oid(OID.certBag), ctx0(seq(oid(OID.x509Cert), ctx0(oct(certDer)))), attrs);
  const keyBag = seq(oid(OID.keyBag), ctx0(encryptedKey), attrs);
  const dataInfo = (contents: Buffer) => seq(oid(OID.data), ctx0(oct(contents)));
  const authSafe = seq(dataInfo(seq(certBag)), dataInfo(seq(keyBag)));
  const hash = o.legacy ? 'sha1' : 'sha256';
  const macSalt = randomBytes(o.legacy ? 8 : 16);
  const mac = createHmac(hash, p12Kdf(hash, o.password, macSalt, 3, iterations, o.legacy ? 20 : 32)).update(authSafe).digest();
  return seq(int(3), dataInfo(authSafe), seq(seq(seq(oid(o.legacy ? OID.sha1 : OID.sha256), NULL), oct(mac)), oct(macSalt), int(iterations)));
}

// ---- Installing ----------------------------------------------------------------------------------
export interface BrowserCertInput { keyPem: string; certPem: string; deviceId: string; previousCertPem?: string; user?: string }
export interface StoreResult { store: string; ok: boolean; detail?: string }
export type Runner = (cmd: string, args: string[]) => { status: number | null; stdout: string; stderr: string; error?: Error };

export const friendlyName = (deviceId: string) => `Do Not Believe device ${deviceId}`;
const sha1Hex = (pem: string) => createHash('sha1').update(new X509Certificate(pem).raw).digest('hex').toUpperCase();
const serialHex = (pem: string) => new X509Certificate(pem).serialNumber;

interface Target { home: string; uid?: number; gid?: number; asUser?: string }

/** Whose browser store: the current user, or (as root) the user who enrolled the device. */
export function resolveTarget(user: string | undefined, run: Runner, os: string = osPlatform()): Target | string {
  const root = process.getuid?.() === 0;
  if (!root) return { home: homedir() };
  if (!user || user === 'root') return 'running as root without a known user: run `dnb-agent browser-cert` as the person who uses this computer';
  if (!/^[a-z_][a-z0-9_.-]{0,63}\$?$/i.test(user)) return `refusing an unexpected user name: ${user}`;
  const id = run('id', ['-u', user]); const gid = run('id', ['-g', user]);
  if (id.status !== 0) return `no such user: ${user}`;
  const home = os === 'darwin' ? run('dscl', ['.', '-read', `/Users/${user}`, 'NFSHomeDirectory']).stdout.split(':').pop()?.trim() : run('getent', ['passwd', user]).stdout.split(':')[5]?.trim();
  if (!home) return `cannot find the home folder of ${user}`;
  return { home, uid: Number(id.stdout.trim()), gid: Number(gid.stdout.trim()), asUser: user };
}

export const defaultRunner: Runner = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 60_000, stdio: ['ignore', 'pipe', 'pipe'], shell: false });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', error: r.error };
};

/** Run a command as the target user (when we are root) with that user's HOME. */
function asTarget(run: Runner, t: Target, os: string): Runner {
  if (!t.asUser) return run;
  if (os === 'darwin') return (cmd, args) => run('launchctl', ['asuser', String(t.uid), 'sudo', '-u', t.asUser!, '-H', '--', cmd, ...args]);
  return (cmd, args) => run('runuser', ['-u', t.asUser!, '--', 'env', `HOME=${t.home}`, cmd, ...args]);
}

/** Linux NSS databases: Chrome/Chromium (created if missing) and every Firefox profile. */
export function nssDatabases(home: string): string[] {
  const dbs = new Set<string>();
  const chrome = join(home, '.pki', 'nssdb');
  const hasChromium = ['google-chrome', 'chromium', 'microsoft-edge', 'BraveSoftware'].some((d) => existsSync(join(home, '.config', d)));
  if (existsSync(chrome) || hasChromium) dbs.add(chrome);
  const snapChromium = join(home, 'snap', 'chromium', 'current', '.pki', 'nssdb');
  if (existsSync(snapChromium)) dbs.add(snapChromium);
  for (const root of [join(home, '.mozilla', 'firefox'), join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox'), join(home, '.var', 'app', 'org.mozilla.firefox', '.mozilla', 'firefox')]) {
    let entries: string[] = [];
    try { entries = readdirSync(root); } catch { continue; }
    for (const p of entries) if (existsSync(join(root, p, 'cert9.db'))) dbs.add(join(root, p));
  }
  return [...dbs];
}

export function installBrowserCert(i: BrowserCertInput, o: { run?: Runner; os?: string } = {}): StoreResult[] {
  const run0 = o.run ?? defaultRunner; const os = o.os ?? osPlatform();
  const t = resolveTarget(i.user, run0, os);
  if (typeof t === 'string') return [{ store: 'browser certificate store', ok: false, detail: t }];
  const me = (() => { try { return userInfo().username; } catch { return ''; } })();
  if (os === 'win32' && (/^SYSTEM$/i.test(me) || me.endsWith('$'))) {
    return [{ store: 'Windows user store', ok: false, detail: 'the service runs as SYSTEM: run `dnb-agent browser-cert` as the person who uses this computer' }];
  }
  const run = asTarget(run0, t, os);
  const dir = mkdtempSync(join(tmpdir(), 'dnb-bc-'));
  try {
    if (t.uid !== undefined) chownSync(dir, t.uid, t.gid ?? -1);
    const password = randomBytes(24).toString('base64url');
    const p12 = join(dir, 'device.p12');
    const write = (f: string, data: string | Buffer) => { writeFileSync(f, data, { mode: 0o600 }); if (t.uid !== undefined) chownSync(f, t.uid, t.gid ?? -1); chmodSync(f, 0o600); };
    write(p12, buildPkcs12({ keyPem: i.keyPem, certPem: i.certPem, password, friendlyName: friendlyName(i.deviceId), legacy: os === 'darwin' }));
    if (os === 'linux') return installNss(i, t, run, dir, p12, password, write);
    if (os === 'darwin') return installMac(i, t, run, p12, password);
    if (os === 'win32') return installWindows(i, run, p12, password);
    return [{ store: os, ok: false, detail: 'not supported on this operating system' }];
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

function installNss(i: BrowserCertInput, t: Target, run: Runner, dir: string, p12: string, password: string, write: (f: string, d: string) => void): StoreResult[] {
  if (run('pk12util', ['-h']).error) return [{ store: 'NSS (Chrome, Firefox)', ok: false, detail: 'pk12util not found: install libnss3-tools (Debian, Ubuntu) or nss-tools (Fedora, RHEL)' }];
  const pwFile = join(dir, 'pw'); const emptyFile = join(dir, 'empty');
  write(pwFile, password); write(emptyFile, '');
  const dbs = nssDatabases(t.home);
  if (!dbs.length) return [{ store: 'NSS (Chrome, Firefox)', ok: false, detail: 'no Chrome, Chromium or Firefox profile found for this user' }];
  const nick = friendlyName(i.deviceId);
  return dbs.map((db) => {
    const d = `sql:${db}`;
    if (!existsSync(join(db, 'cert9.db'))) {
      const made = run('mkdir', ['-p', db]); const init = made.status === 0 ? run('certutil', ['-N', '-d', d, '--empty-password']) : made;
      if (init.status !== 0) return { store: db, ok: false, detail: `cannot create the NSS database: ${init.stderr.trim()}` };
    }
    // Replace, never accumulate: drop earlier certificates (and keys) of this device first.
    for (let n = 0; n < 10 && run('certutil', ['-F', '-d', d, '-n', nick, '-f', emptyFile]).status === 0; n++) { /* deleted one */ }
    const r = run('pk12util', ['-i', p12, '-d', d, '-w', pwFile, '-k', emptyFile]);
    return r.status === 0 ? { store: db, ok: true } : { store: db, ok: false, detail: (r.stderr || r.stdout).trim().split('\n').pop() };
  });
}

function installMac(i: BrowserCertInput, t: Target, run: Runner, p12: string, password: string): StoreResult[] {
  const keychain = join(t.home, 'Library', 'Keychains', 'login.keychain-db');
  // Replace, never fail on a duplicate: drop the previous AND the current certificate's identity first
  // (running `dnb-agent browser-cert` again must work).
  for (const pem of [i.previousCertPem, i.certPem]) if (pem) run('security', ['delete-identity', '-Z', sha1Hex(pem), keychain]);
  // Apps allowed to use the key without asking each time.
  const apps = ['/Applications/Google Chrome.app', '/Applications/Microsoft Edge.app', '/Applications/Safari.app', '/Applications/Firefox.app'].filter((a) => existsSync(a));
  const r = run('security', ['import', p12, '-k', keychain, '-f', 'pkcs12', '-P', password, ...apps.flatMap((a) => ['-T', a])]);
  return [r.status === 0 ? { store: keychain, ok: true } : { store: keychain, ok: false, detail: (r.stderr || r.stdout).trim() }];
}

function installWindows(i: BrowserCertInput, run: Runner, p12: string, password: string): StoreResult[] {
  for (const pem of [i.previousCertPem, i.certPem]) if (pem) run('certutil', ['-user', '-delstore', 'My', serialHex(pem)]);
  const r = run('certutil', ['-f', '-user', '-p', password, '-importPFX', 'My', p12, 'NoExport,NoRoot']);
  return [r.status === 0 ? { store: 'Windows user store (Cert:\\CurrentUser\\My)', ok: true } : { store: 'Windows user store', ok: false, detail: (r.stderr || r.stdout).trim() }];
}

/** Take this device's certificates out of the browser stores (device removed, or the user opted out). */
export function removeBrowserCert(i: { deviceId: string; certPem?: string; user?: string }, o: { run?: Runner; os?: string } = {}): StoreResult[] {
  const run0 = o.run ?? defaultRunner; const os = o.os ?? osPlatform();
  const t = resolveTarget(i.user, run0, os);
  if (typeof t === 'string') return [{ store: 'browser certificate store', ok: false, detail: t }];
  const run = asTarget(run0, t, os);
  if (os === 'linux') {
    const dir = mkdtempSync(join(tmpdir(), 'dnb-bc-'));
    try {
      const empty = join(dir, 'empty'); writeFileSync(empty, '', { mode: 0o600 });
      if (t.uid !== undefined) { chownSync(dir, t.uid, t.gid ?? -1); chownSync(empty, t.uid, t.gid ?? -1); }
      const nick = friendlyName(i.deviceId);
      return nssDatabases(t.home).filter((db) => existsSync(join(db, 'cert9.db'))).map((db) => {
        let n = 0; while (n < 10 && run('certutil', ['-F', '-d', `sql:${db}`, '-n', nick, '-f', empty]).status === 0) n++;
        // Report what is really there afterwards (a primary password, for one, makes the delete fail).
        const left = run('certutil', ['-L', '-d', `sql:${db}`]).stdout.includes(nick);
        return left ? { store: db, ok: false, detail: 'still installed: remove it in the browser settings (the database may have a primary password)' } : { store: db, ok: true, detail: `${n} removed` };
      });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
  if (!i.certPem) return [{ store: os, ok: false, detail: 'no certificate on record' }];
  if (os === 'darwin') { const r = run('security', ['delete-identity', '-Z', sha1Hex(i.certPem), join(t.home, 'Library', 'Keychains', 'login.keychain-db')]); return [{ store: 'login keychain', ok: r.status === 0 }]; }
  if (os === 'win32') { const r = run('certutil', ['-user', '-delstore', 'My', serialHex(i.certPem)]); return [{ store: 'Windows user store', ok: r.status === 0 }]; }
  return [];
}
