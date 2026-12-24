import { ownSid, storeAsPerson } from './windowsPerson.ts';
import { createCipheriv, createHash, createHmac, createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { systemTool, toolEnv } from './collectors.ts';
import { chownSync, closeSync, constants as fsc, existsSync, fchownSync, mkdtempSync, openSync, readdirSync, rmSync, writeSync, lstatSync } from 'node:fs';
import { homedir, platform as osPlatform, tmpdir, userInfo } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * Put the device certificate into the browsers' certificate store, so that a browser on this computer
 * can prove which device it is on (mTLS at the ingress) and a stolen session cookie is useless elsewhere.
 *
 *  - Linux: the NSS databases of Chrome/Chromium (~/.pki/nssdb or ~/.local/share/pki/nssdb) and of every Firefox profile, with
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
    // eslint-disable-next-line sonarjs/encryption-secure-mode, sonarjs/no-weak-cipher -- legacy PKCS#12 (3DES) only for the macOS keychain import, which rejects modern PKCS#12 (owner decision 2026-12-06)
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
export interface BrowserCertInput { keyPem: string; certPem: string; deviceId: string; previousCertPem?: string; uid?: number; /** Windows: the person whose store it is (see windowsPerson.ts), and the private folder of this agent. */ sid?: string; stateDir?: string }
export interface StoreResult { store: string; ok: boolean; detail?: string; /** Worth trying again: nothing is wrong with the certificate or this computer. */ later?: boolean }
export type Runner = (cmd: string, args: string[]) => { status: number | null; stdout: string; stderr: string; error?: Error };

export const friendlyName = (deviceId: string) => `Do Not Believe device ${deviceId}`;
/** The certificate's fingerprint as `security delete-identity -Z` on macOS wants it: a name for it, not a protection. */
const fingerprint = (pem: string) => new X509Certificate(pem).fingerprint.replaceAll(':', '');
const serialHex = (pem: string) => new X509Certificate(pem).serialNumber;

interface Account { name?: string; gid?: number; home?: string }
/** "alice:x:1000:1000:Alice:/home/alice:/bin/bash" */
const linuxAccount = (out: string): Account => { const [name, , , gid, , home] = out.split('\n')[0]!.split(':'); return { name, gid: gid ? Number(gid) : undefined, home }; };
/** "name: alice\nuid: 501\ngid: 20\ndir: /Users/alice\n…" */
const macAccount = (out: string): Account => { const v = (k: string) => out.split('\n').find((l) => l.startsWith(`${k}: `))?.slice(k.length + 2).trim(); const gid = v('gid'); return { name: v('name'), gid: gid ? Number(gid) : undefined, home: v('dir') }; };
interface Target { home: string; uid?: number; gid?: number; asUser?: string }

/** Whose browser store: the current user, or (as root) the user who enrolled the device. */
export function resolveTarget(who: number | undefined, run: Runner, os: string = osPlatform()): Target | string {
  const root = process.getuid?.() === 0;
  if (!root) return { home: homedir() };
  // Looked up by number: whatever was saved or passed in, it can't be an option or a path to the commands below.
  const uid = Number(who);
  if (!Number.isInteger(uid) || uid <= 0) return 'running as root without a known user: run `dnb-agent browser-cert` as the person who uses this computer';
  const account = os === 'darwin' ? macAccount(run('dscacheutil', ['-q', 'user', '-a', 'uid', String(uid)]).stdout) : linuxAccount(run('getent', ['passwd', String(uid)]).stdout);
  if (!account.name) return `no such user: ${uid}`;
  if (!/^[a-z_][a-z0-9_.-]{0,63}\$?$/i.test(account.name)) return `refusing an unexpected user name: ${account.name}`;
  if (!account.home?.startsWith('/') || !Number.isInteger(account.gid)) return `cannot find the home folder of ${account.name}`;
  return { home: account.home, uid, gid: account.gid, asUser: account.name };
}

export const defaultRunner: Runner = (cmd, args) => {
  const r = spawnSync(systemTool(cmd), args, { env: toolEnv(), encoding: 'utf8', timeout: 60_000, stdio: ['ignore', 'pipe', 'pipe'], shell: false });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', error: r.error };
};

/** Run a command as the target user (when we are root) with that user's HOME. */
function asTarget(run: Runner, t: Target, os: string): Runner {
  if (!t.asUser) return run;
  if (os === 'darwin') return (cmd, args) => run('launchctl', ['asuser', String(t.uid), systemTool('sudo', 'darwin'), '-u', t.asUser!, '-H', '--', systemTool(cmd, 'darwin'), ...args]);
  return (cmd, args) => run('runuser', ['-u', t.asUser!, '--', 'env', `HOME=${t.home}`, cmd, ...args]);
}

const MAX_PROFILES = 20;
/** Linux NSS databases: Chrome/Chromium (created if missing) and every Firefox profile. */
export function nssDatabases(home: string): string[] {
  const dbs = new Set<string>();
  // Chromium up to 145 uses ~/.pki/nssdb; later ones too if it is there, else ~/.local/share/pki/nssdb. Made only where the
  // browser would make it: a new ~/.pki/nssdb would hide the certificates a person has in the other one.
  const chrome = join(home, '.pki', 'nssdb'); const newer = join(home, '.local', 'share', 'pki', 'nssdb');
  const hasChromium = ['google-chrome', 'chromium', 'microsoft-edge', 'BraveSoftware'].some((d) => existsSync(join(home, '.config', d)));
  if (existsSync(chrome)) dbs.add(chrome);
  if (existsSync(newer) || (hasChromium && !existsSync(chrome))) dbs.add(newer);
  const snapChromium = join(home, 'snap', 'chromium', 'current', '.pki', 'nssdb');
  if (existsSync(snapChromium)) dbs.add(snapChromium);
  for (const root of [join(home, '.mozilla', 'firefox'), join(home, '.config', 'mozilla', 'firefox'), join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox'), join(home, '.var', 'app', 'org.mozilla.firefox', '.mozilla', 'firefox')]) {
    let entries: string[] = [];
    try { entries = readdirSync(root); } catch { continue; }
    // Real databases only, and not without end: each one costs several commands, and a planted pipe would block them.
    for (const p of entries) if (dbs.size < MAX_PROFILES && lstatSync(join(root, p, 'cert9.db'), { throwIfNoEntry: false })?.isFile()) dbs.add(join(root, p));
  }
  return [...dbs];
}

/** How to start this program again: the built one is a single file; from a checkout it is Node with the script. */
const thisProgram = () => (/node(\.exe)?$/i.test(process.execPath) ? [process.execPath, resolve(process.argv[1] ?? '')] : [process.execPath]);
/** Windows: undefined = our own store; an identifier = that person's, through them; a result = nobody to do it for. */
function windowsStore(i: { sid?: string; stateDir?: string }, run: Runner): string | StoreResult | undefined {
  const me = (() => { try { return userInfo().username; } catch { return ''; } })(); const service = /^SYSTEM$/i.test(me) || me.endsWith('$');
  if (i.sid && i.stateDir && (service || ownSid(run) !== i.sid)) return i.sid;
  return service ? { store: 'Windows user store', ok: false, detail: 'it is not known whose browsers need it: as administrator, run `dnb-agent browser-cert --person <their Windows account>` once' } : undefined;
}

export function installBrowserCert(i: BrowserCertInput, o: { run?: Runner; os?: string } = {}): StoreResult[] {
  const run0 = o.run ?? defaultRunner; const os = o.os ?? osPlatform();
  const t = resolveTarget(i.uid, run0, os);
  if (typeof t === 'string') return [{ store: 'browser certificate store', ok: false, later: t.startsWith('cannot find') || t.startsWith('no such user'), detail: t }];
  const other = os === 'win32' ? windowsStore(i, run0) : undefined;
  if (typeof other === 'string') {
    const password = randomBytes(24).toString('base64url');
    return [storeAsPerson({ drop: [i.previousCertPem, i.certPem].flatMap((pem) => (pem ? [serialHex(pem)] : [])), password, p12: buildPkcs12({ keyPem: i.keyPem, certPem: i.certPem, password, friendlyName: friendlyName(i.deviceId) }) },
      { sid: other, dir: i.stateDir!, run: run0, program: thisProgram() })];
  }
  if (other) return [other];
  const run = asTarget(run0, t, os);
  const dir = mkdtempSync(join(tmpdir(), 'dnb-bc-'));
  try {
    const password = randomBytes(24).toString('base64url');
    const p12 = join(dir, 'device.p12');
    // Every file is written while the folder still belongs to us alone (mkdtemp: 0700), so nobody can plant a
    // link in it; only then is the folder handed to the user whose store we fill (root acting for them).
    privateFile(p12, buildPkcs12({ keyPem: i.keyPem, certPem: i.certPem, password, friendlyName: friendlyName(i.deviceId), legacy: os === 'darwin' }), t);
    const pwFile = join(dir, 'pw'); const emptyFile = join(dir, 'empty');
    privateFile(pwFile, password, t); privateFile(emptyFile, '', t);
    handOver(dir, t);
    if (os === 'linux') return installNss(i, t, run, p12, pwFile, emptyFile);
    if (os === 'darwin') return installMac(i, t, run, p12, password);
    if (os === 'win32') return installWindows(i, run, p12, password);
    return [{ store: os, ok: false, detail: 'not supported on this operating system' }];
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** Create a new 0600 file (never following or reusing anything at that path) and give it to the target user. */
function privateFile(f: string, data: string | Buffer, t: Target) {
  const fd = openSync(f, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
  try { writeSync(fd, typeof data === 'string' ? Buffer.from(data) : data); if (t.uid !== undefined) fchownSync(fd, t.uid, t.gid ?? -1); }
  finally { closeSync(fd); }
}
/** Last step: the folder itself (the commands run as that user and must read the files). */
function handOver(dir: string, t: Target) { if (t.uid !== undefined) chownSync(dir, t.uid, t.gid ?? -1); }

function installNss(i: BrowserCertInput, t: Target, run: Runner, p12: string, pwFile: string, emptyFile: string): StoreResult[] {
  // As root the command is started through runuser, which says 127 for "not found".
  const there = run('pk12util', ['-h']);
  if (there.error || there.status === 127) return [{ store: 'NSS (Chrome, Firefox)', ok: false, later: true, detail: 'pk12util not found: install libnss3-tools (Debian, Ubuntu) or nss-tools (Fedora, RHEL)' }];
  const dbs = nssDatabases(t.home);
  if (!dbs.length) return [{ store: 'NSS (Chrome, Firefox)', ok: false, later: true, detail: 'no Chrome, Chromium or Firefox profile found for this user' }];
  const nick = friendlyName(i.deviceId);
  return dbs.map((db) => {
    const d = `sql:${db}`;
    if (!existsSync(join(db, 'cert9.db'))) {
      const made = run('mkdir', ['-p', db]); const init = made.status === 0 ? run('certutil', ['-N', '-d', d, '--empty-password']) : made;
      if (init.status !== 0) return { store: db, ok: false, later: true, detail: `cannot create the NSS database: ${init.stderr.trim()}` };
    }
    // Replace, never accumulate: drop earlier certificates (and keys) of this device first.
    for (let n = 0; n < 10 && run('certutil', ['-F', '-d', d, '-n', nick, '-f', emptyFile]).status === 0; n++) { /* deleted one */ }
    const r = run('pk12util', ['-i', p12, '-d', d, '-w', pwFile, '-k', emptyFile]);
    return r.status === 0 ? { store: db, ok: true } : { store: db, ok: false, later: true, detail: (r.stderr || r.stdout).trim().split('\n').pop() };
  });
}

function installMac(i: BrowserCertInput, t: Target, run: Runner, p12: string, password: string): StoreResult[] {
  const keychain = join(t.home, 'Library', 'Keychains', 'login.keychain-db');
  // Replace, never fail on a duplicate: drop the previous AND the current certificate's identity first
  // (running `dnb-agent browser-cert` again must work).
  for (const pem of [i.previousCertPem, i.certPem]) if (pem) run('security', ['delete-identity', '-Z', fingerprint(pem), keychain]);
  // Apps allowed to use the key without asking each time.
  const apps = ['/Applications/Google Chrome.app', '/Applications/Microsoft Edge.app', '/Applications/Safari.app', '/Applications/Firefox.app'].filter((a) => existsSync(a));
  const r = run('security', ['import', p12, '-k', keychain, '-f', 'pkcs12', '-P', password, ...apps.flatMap((a) => ['-T', a])]);
  return [r.status === 0 ? { store: keychain, ok: true } : { store: keychain, ok: false, later: true, detail: (r.stderr || r.stdout).trim() }];
}

function installWindows(i: BrowserCertInput, run: Runner, p12: string, password: string): StoreResult[] {
  for (const pem of [i.previousCertPem, i.certPem]) if (pem) run('certutil', ['-user', '-delstore', 'My', serialHex(pem)]);
  const r = run('certutil', ['-f', '-user', '-p', password, '-importPFX', 'My', p12, 'NoExport,NoRoot']);
  return [r.status === 0 ? { store: 'Windows user store (Cert:\\CurrentUser\\My)', ok: true } : { store: 'Windows user store', ok: false, detail: (r.stderr || r.stdout).trim() }];
}

/** Take this device's certificates out of the browser stores (device removed, or the user opted out). */
export function removeBrowserCert(i: { deviceId: string; certPem?: string; uid?: number; sid?: string; stateDir?: string }, o: { run?: Runner; os?: string } = {}): StoreResult[] {
  const run0 = o.run ?? defaultRunner; const os = o.os ?? osPlatform();
  const t = resolveTarget(i.uid, run0, os);
  if (typeof t === 'string') return [{ store: 'browser certificate store', ok: false, detail: t }];
  const run = asTarget(run0, t, os);
  if (os === 'linux') {
    const dir = mkdtempSync(join(tmpdir(), 'dnb-bc-'));
    try {
      const empty = join(dir, 'empty'); privateFile(empty, '', t); handOver(dir, t);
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
  if (os === 'darwin') { const r = run('security', ['delete-identity', '-Z', fingerprint(i.certPem), join(t.home, 'Library', 'Keychains', 'login.keychain-db')]); return [{ store: 'login keychain', ok: r.status === 0 }]; }
  if (os === 'win32') {
    const other = windowsStore(i, run0);
    if (typeof other === 'string') return [storeAsPerson({ drop: [serialHex(i.certPem)] }, { sid: other, dir: i.stateDir!, run: run0, program: thisProgram() })];
    if (other) return [other];
    const r = run('certutil', ['-user', '-delstore', 'My', serialHex(i.certPem)]); return [{ store: 'Windows user store', ok: r.status === 0 }];
  }
  return [];
}
