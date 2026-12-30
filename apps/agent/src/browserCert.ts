import {
  dropMine,
  makeKeyAsPerson,
  makeMyKey,
  newKeyName,
  ownSid,
  storeAsPerson,
  storeMyCert,
} from './windowsPerson.ts';
import { X509Certificate } from 'node:crypto';
import { spawnSync, type SpawnSyncOptionsWithStringEncoding } from 'node:child_process';
import { systemTool, toolEnv } from './collectors.ts';
import { dropMacKey, makeMacKey } from './macKeychain.ts';
import { CHIP_STORE, dropChipKey, installChip, makeChipKey, removeChip } from './nssTpm.ts';
import { dropNssKey, installNss, makeNssKey, noNssTools, removeNss } from './nssStore.ts';
import {
  chownSync,
  closeSync,
  constants as fsc,
  existsSync,
  fchownSync,
  mkdtempSync,
  openSync,
  readdirSync,
  rmSync,
  writeSync,
  lstatSync,
} from 'node:fs';
import { homedir, platform as osPlatform, tmpdir, userInfo } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * Put a certificate into the browsers' certificate store, so that a browser on this computer can prove which device it is on (mTLS at
 * the ingress) and a stolen session cookie is useless elsewhere. It has a key of its own: the one the agent signs its calls with never
 * goes near a browser.
 *
 *  - Linux: a key made in each of the NSS databases of Chrome/Chromium (~/.pki/nssdb or ~/.local/share/pki/nssdb) and of every Firefox profile, with
 *    certutil (package libnss3-tools or nss-tools).
 *  - macOS: the user's login keychain (Safari, Chrome, Edge; Firefox reads it too). The keychain makes the key, not exportable: no file.
 *  - Windows: the user's personal store (Edge, Chrome; Firefox reads it too). Windows makes the key there, not exportable: no file.
 *
 * The browser store belongs to a person, not to the service account: run as root/SYSTEM, the agent acts
 * as the user who enrolled the device (Linux, macOS), or asks that user to run `dnb-agent browser-cert`.
 * Nowhere is the key ever in a file of ours, or in the agent: each store makes its own.
 */

// ---- Installing ----------------------------------------------------------------------------------
export interface BrowserCertInput {
  /** The key that the store made for this certificate (makeBrowserKey). */ keyName: string;
  /** Linux: which database (browserStores). */ store?: string;
  certPem: string;
  deviceId: string;
  previousCertPem?: string;
  uid?: number;
  /** Windows: the person whose store it is (see windowsPerson.ts), and the private folder of this agent. */ sid?: string;
  stateDir?: string;
}
export interface StoreResult {
  store: string;
  ok: boolean;
  detail?: string;
  /** Worth trying again: nothing is wrong with the certificate or this computer. */ later?: boolean;
}
export type Runner = (
  cmd: string,
  args: string[],
  /** What the command reads. */
  input?: string | Buffer,
) => { status: number | null; stdout: string; stderr: string; error?: Error };

export const friendlyName = (deviceId: string) => `Do Not Believe device ${deviceId}`;
/** The certificate's fingerprint as `security delete-identity -Z` on macOS wants it: a name for it, not a protection. */
const fingerprint = (pem: string) => new X509Certificate(pem).fingerprint.replaceAll(':', '');
const serialHex = (pem: string) => new X509Certificate(pem).serialNumber;

interface Account {
  name?: string;
  gid?: number;
  home?: string;
}
/** "alice:x:1000:1000:Alice:/home/alice:/bin/bash" */
const linuxAccount = (out: string): Account => {
  const [name, , , gid, , home] = out.split('\n')[0]!.split(':');
  return { name, gid: gid ? Number(gid) : undefined, home };
};
/** "name: alice\nuid: 501\ngid: 20\ndir: /Users/alice\n…" */
const macAccount = (out: string): Account => {
  const v = (k: string) =>
    out
      .split('\n')
      .find((l) => l.startsWith(`${k}: `))
      ?.slice(k.length + 2)
      .trim();
  const gid = v('gid');
  return { name: v('name'), gid: gid ? Number(gid) : undefined, home: v('dir') };
};
interface Target {
  home: string;
  uid?: number;
  gid?: number;
  asUser?: string;
}

/** Whose browser store: the current user, or (as root) the user who enrolled the device. */
export function resolveTarget(who: number | undefined, run: Runner, os: string = osPlatform()): Target | string {
  const root = process.getuid?.() === 0;
  if (!root) return { home: homedir() };
  // Looked up by number: whatever was saved or passed in, it can't be an option or a path to the commands below.
  const uid = Number(who);
  if (!Number.isInteger(uid) || uid <= 0)
    return 'running as root without a known user: run `dnb-agent browser-cert --person <account>` for whoever uses this computer';
  const account =
    os === 'darwin'
      ? macAccount(run('dscacheutil', ['-q', 'user', '-a', 'uid', String(uid)]).stdout)
      : linuxAccount(run('getent', ['passwd', String(uid)]).stdout);
  if (!account.name) return `no such user: ${uid}`;
  // "@": people of a company directory (anna@corp.example), as `--person` takes them.
  if (!/^[a-z_][a-z0-9_.@-]{0,63}\$?$/i.test(account.name)) return `refusing an unexpected user name: ${account.name}`;
  if (!account.home?.startsWith('/') || !Number.isInteger(account.gid))
    return `cannot find the home folder of ${account.name}`;
  return { home: account.home, uid, gid: account.gid, asUser: account.name };
}

export const defaultRunner: Runner = (cmd, args, input) => {
  const r = spawnSync(systemTool(cmd), args, {
    env: toolEnv(),
    encoding: 'utf8',
    timeout: 60_000,
    stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    ...(input === undefined ? {} : { input }),
    shell: false,
    // A session of its own when it acts as somebody else: no program of theirs may type into an administrator's terminal.
    ...(cmd === 'runuser' ? { detached: true } : {}),
  } as SpawnSyncOptionsWithStringEncoding);
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', error: r.error };
};

/** Run a command as the target user (when we are root) with that user's HOME. */
function asTarget(run: Runner, t: Target, os: string): Runner {
  if (!t.asUser) return run;
  if (os === 'darwin')
    return (cmd, args, input) =>
      run(
        'launchctl',
        [
          'asuser',
          String(t.uid),
          systemTool('sudo', 'darwin'),
          '-u',
          t.asUser!,
          '-H',
          '--',
          systemTool(cmd, 'darwin'),
          ...args,
        ],
        input,
      );
  return (cmd, args, input) => run('runuser', ['-u', t.asUser!, '--', 'env', `HOME=${t.home}`, cmd, ...args], input);
}

/** Beside the profiles lie files such as profiles.ini: asking for something "inside" one of them is an error, not "missing". */
const isFile = (path: string) => {
  try {
    return lstatSync(path).isFile();
  } catch {
    return false;
  }
};
const MAX_PROFILES = 20;
/** Linux NSS databases: Chrome/Chromium (created if missing) and every Firefox profile. */
export function nssDatabases(home: string): string[] {
  const dbs = new Set<string>();
  // Chromium up to 145 uses ~/.pki/nssdb; later ones too if it is there, else ~/.local/share/pki/nssdb. Made only where the
  // browser would make it: a new ~/.pki/nssdb would hide the certificates a person has in the other one.
  const chrome = join(home, '.pki', 'nssdb');
  const newer = join(home, '.local', 'share', 'pki', 'nssdb');
  const hasChromium = ['google-chrome', 'chromium', 'microsoft-edge', 'BraveSoftware'].some((d) =>
    existsSync(join(home, '.config', d)),
  );
  if (existsSync(chrome)) dbs.add(chrome);
  if (existsSync(newer) || (hasChromium && !existsSync(chrome))) dbs.add(newer);
  const snapChromium = join(home, 'snap', 'chromium', 'current', '.pki', 'nssdb');
  if (existsSync(snapChromium)) dbs.add(snapChromium);
  for (const root of [
    join(home, '.mozilla', 'firefox'),
    join(home, '.config', 'mozilla', 'firefox'),
    join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox'),
    join(home, '.var', 'app', 'org.mozilla.firefox', '.mozilla', 'firefox'),
  ]) {
    let entries: string[] = [];
    try {
      entries = readdirSync(root);
    } catch {
      continue;
    }
    // Real databases only, and not without end: each one costs several commands, and a planted pipe would block them.
    for (const p of entries) if (dbs.size < MAX_PROFILES && isFile(join(root, p, 'cert9.db'))) dbs.add(join(root, p));
  }
  return [...dbs];
}

/** How to start this program again: the built one is a single file; from a checkout it is Node with the script. */
const thisProgram = () =>
  /node(\.exe)?$/i.test(process.execPath) ? [process.execPath, resolve(process.argv[1] ?? '')] : [process.execPath];
/** Windows: undefined = our own store; an identifier = that person's, through them; a result = nobody to do it for. */
function windowsStore(i: { sid?: string; stateDir?: string }, run: Runner): string | StoreResult | undefined {
  const me = (() => {
    try {
      return userInfo().username;
    } catch {
      return '';
    }
  })();
  const service = /^SYSTEM$/i.test(me) || me.endsWith('$');
  if (i.sid && i.stateDir && (service || ownSid(run) !== i.sid)) return i.sid;
  return service
    ? {
        store: 'Windows user store',
        ok: false,
        detail:
          'it is not known whose browsers need it: as administrator, run `dnb-agent browser-cert --person <their Windows account>` once',
      }
    : undefined;
}

const keychainOf = (home: string) => join(home, 'Library', 'Keychains', 'login.keychain-db');
/** Apps allowed to use the key without asking each time, beside macOS' script language (macKeychain.ts). For any other program the keychain asks the person. */
const macBrowsers = () =>
  ['Google Chrome', 'Microsoft Edge', 'Safari', 'Firefox']
    .map((a) => `/Applications/${a}.app`)
    .filter((a) => existsSync(a));
/** `keychain`: another one than the person's (tests). */
interface StoreOptions {
  run?: Runner;
  os?: string;
  keychain?: string;
  /** Where the library for the chip may be (tests). */ library?: string[];
}

/** Linux: every browser database of the person, each with a key and a certificate of its own. undefined elsewhere: there is one store. */
export function browserStores(
  i: { uid?: number; tpm?: boolean },
  o: StoreOptions = {},
): string[] | StoreResult | undefined {
  const run = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  if (os !== 'linux') return undefined;
  const t = resolveTarget(i.uid, run, os);
  if (typeof t === 'string') return noTarget(t);
  const missing = noNssTools(asTarget(run, t, os));
  if (missing) return missing;
  const dbs = nssDatabases(t.home);
  const detail = 'no Chrome, Chromium or Firefox profile found for this user';
  if (dbs.length && i.tpm) return [CHIP_STORE];
  return dbs.length ? dbs : { store: 'NSS (Chrome, Firefox)', ok: false, later: true, detail };
}

/** The store makes the key itself, and answers with a request for its certificate. */
export function makeBrowserKey(
  i: {
    uid?: number;
    sid?: string;
    stateDir?: string;
    /** In the security chip. */ tpm?: boolean;
    /** One of browserStores. */ store?: string;
    deviceId?: string;
  },
  o: StoreOptions = {},
): { csr: string; keyName: string } | StoreResult {
  const run = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  if (os === 'darwin') {
    const t = resolveTarget(i.uid, run, os);
    if (typeof t === 'string') return noTarget(t);
    const keychain = o.keychain ?? keychainOf(t.home);
    const made = makeMacKey(asTarget(run, t, os), keychain, macBrowsers());
    // Locked, or nobody signed in: the next try may work.
    return 'problem' in made ? { store: keychain, ok: false, later: true, detail: made.problem } : made;
  }
  if (os === 'linux' && i.store) {
    const t = resolveTarget(i.uid, run, os);
    if (typeof t === 'string') return noTarget(t);
    const as = asTarget(run, t, os);
    return i.store === CHIP_STORE
      ? makeChipKey(as, nssDatabases(t.home), friendlyName(i.deviceId ?? ''), o.library)
      : makeNssKey(as, i.store);
  }
  if (os !== 'win32') return { store: os, ok: false, detail: 'not supported on this operating system' };
  const other = windowsStore(i, run);
  if (typeof other === 'string')
    return makeKeyAsPerson({ sid: other, dir: i.stateDir!, run, program: thisProgram() }, i.tpm);
  if (other) return other;
  const keyName = newKeyName(i.tpm);
  const made = makeMyKey(keyName, run);
  return 'problem' in made
    ? { store: 'Windows user store', ok: false, detail: made.problem }
    : { csr: `-----BEGIN CERTIFICATE REQUEST-----\n${made.csr}\n-----END CERTIFICATE REQUEST-----\n`, keyName };
}

/** A key that got no certificate. (Windows: it stays in the person's store, where it is no use to anybody.) */
export function dropBrowserKey(i: { keyName: string; uid?: number; store?: string }, o: StoreOptions = {}): void {
  const run = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  if (os !== 'darwin' && os !== 'linux') return;
  const t = resolveTarget(i.uid, run, os);
  if (typeof t === 'string') return;
  if (os === 'darwin') dropMacKey(asTarget(run, t, os), o.keychain ?? keychainOf(t.home), i.keyName);
  else if (i.store === CHIP_STORE) dropChipKey(asTarget(run, t, os), i.keyName);
  else if (i.store) dropNssKey(asTarget(run, t, os), i.store, i.keyName);
}
const noTarget = (why: string): StoreResult => ({
  store: 'browser certificate store',
  ok: false,
  later: why.startsWith('cannot find') || why.startsWith('no such user'),
  detail: why,
});

export function installBrowserCert(i: BrowserCertInput, o: StoreOptions = {}): StoreResult[] {
  const run0 = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  const t = resolveTarget(i.uid, run0, os);
  if (typeof t === 'string') return [noTarget(t)];
  const other = os === 'win32' ? windowsStore(i, run0) : undefined;
  if (os === 'win32') {
    if (other && typeof other !== 'string') return [other];
    const cert = new X509Certificate(i.certPem).raw.toString('base64');
    const label = friendlyName(i.deviceId);
    const drop = i.previousCertPem && i.previousCertPem !== i.certPem ? [serialHex(i.previousCertPem)] : [];
    if (!i.keyName)
      return [{ store: 'Windows user store', ok: false, detail: 'there is no key in it for this certificate' }];
    if (other)
      return [
        storeAsPerson(
          { key: i.keyName, cert, label, drop },
          { sid: other, dir: i.stateDir!, run: run0, program: thisProgram() },
        ),
      ];
    const problem = storeMyCert(i.keyName, cert, label, run0);
    if (problem) return [{ store: 'Windows user store', ok: false, detail: problem }];
    for (const serial of drop) dropMine(serial, run0);
    return [{ store: 'Windows user store (Cert:\\CurrentUser\\My)', ok: true }];
  }
  if (os === 'darwin') return installMac(i, t, asTarget(run0, t, os), o.keychain ?? keychainOf(t.home));
  if (os === 'linux' && i.store) {
    const run = asTarget(run0, t, os);
    const mine = { ...i, nick: friendlyName(i.deviceId) };
    const dbs = nssDatabases(t.home);
    if (i.store === CHIP_STORE) return installChip(run, dbs, mine, o.library);
    const r = installNss(run, i.store, mine);
    // Back from the chip: browsers would otherwise have two to choose from.
    if (r.ok) removeChip(run, t.home, dbs, mine.nick);
    return [r];
  }
  return [{ store: os, ok: false, detail: 'not supported on this operating system' }];
}

/** What a transfer still at work may have there. */
const HALF_DONE_MS = 10 * 60_000;
/**
 * macOS: a crash or power cut in the middle of a transfer leaves the certificate in the temporary folder. (Windows: forgetHalfDone.)
 * A folder that a person already owns is removed by that person, not by root: they could put a link in the way at any moment. One that
 * is still root's own is closed to everybody else.
 */
export function forgetOldTransfers(o: { run?: Runner; os?: string; dirs?: string[]; now?: number } = {}): void {
  const run = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  const me = process.getuid?.();
  for (const dir of new Set(o.dirs ?? [tmpdir(), '/tmp'])) {
    let names: string[] = [];
    try {
      names = readdirSync(dir).filter((x) => /^dnb-bc-[A-Za-z0-9]{6,10}$/.test(x));
    } catch {
      /* no such folder */
    }
    const people = new Set<number>();
    for (const x of names.slice(0, 100)) {
      const path = join(dir, x);
      try {
        const s = lstatSync(path);
        if (!s.isDirectory() || (o.now ?? Date.now()) - s.mtimeMs < HALF_DONE_MS) continue;
        if (s.uid === me) rmSync(path, { recursive: true, force: true });
        else if (me === 0) people.add(s.uid);
      } catch {
        /* gone meanwhile */
      }
    }
    // They look for their own themselves: no name or path that was found here gets into a command of ours. -H: /tmp is a link on macOS,
    // and `find` doesn't go into one otherwise.
    for (const uid of people) {
      const t = resolveTarget(uid, run, os);
      if (typeof t === 'string') continue;
      const mine = ['-maxdepth', '1', '-type', 'd', '-user', String(uid), '-mmin', `+${HALF_DONE_MS / 60_000}`];
      const named = ['(', '-name', 'dnb-bc-??????', '-o', '-name', 'dnb-bc-??????????', ')'];
      asTarget(run, t, os)('find', ['-H', dir, ...mine, ...named, '-exec', 'rm', '-rf', '--', '{}', '+']);
    }
  }
}

/** Create a new 0600 file (never following or reusing anything at that path) and give it to the target user. */
function privateFile(f: string, data: string | Buffer, t: Target) {
  const fd = openSync(f, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeSync(fd, typeof data === 'string' ? Buffer.from(data) : data);
    if (t.uid !== undefined) fchownSync(fd, t.uid, t.gid ?? -1);
  } finally {
    closeSync(fd);
  }
}
/** Last step: the folder itself (the commands run as that user and must read the files). */
function handOver(dir: string, t: Target) {
  if (t.uid !== undefined) chownSync(dir, t.uid, t.gid ?? -1);
}

/** Only the certificate goes in, as a file with nothing secret in it: the keychain has the key (macKeychain.ts) and pairs the two. */
function installMac(i: BrowserCertInput, t: Target, run: Runner, keychain: string): StoreResult[] {
  if (!i.keyName) return [{ store: keychain, ok: false, detail: 'there is no key in it for this certificate' }];
  const isIn = () => {
    const r = run('security', ['find-identity', keychain]);
    return r.status === 0 && r.stdout.toUpperCase().includes(fingerprint(i.certPem));
  };
  let said = '';
  // Already there: `dnb-agent browser-cert` run again after a try that was cut off.
  if (!isIn()) {
    const dir = mkdtempSync(join(tmpdir(), 'dnb-bc-'));
    try {
      const file = join(dir, 'device.pem');
      privateFile(file, i.certPem, t);
      handOver(dir, t);
      const r = run('security', ['add-certificates', '-k', keychain, file]);
      said = (r.stderr || r.stdout).trim();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    // Whatever it answers: in is what the keychain then has together with its key.
    if (!isIn()) {
      dropMacKey(run, keychain, i.keyName);
      run('security', ['delete-certificate', '-Z', fingerprint(i.certPem), keychain]);
      const detail = said || 'the keychain does not have it, or not with its key, afterwards';
      return [{ store: keychain, ok: false, later: true, detail }];
    }
  }
  // The previous one only when the new one is in: a browser must not end up with neither.
  if (i.previousCertPem && i.previousCertPem !== i.certPem)
    run('security', ['delete-identity', '-Z', fingerprint(i.previousCertPem), keychain]);
  return [{ store: keychain, ok: true }];
}

/** Take this device's certificates out of the browser stores (device removed, or the user opted out). */
export function removeBrowserCert(
  i: { deviceId: string; certPem?: string; uid?: number; sid?: string; stateDir?: string },
  o: StoreOptions = {},
): StoreResult[] {
  const run0 = o.run ?? defaultRunner;
  const os = o.os ?? osPlatform();
  const t = resolveTarget(i.uid, run0, os);
  if (typeof t === 'string') return [{ store: 'browser certificate store', ok: false, detail: t }];
  const run = asTarget(run0, t, os);
  if (os === 'linux') {
    const dbs = nssDatabases(t.home).filter((db) => existsSync(join(db, 'cert9.db')));
    const chip = removeChip(run, t.home, dbs, friendlyName(i.deviceId));
    return [...(chip ? [chip] : []), ...dbs.map((db) => removeNss(run, db, friendlyName(i.deviceId)))];
  }
  if (!i.certPem) return [{ store: os, ok: true, detail: 'none was put in' }];
  if (os === 'darwin') {
    const keychain = o.keychain ?? keychainOf(t.home);
    const r = run('security', ['delete-identity', '-Z', fingerprint(i.certPem), keychain]);
    // What counts is whether it is there afterwards: there may have been none.
    if (r.status === 0) return [{ store: 'login keychain', ok: true }];
    const left = run('security', ['find-certificate', '-a', '-Z', keychain]);
    return [{ store: 'login keychain', ok: left.status === 0 && !left.stdout.includes(fingerprint(i.certPem)) }];
  }
  if (os === 'win32') {
    const other = windowsStore(i, run0);
    if (typeof other === 'string')
      return [
        storeAsPerson(
          { drop: [serialHex(i.certPem)] },
          { sid: other, dir: i.stateDir!, run: run0, program: thisProgram() },
        ),
      ];
    if (other) return [other];
    const r = dropMine(serialHex(i.certPem), run);
    if (r.status === 0) return [{ store: 'Windows user store', ok: true }];
    const left = run('certutil', ['-user', '-store', 'My']);
    return [
      {
        store: 'Windows user store',
        ok: left.status === 0 && !left.stdout.toLowerCase().includes(serialHex(i.certPem).toLowerCase()),
      },
    ];
  }
  return [];
}
