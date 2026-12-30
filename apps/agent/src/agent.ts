import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, webcrypto, X509Certificate } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  fsyncSync,
  constants as fsc,
  existsSync,
  mkdirSync,
  openSync,
  lstatSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { basename, dirname, join, resolve } from 'node:path';
import { homedir, platform } from 'node:os';
import * as x509 from '@peculiar/x509';
import { collectFacts, toolEnv, type Facts } from './collectors.ts';
import type { Baseline, HashCache, StartupRecord } from './detect.ts';
import { HEALTH_CHECKS, type HealthRules, type SoftwareRules } from './health.ts';
import type { BrowserCertInput, StoreResult } from './browserCert.ts';
import { fileKeyStore, type KeyStore } from './keyStore.ts';
import { tpmKeyStore, tpmProblem } from './tpmKeyStore.ts';

export const AGENT_VERSION = '0.1.0';
/** How long a started enrollment waits for its code (the portal's codes last 10 minutes). */
export const ENROLL_WINDOW_MS = 15 * 60_000;
x509.cryptoProvider.set(webcrypto as unknown as Crypto);

/**
 * Reference device agent.
 *
 *  enroll  : one-time code from the portal + facts + a CSR for a key generated HERE (the private key
 *            never leaves the device) → device token + device certificate.
 *  run     : check in every few minutes (posture facts); renew the certificate with a NEW key when a
 *            third of its lifetime remains; stop cleanly if the credential is revoked.
 *  proof   : every call is signed with the certificate's key (DPoP), so a copied token is worth nothing. Against an
 *            https control plane the certificate is also used for mutual TLS, for an ingress that asks for it.
 *  browser : with a browser store (the CLI passes one unless --no-browser-cert), the certificate is also put
 *            into the browsers' certificate store at enrollment and after every renewal (browserCert.ts).
 */
export interface AgentState {
  url: string;
  deviceId: string;
  token: string;
  /** The key store's reference to the private key: the PEM itself for the file store (the name is historical). */
  keyPem: string;
  /** Where the key is, if not in this file. New ones are made there, too. */
  keyStore?: Exclude<KeyStore['kind'], 'file'>;
  certPem?: string;
  certNotAfter?: string;
  enrolledAt: string;
  /** Whose browser store, when the agent runs as root (the user who ran `sudo dnb-agent enroll`). */
  browserUid?: number;
  /** Named with --person (not just whoever ran sudo). */ personSaid?: boolean;
  /** …and on Windows, the identifier (SID) of the person who uses this computer. */
  browserSid?: string;
  /** Their store could not be filled yet (they weren't signed in): the service tries again. */
  browserPending?: { made?: { certPem: string; keyName: string }; /** Linux: which of them. */ stores?: string[] };
  /** The certificate that the browsers have (Linux: the first of them). */ browserCertPem?: string;
  /** The user opted out of putting the certificate into the browser store. */
  browserCertOff?: boolean;
  /** Windows, Linux: the browsers' key is made in the security chip (`browser-cert --tpm`). */ browserTpm?: boolean;
  /** Deeper checks the organization asks for; nothing else is collected. */
  collect?: string[];
  /** …and the names of software it asks about. */
  software?: SoftwareRules;
  /** …and its list of known-bad files; `version` tells the server which list this agent has. */
  badFiles?: { version: string; sha256: string[] };
  /** …and the startup entries its administrators approved (approvalKey). */
  approvals?: { version: string; keys: string[] };
}
interface CheckinAnswer {
  status: string;
  failed?: string[];
  collect?: string[];
  software?: SoftwareRules;
  badFiles?: { version?: string; sha256?: string[] };
  approvals?: { version?: string; keys?: string[] };
}
interface MadeKey {
  csr: string;
  keyName: string;
}
export interface BrowserStore {
  /** Linux: each browser's own database. undefined: there is one store. */
  stores?: (i: { uid?: number; tpm?: boolean }) => string[] | StoreResult | undefined;
  /** The store makes the key itself: the agent never has it. */
  makeKey: (i: {
    uid?: number;
    sid?: string;
    stateDir?: string;
    tpm?: boolean;
    store?: string;
    deviceId?: string;
  }) => MadeKey | StoreResult | Promise<MadeKey | StoreResult>;
  /** That key got no certificate. */ dropKey?: (i: { keyName: string; uid?: number; store?: string }) => void;
  install: (i: BrowserCertInput) => StoreResult[];
  remove: (i: { deviceId: string; certPem?: string; uid?: number; sid?: string; stateDir?: string }) => StoreResult[];
}
export interface AgentOptions {
  stateDir?: string;
  /** Called at the start of every round of the service. */ beforeRound?: () => void;
  log?: (level: 'info' | 'warn' | 'error', msg: string, extra?: object) => void;
  collect?: (want: readonly string[], rules?: HealthRules) => Promise<Facts>;
  browserStore?: BrowserStore;
  keyStore?: KeyStore;
  /** Where the device's key may be instead of a file, the best first (Windows, macOS). Default: Linux, its TPM. */
  stores?: KeyStore[];
  /** For tests: another TPM, and whether this computer has one. */ tpm?: KeyStore;
  hasTpm?: () => boolean;
  /** For tests: this computer's clock. */ clock?: () => number;
  /** Makes a new state folder private (Windows; for tests). */ secureDir?: (dir: string) => void;
}

/** As root through sudo: the person who ran it (their browsers); otherwise nobody in particular. */
const invokingUid = () => (process.getuid?.() === 0 ? asUid(process.env.SUDO_UID) : undefined);
const asUid = (v: unknown) => {
  const n = Number(v);
  return Number.isInteger(n) && n > 0 ? n : undefined;
};
const storedUid = (s: AgentState) => s.browserUid;
/** `--person`: an identifier on Windows, a user number elsewhere. */
const personOf = (p?: string): { sid?: string; uid?: number } =>
  p === undefined ? {} : /^\d+$/.test(p) ? { uid: asUid(p) } : { sid: p };

/**
 * As root: where the service looks (packaging/), so that `sudo dnb-agent enroll` and the service agree. Otherwise the
 * user's own folder.
 */
export function defaultStateDir(os = platform(), root = process.getuid?.() === 0) {
  if (process.env.DNB_AGENT_STATE_DIR) return process.env.DNB_AGENT_STATE_DIR;
  if (os === 'win32') return join(process.env.ProgramData ?? 'C:\\ProgramData', 'DoNotBelieve', 'agent');
  if (root) return os === 'darwin' ? '/Library/Application Support/dnb-agent' : '/var/lib/dnb-agent';
  if (os === 'darwin') return join(homedir(), 'Library', 'Application Support', 'dnb-agent');
  return join(process.env.XDG_CONFIG_HOME ?? join(homedir(), '.config'), 'dnb-agent');
}

/** Windows refuses it for a moment while another process has the old file open. */
const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const codeOf = (e: unknown) => (e as NodeJS.ErrnoException).code ?? '';
/** Windows says so while another program has the file open, or is just deleting it. */
const busyFile = (e: unknown) => process.platform === 'win32' && /^(EPERM|EACCES|EBUSY)$/.test(codeOf(e));
/** Saving takes milliseconds: a lock older than this is what a crash left behind. */
const LOCK_IS_OLD_MS = 10_000;
const LOCK_WAIT_MS = 15_000;
function replaceFile(from: string, to: string) {
  for (let left = 10; ; left--)
    try {
      renameSync(from, to);
      return;
    } catch (e) {
      if (!busyFile(e) || !left) {
        unlinkSync(from); // the key may be in it
        throw e;
      }
      pause(50);
    }
}

/** Only this account, SYSTEM and administrators may use the folder (run as administrator: not the account itself, or its ordinary
 *  programs, which don't have administrator rights, could read the key of the service); nothing is stored in it if that can't be set. */
export function privateOnWindows(
  dir: string,
  run: (cmd: string, args: string[], env?: Record<string, string>) => string = (cmd, args, env) =>
    execFileSync(cmd, args, { env: { ...toolEnv(), ...env }, encoding: 'utf8', windowsHide: true }),
) {
  const tool = (name: string) => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', name); // not whatever is first in PATH
  try {
    const sid = /"(S-1-[\d-]+)"/.exec(run(tool('whoami.exe'), ['/user', '/fo', 'csv', '/nh']))?.[1];
    if (!sid) throw new Error("this account's identifier is unknown");
    // Asked of .NET, not with Get-Acl: that needs a module, which may not load.
    // Whoever owns a folder can always let themselves in again: only our own, the system's or the administrators'.
    const owner = /S-1-[\d-]+/.exec(
      run(
        tool('WindowsPowerShell\\v1.0\\powershell.exe'),
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          '[System.IO.Directory]::GetAccessControl($env:DNB_FOLDER).GetOwner([System.Security.Principal.SecurityIdentifier]).Value',
        ],
        { DNB_FOLDER: dir }, // beside the script, not in it: no name of a folder can become a command
      ),
    )?.[0];
    if (!owner || ![sid, 'S-1-5-18', 'S-1-5-32-544'].includes(owner))
      throw new Error('the folder belongs to another account; delete it and try again');
    // The "mandatory level" of this program: high (as administrator) or system.
    const elevated = /"S-1-16-(12288|16384)"/.test(run(tool('whoami.exe'), ['/groups', '/fo', 'csv', '/nh']));
    run(tool('icacls.exe'), [
      dir,
      '/inheritance:r',
      '/grant:r',
      ...(elevated ? [] : [`*${sid}:(OI)(CI)F`]),
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
    ]);
  } catch (e) {
    throw new AgentError(
      `Could not make ${dir} private to this account, so no key is stored there: ${(e as Error).message}`,
      0,
    );
  }
}

export class AgentError extends Error {
  readonly status: number;
  readonly reason?: string;
  /** The control plane's error code (absent when the answer came from something else, e.g. a proxy). */
  readonly code?: string;
  constructor(msg: string, status: number, reason?: string, code?: string) {
    super(msg);
    this.status = status;
    this.reason = reason;
    this.code = code;
  }
}

const MAX_ANSWER = 32 * 1024 * 1024; // the list of known-bad files is the largest

/** Throws if this is no certificate. */
const readable = (pem: string) => {
  let size = 0;
  try {
    size = new x509.X509Certificate(pem).rawData.byteLength;
  } catch {
    /* said below, in words */
  }
  if (!size) throw new AgentError("The control plane's answer holds no certificate. Nothing was changed.", 0);
};

/** An ECDSA signature as JWTs want it: the two numbers of the DER form, 32 bytes each, one after the other. */
export function joined(der: Buffer): Buffer {
  const number = (at: number) => {
    const n = der[at + 1]!;
    return { value: der.subarray(at + 2, at + 2 + n), next: at + 2 + n };
  };
  const r = number(2);
  const s = number(r.next);
  return Buffer.concat(
    [r.value, s.value].map((v) => {
      const x = v[0] === 0 ? v.subarray(1) : v;
      return Buffer.concat([Buffer.alloc(32 - x.length), x]);
    }),
  );
}

/** The answers that access depends on, to compare. */
const essence = (f: Pick<Facts, 'osVersion' | 'diskEncrypted' | 'edrRunning' | 'firewallEnabled'>) =>
  JSON.stringify([f.osVersion, f.diskEncrypted, f.edrRunning, f.firewallEnabled]);

export class DeviceAgent {
  /**
   * Never resumes a TLS session: one made before the ingress asked for client certificates would go on without ours, and the
   * control plane would refuse us until a restart.
   */
  private https = new HttpsAgent({ maxCachedSessions: 0 });
  readonly stateDir: string;
  state?: AgentState;
  private log: NonNullable<AgentOptions['log']>;
  private collect: (want: readonly string[], rules?: HealthRules) => Promise<Facts>;
  private timer?: NodeJS.Timeout;
  private revoked = false;
  /** The saved enrollment can't be read any more (a power cut, a full disk): enrolling again replaces it. */
  private damaged?: string;
  /** The credential of the last request: after a refusal, it may no longer be the one on the disk. */
  private lastToken?: string;
  /** How long a check-in waits for the search for known-bad files (a service never does for long: run()). */
  private searchMs?: number;
  private browserStore?: BrowserStore;
  private keys: KeyStore;
  private stores: KeyStore[];
  private hasTpm: () => boolean;
  /** Which store holds this key: seen in the reference itself. */
  private storeOf(ref: string): KeyStore {
    return this.stores.find((k) => k.owns?.(ref)) ?? this.keys;
  }
  /** A key that nobody needs any more. That it couldn't be deleted harms nobody. */
  private drop(ref: string) {
    try {
      this.storeOf(ref).drop?.(ref);
    } catch (e) {
      this.log('warn', 'a key that is no longer used could not be deleted', { error: (e as Error).message });
    }
  }
  /** A new device key. Undecided: in the chip where there is one, else with the system, else in the file. Asked for the chip: there or not at all. */
  private async newDeviceKey(label: string, chip?: boolean) {
    const allowed = this.stores.filter((k) =>
      k.kind === 'windows' ? chip !== true : chip === true || (chip === undefined && this.hasTpm()),
    );
    let problem: string | undefined;
    for (const store of allowed)
      try {
        return { ...(await store.newKey(label)), kind: store.kind, problem };
      } catch (e) {
        if (chip) throw e;
        problem ??= (e as Error).message;
      }
    if (chip) throw new AgentError('This computer has no security chip that can be used.', 0);
    return { ...(await this.keys.newKey(label)), kind: this.keys.kind, problem };
  }
  private secureDir: (dir: string) => void;
  private looked = false;
  private triedStoreAt = 0;
  private inService = false;
  private lookTimer?: NodeJS.Timeout;
  /** What the control plane last heard of disk, firewall, protection and system version. */
  private told?: string;
  private beforeRound?: () => void;
  constructor(o: AgentOptions = {}) {
    this.browserStore = o.browserStore;
    this.keys = o.keyStore ?? fileKeyStore;
    this.stores = o.stores ?? [o.tpm ?? tpmKeyStore()];
    this.hasTpm = o.hasTpm ?? (() => !!o.stores || !tpmProblem());
    this.clock = o.clock ?? Date.now;
    this.beforeRound = o.beforeRound;
    this.secureDir = o.secureDir ?? (platform() === 'win32' ? privateOnWindows : () => undefined);
    this.stateDir = resolve(o.stateDir ?? defaultStateDir()); // whole path: a name such as /grant is never read as an option of a Windows tool
    this.log =
      o.log ??
      ((level, msg, extra) => console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra })));
    this.collect = o.collect ?? ((want, rules) => collectFacts(undefined, undefined, want, rules));
    const f = join(this.stateDir, 'state.json');
    try {
      this.state = JSON.parse(readFileSync(f, 'utf8')) as AgentState;
    } catch (e) {
      if (
        existsSync(f) &&
        (e as NodeJS.ErrnoException).code !== 'EACCES' &&
        (e as NodeJS.ErrnoException).code !== 'EPERM'
      )
        this.damaged = f;
    }
  }

  /** There is an enrollment this account may not read (made by the service or an administrator). */
  locked(): boolean {
    if (this.state) return false;
    try {
      readFileSync(join(this.stateDir, 'state.json'));
      return false;
    } catch (e) {
      return ['EACCES', 'EPERM'].includes((e as NodeJS.ErrnoException).code ?? '');
    }
  }

  private save() {
    this.write('state.json', this.state);
  }
  /**
   * The only way to change what is saved. The service and a command may do so at the same moment: one after the other, each on top of
   * what is there by then, and only its own part. Otherwise one of them would undo what the other has just saved, such as a renewed key.
   * → what was there before; undefined: `change` wanted nothing saved.
   */
  private update(change: (now: AgentState) => AgentState | undefined): AgentState | undefined {
    return this.withLock(() => {
      for (let left = 10; ; left--)
        try {
          this.reload(true);
          break;
        } catch (e) {
          if (!left) throw e; // never on top of something that couldn't be read
          pause(50);
        }
      const now = this.need();
      const next = change(now);
      if (!next) return undefined;
      this.state = next;
      this.save();
      return now;
    });
  }
  private withLock<T>(f: () => T): T {
    const lock = join(this.stateDir, 'state.lock');
    const until = Date.now() + LOCK_WAIT_MS;
    for (;;)
      try {
        closeSync(openSync(lock, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL, 0o600));
        break;
      } catch (e) {
        if (codeOf(e) !== 'EEXIST' && !busyFile(e)) throw e;
        if (Date.now() > until)
          throw new AgentError(
            "Another command of this agent is saving its settings, and doesn't finish. Try again.",
            0,
          );
        this.dropOldLock(lock);
        pause(20);
      }
    try {
      return f();
    } finally {
      for (let left = 10; left; left--)
        try {
          unlinkSync(lock);
          break;
        } catch (e) {
          if (!busyFile(e)) break;
          pause(20);
        }
    }
  }
  private dropOldLock(lock: string) {
    try {
      if (Math.abs(Date.now() - lstatSync(lock).mtimeMs) > LOCK_IS_OLD_MS) unlinkSync(lock);
    } catch {
      /* gone meanwhile */
    }
  }
  private write(name: 'state.json' | 'startup.json' | 'hashes.json' | 'enrollment.json', data: unknown) {
    const made = mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    // File modes mean nothing on Windows, and folders in ProgramData can be read by everyone on the computer. The installer
    // (packaging/install-windows.ps1) made the folder private already; a folder made here is made private here.
    // One that was there before the first enrollment may be somebody else's trap: looked at once, too.
    if (made || (!this.state?.certPem && !this.looked)) this.secureDir(this.stateDir);
    this.looked = true;
    const f = join(this.stateDir, name);
    // Of this process alone: the service and a command may save at the same moment.
    const tmp = `${f}.${process.pid}.tmp`;
    // Fresh file, never following a planted symlink and never inheriting a leftover file's permissions.
    this.dropLeftovers(name, basename(tmp));
    const fd = openSync(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    // On the disk before it takes the old one's place: a power cut must not leave an empty file.
    try {
      writeFileSync(fd, JSON.stringify(data, null, name === 'hashes.json' ? undefined : 2));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    replaceFile(tmp, f);
    try {
      chmodSync(f, 0o600);
    } catch {
      /* windows: protected by the ProgramData ACL */
    }
  }

  /** What a crash left of an unfinished save (the key may be in it), and our own. Not what another process is writing right now. */
  private dropLeftovers(name: string, own: string) {
    for (const x of readdirSync(this.stateDir)) {
      const rest = x.startsWith(`${name}.`) ? x.slice(name.length) : '';
      if (!/^(\.\d+)?\.tmp$/.test(rest)) continue;
      const path = join(this.stateDir, x);
      try {
        if (x === own || rest === '.tmp' || Date.now() - lstatSync(path).mtimeMs > 60_000) unlinkSync(path);
      } catch {
        /* gone meanwhile */
      }
    }
  }

  /**
   * Another `dnb-agent` command may have enrolled again, renewed, or opted out of browser certificates while this
   * process was running: what is on the disk is newer than what we remember.
   */
  private lastStoreNews = '';
  private reload(sure = false) {
    if (!this.state) return;
    try {
      const disk = JSON.parse(readFileSync(join(this.stateDir, 'state.json'), 'utf8')) as AgentState;
      if (disk?.deviceId && disk.token) this.state = disk;
    } catch (e) {
      // Gone or damaged: keep what we have. `sure`: there, but not readable just now, is an error.
      if (sure && codeOf(e) && codeOf(e) !== 'ENOENT') throw e;
    }
  }

  /** What started by itself at the first look. It belongs to one enrollment: a computer enrolled again starts over. */
  private baseline(): Baseline {
    const deviceId = this.state?.deviceId;
    return {
      load: () => {
        try {
          const r = JSON.parse(readFileSync(join(this.stateDir, 'startup.json'), 'utf8')) as StartupRecord & {
            deviceId?: string;
          };
          return r.deviceId === deviceId && typeof r.at === 'string' && r.known && typeof r.known === 'object'
            ? { at: r.at, known: r.known }
            : null;
        } catch {
          return null;
        }
      },
      // Enrolled again while this was being looked at: the record on the disk belongs to the new device.
      save: (r) => {
        this.reload();
        if (this.state?.deviceId === deviceId) this.write('startup.json', { deviceId, ...r });
      },
    };
  }
  /** Checksums of unchanged files, without their names: a restart doesn't begin the search again. */
  private cache(): HashCache {
    return {
      load: () => JSON.parse(readFileSync(join(this.stateDir, 'hashes.json'), 'utf8')) as Record<string, string>,
      save: (all) => this.write('hashes.json', all),
    };
  }
  /** What the checks of this device compare with. `show`: only look, never begin a record (dnb-agent facts). */
  rules(show = false): HealthRules {
    const b = this.baseline();
    const none = () => {
      /* only shown */
    };
    return {
      required: [],
      forbidden: [],
      ...this.state?.software,
      badFiles: this.state?.badFiles?.sha256,
      approved: new Set(this.state?.approvals?.keys),
      // A command run by hand (`facts`, `checkin`) waits as long as the service does, not the search's own 10 minutes.
      searchMs: this.searchMs ?? 20_000,
      baseline: show ? { load: b.load, save: none } : b,
      cache: show ? { load: this.cache().load, save: none } : this.cache(),
    };
  }

  /** Seconds the control plane's clock is ahead of ours: signed requests carry the time, and a laptop's clock can be wrong. */
  private ahead = 0;
  private clock: () => number;
  /** JSON POST (or GET without a body), signed with the device's key once we have a certificate. */
  private async post<T>(
    url: string,
    path: string,
    body: object | null,
    token?: string,
    claims: Record<string, string> = {},
  ): Promise<T> {
    const ahead = this.ahead;
    try {
      return await this.send<T>(url, path, body, token, claims);
    } catch (e) {
      // Refused, and the answer shows that our clock is off: once more, with the control plane's time.
      if ((e as AgentError).reason !== 'DEVICE_CERTIFICATE_REJECTED' || Math.abs(this.ahead - ahead) < 30) throw e;
      return this.send<T>(url, path, body, token, claims);
    }
  }
  /** https also uses the device certificate for mutual TLS, for an ingress that asks for it. */
  private send<T>(
    url: string,
    path: string,
    body: object | null,
    token: string | undefined,
    claims: Record<string, string>,
  ): Promise<T> {
    const u = new URL(path, url);
    this.lastToken = token;
    const secure = u.protocol === 'https:';
    if (!secure && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))
      throw new AgentError('The control plane URL must use https:// (http only for localhost).', 0);
    const data = body ? Buffer.from(JSON.stringify(body)) : Buffer.alloc(0);
    // Not before this device has a credential to go with it (starting and enrolling), and not once it has expired: an ingress
    // refuses the whole connection for an expired one, before the control plane could say what to do.
    const own = token && this.state?.certPem ? this.state : undefined;
    const tls =
      own && secure && !this.certExpired() ? (this.storeOf(own.keyPem).tls(own.keyPem, own.certPem!) ?? {}) : {};
    let more: Record<string, string> = {};
    try {
      if (own) more = this.proof(own, body ? 'POST' : 'GET', u, token!, claims);
    } catch (e) {
      return Promise.reject(e as Error);
    }
    return new Promise((resolve, reject) => {
      const r = (secure ? httpsRequest : httpRequest)(
        u,
        {
          method: body ? 'POST' : 'GET',
          headers: {
            ...(body ? { 'content-type': 'application/json', 'content-length': data.length } : {}),
            ...more,
            'user-agent': `dnb-agent/${AGENT_VERSION}`,
            ...(token ? { authorization: `Bearer ${token}` } : {}),
          },
          timeout: 15_000,
          ...(secure ? { agent: this.https } : {}),
          ...tls,
        },
        (res) => {
          const theirs = Date.parse(res.headers.date ?? '');
          if (Number.isFinite(theirs)) {
            const d = Math.round((theirs - this.clock()) / 1000);
            this.ahead = Math.abs(d) < 30 ? 0 : d;
          }
          let raw = '';
          res.setEncoding('utf8'); // a character may arrive in two pieces
          res.on('data', (d: string) => {
            raw += d;
            if (raw.length > MAX_ANSWER) {
              reject(new Error('the answer is too large'));
              res.destroy();
            }
          });
          // Cut off after the headers: neither 'end' nor an error of the request comes, and the agent would wait for ever.
          res.on('close', () => {
            if (!res.complete) reject(new Error('the answer was cut off'));
          });
          res.on('error', reject);
          res.on('end', () => {
            let j: { error?: { message?: string; code?: string; details?: { reason?: string } } } & Record<
              string,
              unknown
            > = {};
            let read = true;
            try {
              j = JSON.parse(raw);
            } catch {
              read = false;
            }
            if ((res.statusCode ?? 500) >= 400)
              reject(
                new AgentError(
                  j.error?.message ?? `HTTP ${res.statusCode}`,
                  res.statusCode ?? 500,
                  j.error?.details?.reason,
                  j.error?.code,
                ),
              );
            // A maintenance page or a proxy's login page with status 200 is not an answer: taken as one, it would replace the key.
            else if (!read || !j || typeof j !== 'object')
              reject(
                new AgentError(
                  `The answer (HTTP ${res.statusCode}) did not come from the control plane (a proxy or a maintenance page?)`,
                  0,
                ),
              );
            else resolve(j as T);
          });
        },
      );
      r.on('timeout', () => r.destroy(new Error('control plane timed out')));
      const deadline = setTimeout(() => r.destroy(new Error('control plane timed out')), 60_000); // also for one that sends a byte now and then
      r.on('close', () => clearTimeout(deadline));
      r.on('error', reject);
      r.end(data);
    });
  }

  /** That this computer holds the certificate's key: a DPoP proof (RFC 9449) for one request. */
  private proof(
    s: AgentState,
    method: string,
    u: URL,
    token: string,
    claims: Record<string, string>,
  ): Record<string, string> {
    const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const said = `${part({ typ: 'dpop+jwt', alg: 'ES256', jwk: new X509Certificate(s.certPem!).publicKey.export({ format: 'jwk' }) })}.${part({ jti: randomBytes(16).toString('base64url'), htm: method, htu: `${u.origin}${u.pathname}`, iat: Math.floor(this.clock() / 1000) + this.ahead, ...claims, ath: createHash('sha256').update(token).digest('base64url') })}`;
    return {
      'x-dnb-device-cert': encodeURIComponent(s.certPem!),
      dpop: `${said}.${joined(this.storeOf(s.keyPem).sign(s.keyPem, Buffer.from(said))).toString('base64url')}`,
    };
  }

  private certExpired(now = this.clock() + this.ahead * 1000) {
    const s = this.state;
    return !!s?.certPem && new x509.X509Certificate(s.certPem).notAfter.getTime() <= now;
  }
  /** Put the current certificate into the browser store (never throws: a browser problem must not stop the agent). */
  /**
   * Browsers get a key and a certificate of their own; the agent's key stays where it is. A certificate that couldn't be put in yet is
   * kept with its key for the next try, so that the control plane doesn't issue one after the other.
   */
  async syncBrowserCert(): Promise<StoreResult[] | undefined> {
    const s = this.state;
    if (!this.browserStore || !s?.certPem || s.browserCertOff) return undefined;
    this.triedStoreAt = Date.now();
    const to = { uid: storedUid(s), sid: s.browserSid, stateDir: this.stateDir, tpm: s.browserTpm };
    const waiting = s.browserPending;
    let made = waiting?.made;
    if (made && new x509.X509Certificate(made.certPem).notAfter.getTime() < Date.now() + 86_400_000) made = undefined;
    const r: StoreResult[] = [];
    let inNow: { browserCertPem?: string } = {};
    // Linux: one after the other, each with a key and a certificate of its own. Tried again: only those that are still missing.
    const all = this.browserStore.stores?.(to);
    const several = Array.isArray(all);
    if (all && !several) r.push(all);
    const todo = several ? all.filter((x) => waiting?.stores?.includes(x) ?? true) : all ? [] : [undefined];
    for (const [n, store] of todo.entries()) {
      try {
        made ??= await this.newBrowserCert(s, { ...to, store }, r);
        if (!made) continue;
        const done = this.browserStore.install({
          ...made,
          deviceId: s.deviceId,
          previousCertPem: s.browserCertPem,
          ...to,
          store,
        });
        r.push(...done);
        if (done.some((x) => x.ok) && (!several || store === all[0] || !(s.browserCertPem ?? inNow.browserCertPem)))
          inNow = { browserCertPem: made.certPem };
      } catch (e) {
        // The control plane couldn't be reached, for one: then not for the others either.
        for (const x of todo.slice(n))
          r.push({ store: x ?? 'browser certificate store', ok: false, later: true, detail: (e as Error).message });
        break;
      } finally {
        if (several) made = undefined;
      }
    }
    this.triedStoreAt = Date.now();
    // Refused: the key may be gone. Then a new one is made the next time.
    const keep = r.some((x) => x.ok || /not signed in/.test(x.detail ?? '')) ? made : undefined;
    const missing = r.filter((x) => x.later).map((x) => x.store);
    const pending = missing.length ? { made: keep, ...(several ? { stores: missing } : {}) } : undefined;
    // The store can take a minute. Enrolled again, or switched off for browsers, meanwhile: what is on the disk counts.
    this.update((now) =>
      now.deviceId === s.deviceId && !now.browserCertOff && now.browserSid === s.browserSid
        ? { ...now, ...inNow, browserPending: pending }
        : undefined,
    );
    // Tried again every ten minutes: said once, not each time.
    const news = JSON.stringify(r);
    const same = news === this.lastStoreNews;
    this.lastStoreNews = news;
    if (!same || !r.some((x) => x.later))
      for (const x of r)
        this.log(
          x.ok ? 'info' : 'warn',
          x.ok ? 'device certificate installed for browsers' : 'could not install the device certificate for browsers',
          { store: x.store, detail: x.detail },
        );
    return r;
  }

  /** A key made by the store, and the certificate for it. undefined: it made none, and `r` says why. */
  private async newBrowserCert(
    s: AgentState,
    to: { uid?: number; sid?: string; stateDir: string; store?: string; tpm?: boolean },
    r: StoreResult[],
  ): Promise<{ certPem: string; keyName: string } | undefined> {
    const key = await this.browserStore!.makeKey({ ...to, deviceId: s.deviceId });
    if ('ok' in key) {
      r.push(key);
      return undefined;
    }
    const { store } = to;
    let certPem: string;
    try {
      const c = await this.post<{ certificate: string }>(
        s.url,
        '/api/device-agent/browser-certificate',
        // Which of them, not where it is: a newer certificate ends only the earlier ones of the same store.
        {
          csr: key.csr,
          ...(store ? { store: createHash('sha256').update(store).digest('hex').slice(0, 16) } : {}),
          // One for all browsers, in the chip: those that could be copied end, too.
          ...(store && to.tpm ? { only: true } : {}),
        },
        s.token,
        { csr: createHash('sha256').update(key.csr).digest('hex') },
      );
      readable(c.certificate);
      certPem = c.certificate;
    } catch (e) {
      // Tried again every ten minutes: the store must not fill up with keys.
      this.browserStore!.dropKey?.({ keyName: key.keyName, uid: to.uid, store });
      throw e;
    }
    const made = { certPem, keyName: key.keyName };
    // The person may not be there to take it (Windows): kept, not issued again.
    if (!store)
      this.update((now) =>
        now.deviceId === s.deviceId && !now.browserCertOff && now.browserSid === s.browserSid
          ? { ...now, browserPending: { made } }
          : undefined,
      );
    return made;
  }

  /** `dnb-agent browser-cert [--off]`: install now (opting back in), or remove and opt out. */
  async browserCert(on: boolean, person?: string, tpm?: boolean): Promise<StoreResult[]> {
    const s = this.need();
    const who = personOf(person);
    // Named once, it stays that person's, whichever administrator runs this.
    const uid = who.uid ?? (s.personSaid ? storedUid(s) : (invokingUid() ?? storedUid(s)));
    // Handed to another person: the one before must not keep the certificate and its key.
    const handedOver =
      !s.browserCertOff &&
      ((who.sid && s.browserSid && who.sid !== s.browserSid) ||
        (uid !== undefined && storedUid(s) !== undefined && uid !== storedUid(s)));
    if (handedOver && s.browserCertPem) {
      try {
        for (const x of this.browserStore?.remove({
          deviceId: s.deviceId,
          certPem: s.browserCertPem,
          uid: storedUid(s),
          sid: s.browserSid,
          stateDir: this.stateDir,
        }) ?? [])
          this.log(
            x.ok ? 'info' : 'warn',
            x.ok
              ? 'device certificate taken from the earlier person'
              : 'the earlier person still has the device certificate',
            { store: x.store, detail: x.detail },
          );
      } catch (e) {
        this.log('warn', 'the earlier person still has the device certificate', { error: (e as Error).message });
      }
    }
    // Taking it from the earlier person can take a minute, and the service goes on meanwhile.
    const was = this.update((now) =>
      now.deviceId === s.deviceId
        ? {
            ...now,
            browserCertOff: !on,
            ...(tpm === undefined ? {} : { browserTpm: tpm || undefined }),
            browserUid: uid,
            browserPending: undefined,
            browserCertPem: handedOver ? undefined : now.browserCertPem,
            ...(who.uid ? { personSaid: true } : {}),
            ...(who.sid ? { browserSid: who.sid } : {}),
          }
        : undefined,
    );
    if (!was) throw new AgentError('This computer was enrolled again meanwhile. Run the command again.', 0);
    if (on)
      return (
        (await this.syncBrowserCert()) ?? [
          {
            store: 'browser certificate store',
            ok: false,
            detail: was.certPem ? 'not available in this build' : 'this device has no certificate yet',
          },
        ]
      );
    return (
      this.browserStore?.remove({
        deviceId: s.deviceId,
        certPem: was.browserCertPem,
        uid,
        sid: who.sid ?? was.browserSid,
        stateDir: this.stateDir,
      }) ?? []
    );
  }

  /**
   * First step of enrolling: a secret of this agent's own, kept in the state folder (private to the account it runs as),
   * and the portal link to open with its hash. The code the portal then shows works only together with this secret, so
   * a code someone else sees (a chat, a screen share) can't enroll their computer as this person's.
   */
  async beginEnroll(url: string): Promise<string> {
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const r = await this.post<{ url: string }>(url, `/api/device-agent/start?challenge=${challenge}`, null);
    this.write('enrollment.json', {
      url,
      verifier,
      startedAt: new Date().toISOString(),
    });
    return r.url;
  }

  async enroll(
    url: string,
    code: string,
    name?: string,
    opts: { browserCert?: boolean; person?: string; tpm?: boolean } = {},
  ) {
    const pendingFile = join(this.stateDir, 'enrollment.json');
    let pending: { url?: string; verifier?: string; startedAt?: string } = {};
    try {
      pending = JSON.parse(readFileSync(pendingFile, 'utf8'));
    } catch {
      /* not started */
    }
    if (
      !pending.verifier ||
      pending.url !== url ||
      Date.now() - Date.parse(pending.startedAt ?? '') > ENROLL_WINDOW_MS
    ) {
      throw new AgentError(
        `Start with "dnb-agent enroll --url ${url}" on this computer: it prints a link to open, and the portal then shows the code for it.`,
        0,
      );
    }
    const before = this.state;
    const facts = await this.collect([]);
    const label = (name ?? facts.hostname).slice(0, 64);
    const { csr, ref: keyPem, kind, problem } = await this.newDeviceKey(label, opts.tpm);
    if (problem && kind === 'file') {
      const [first, second] = this.stores;
      const why = second
        ? 'neither a security chip nor Windows could keep the device key: it is kept in a file'
        : `this computer has a ${first!.kind === 'tpm' ? 'TPM' : 'Secure Enclave'}, but it can't be used: the device key is kept in a file`;
      this.log('warn', why, { error: problem });
    } else if (problem)
      this.log('info', 'no security chip that can be used: Windows keeps the device key', { error: problem });
    const { evidence: _e, ...f } = facts;
    const ask = this.post<{
      deviceId: string;
      agentToken: string;
      certificate?: string;
      notAfter?: string;
      posture: { status: string };
      claimUrl?: string;
      webOrigin?: string;
      collect?: string[];
    }>(url, '/api/device-agent/enroll', {
      ...f,
      code,
      verifier: pending.verifier,
      name: (name ?? facts.hostname).slice(0, 80),
      csr,
      agentVersion: AGENT_VERSION,
      ...(kind === 'file' ? {} : { keyStore: kind }),
    });
    const r = await ask
      .then((x) => {
        if (typeof x.deviceId !== 'string' || typeof x.agentToken !== 'string')
          throw new AgentError("The control plane's answer is incomplete. Nothing was changed.", 0);
        if (x.certificate) readable(x.certificate); // before anything is replaced
        return x;
      })
      .catch((e: unknown) => {
        this.drop(keyPem);
        throw e;
      });
    try {
      unlinkSync(pendingFile);
    } catch {
      /* gone already */
    }
    const mine: AgentState = {
      url,
      deviceId: r.deviceId,
      token: r.agentToken,
      keyPem,
      certPem: r.certificate,
      certNotAfter: r.notAfter,
      enrolledAt: new Date().toISOString(),
      ...(kind === 'file' ? {} : { keyStore: kind }),
      ...((who) => ({
        ...(who.uid ? { browserUid: who.uid, personSaid: true } : invokingUid() ? { browserUid: invokingUid() } : {}),
        ...(who.sid ? { browserSid: who.sid } : {}),
      }))(personOf(opts.person)),
      ...(opts.browserCert === false ? { browserCertOff: true } : {}),
      // Chosen once, it stays: never back to a key outside the chip without a word.
      ...(before?.browserTpm ? { browserTpm: true } : {}),
    };
    // All of it is new. Under the lock, so that nobody puts the earlier enrollment back.
    this.withLock(() => {
      this.state = mine;
      this.save();
    });
    if (before?.keyPem && before.keyPem !== keyPem) this.drop(before.keyPem);
    this.log('info', 'enrolled', { deviceId: r.deviceId, posture: r.posture.status, certificateUntil: r.notAfter });
    const browser = await this.syncBrowserCert();
    // Re-enrolled: the earlier device's certificate must leave the browsers, or they may keep presenting it.
    if (before?.browserCertPem && before.deviceId !== r.deviceId && this.browserStore && !before.browserCertOff) {
      try {
        for (const x of this.browserStore.remove({
          deviceId: before.deviceId,
          certPem: before.browserCertPem,
          uid: storedUid(before),
          sid: before.browserSid,
          stateDir: this.stateDir,
        })) {
          this.log(
            x.ok ? 'info' : 'warn',
            x.ok
              ? 'previous device certificate removed from browsers'
              : 'could not remove the previous device certificate from browsers',
            { store: x.store, detail: x.detail, previousDeviceId: before.deviceId },
          );
        }
      } catch (e) {
        this.log('warn', 'could not remove the previous device certificate from browsers', {
          error: (e as Error).message,
        });
      }
    }
    // The organization asks for more than a new device reports: answer at once, so it doesn't start out unchecked. Last,
    // and without the search through the files: someone is waiting at the terminal, and the service does that.
    if (r.collect?.length) {
      const was = this.searchMs;
      this.searchMs = 0;
      try {
        r.posture = await this.checkin();
      } catch (e) {
        this.log('warn', 'first check-in failed, will retry', { error: (e as Error).message });
      } finally {
        this.searchMs = was;
      }
    }
    return {
      deviceId: r.deviceId,
      posture: r.posture,
      facts,
      claimUrl: r.claimUrl,
      webOrigin: r.webOrigin,
      browser,
      tpm: kind === 'tpm',
      keyIsIn: kind,
    };
  }

  /** A fresh single-use link that binds a browser ON THIS MACHINE to this device. */
  async claimLink(): Promise<{ claimUrl: string; webOrigin?: string }> {
    const s = this.need();
    return this.post<{ claimUrl: string; webOrigin?: string }>(s.url, '/api/device-agent/claim-link', {}, s.token);
  }

  private need(): AgentState {
    if (!this.state)
      throw new AgentError(
        this.damaged
          ? `The saved enrollment (${this.damaged}) is damaged. Enroll this computer again: dnb-agent enroll --url <control plane>`
          : 'Not enrolled. Run: dnb-agent enroll --url <control plane> --code <code from your portal>',
        0,
      );
    return this.state;
  }

  async checkin(again = false): Promise<CheckinAnswer> {
    this.reload();
    const s = this.need();
    const asked = s.collect ?? [];
    const { evidence, ...f } = await this.collect(asked, this.rules());
    // Looking can take minutes. Enrolled again meanwhile: these answers were for the old device, and so is its credential.
    this.reload();
    if (this.need().deviceId !== s.deviceId) {
      this.log('info', 'enrolled again meanwhile: starting over');
      return this.checkin(again);
    }
    const r = await this.post<CheckinAnswer>(
      s.url,
      '/api/device-agent/checkin',
      {
        ...f,
        agentVersion: AGENT_VERSION,
        ...(s.badFiles ? { badFilesVersion: s.badFiles.version } : {}),
        ...(s.approvals ? { approvalsVersion: s.approvals.version } : {}),
      },
      s.token,
    );
    this.told = essence(f);
    this.log('info', 'checked in', { posture: r.status, failed: r.failed, evidence });
    const want = (r.collect ?? []).filter((k) => (HEALTH_CHECKS as readonly string[]).includes(k));
    const names = (x: unknown) =>
      Array.isArray(x) ? x.filter((n): n is string => typeof n === 'string' && n.length <= 64).slice(0, 50) : [];
    const software = { required: names(r.software?.required), forbidden: names(r.software?.forbidden) };
    const before = s.software ?? { required: [], forbidden: [] };
    // The list itself only comes when it is not the one we have.
    const list = r.badFiles;
    const fresh =
      typeof list?.version === 'string' && Array.isArray(list.sha256) && list.version !== s.badFiles?.version;
    const badFiles = !want.includes('knownBadFiles')
      ? undefined
      : fresh
        ? {
            version: list!.version!.slice(0, 64),
            sha256: list!.sha256!.filter((x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x)).slice(0, 5000),
          }
        : s.badFiles;
    const ok = r.approvals;
    const newer = typeof ok?.version === 'string' && Array.isArray(ok.keys) && ok.version !== s.approvals?.version;
    const approvals = !want.includes('startupEntries')
      ? undefined
      : newer
        ? {
            version: ok!.version!.slice(0, 64),
            keys: ok!.keys!.filter((x) => typeof x === 'string' && /^[0-9a-f]{32}$/.test(x)).slice(0, 5000),
          }
        : s.approvals;
    const withdrawn = !!s.approvals && !!approvals && s.approvals.keys.some((x) => !approvals.keys.includes(x));
    if (
      want.join() !== asked.join() ||
      JSON.stringify(software) !== JSON.stringify(before) ||
      badFiles !== s.badFiles ||
      approvals !== s.approvals
    ) {
      const saved = this.update((now) =>
        now.deviceId === s.deviceId ? { ...now, collect: want, software, badFiles, approvals } : undefined,
      );
      if (!saved) return r; // enrolled again meanwhile: this answer was for the old device
      // Something new is asked for: answer it now instead of in five minutes (once; a server can't keep us busy).
      const added =
        want.some((k) => !asked.includes(k)) ||
        software.required.some((n) => !before.required.includes(n)) ||
        software.forbidden.some((n) => !before.forbidden.includes(n)) ||
        fresh ||
        withdrawn;
      if (!again && added) return this.checkin(true);
    }
    return r;
  }

  /** Renew (with a fresh key) when less than a third of the certificate lifetime remains. */
  async renewIfDue(now = this.clock() + this.ahead * 1000, force = false) {
    // by the control plane's clock, which decides when it has ended
    this.reload();
    const s = this.need();
    if (!force && s.certNotAfter) {
      const left = new Date(s.certNotAfter).getTime() - now;
      const issued = s.certPem ? new x509.X509Certificate(s.certPem).notBefore.getTime() : now;
      const life = new Date(s.certNotAfter).getTime() - issued;
      if (left > life / 3) return false;
    }
    const { csr, ref: keyPem } = await this.storeOf(s.keyPem).newKey(s.deviceId);
    let r: { certificate: string; notAfter: string };
    try {
      r = await this.post(s.url, '/api/device-agent/certificate', { csr }, s.token, {
        csr: createHash('sha256').update(csr).digest('hex'),
      });
      readable(r.certificate); // before the working key is replaced
    } catch (e) {
      this.drop(keyPem); // tried again every few minutes: the store must not fill up with keys
      throw e;
    }
    let was: AgentState | undefined;
    try {
      was = this.update((now) =>
        now.deviceId === s.deviceId
          ? {
              ...now,
              keyPem,
              certPem: r.certificate,
              certNotAfter: r.notAfter,
              // Saved with it: a computer that is switched off before the browsers have it goes on with that later.
              ...(this.browserStore && !now.browserCertOff ? { browserPending: {} } : {}),
            }
          : undefined,
      );
    } catch (e) {
      this.drop(keyPem); // not saved: the earlier one goes on, and the control plane takes it for the next try
      throw e;
    }
    if (!was) {
      this.drop(keyPem);
      return false; // enrolled again meanwhile: the new device has its own certificate
    }
    // Another command may have renewed at the same moment.
    for (const old of new Set([s.keyPem, was.keyPem])) this.drop(old);
    this.log('info', 'certificate renewed (new key)', { notAfter: r.notAfter });
    // Browsers get the new certificate too (the server accepts the previous one for 7 more days).
    // The service does it after the check-in: filling the stores can take minutes.
    if (this.inService) this.triedStoreAt = 0;
    else await this.syncBrowserCert();
    return true;
  }

  /**
   * Between check-ins: has something changed that decides about access? Then the control plane hears of it now, not in five minutes,
   * in both directions: a firewall that was switched off, and one that is on again. Seen twice, a moment apart: a command that
   * was too slow once looks like "off".
   */
  private async changed(againMs: number): Promise<boolean> {
    if (!this.told) return false;
    const look = async () => essence(await this.collect([]));
    const now = await look();
    if (now === this.told) return false;
    await new Promise((r) => {
      setTimeout(r, againMs);
    });
    return (await look()) === now && now !== this.told;
  }

  /** Check in now, then every `intervalMs`, and as soon as a look (every `lookMs`; 0: never) shows a change; stops when the credential is revoked. */
  async run(intervalMs = 5 * 60_000, lookMs = 0, againMs = 2000): Promise<void> {
    // Only a REAL revocation (the server says the credential is gone) stops the agent. A rejected
    // certificate, a suspended organization or a server error is retried, and a failed renewal never
    // blocks the check-in (the device would otherwise go stale).
    // A proxy's 401 carries no such reason: retried.
    const fatal = (e: unknown) =>
      e instanceof AgentError && e.status === 401 && e.reason === 'DEVICE_CREDENTIAL_REVOKED';
    this.inService = true;
    this.searchMs = 20_000; // the search itself goes on behind the check-ins
    let busy = false;
    const tick = async () => {
      if (busy) return;
      busy = true;
      try {
        await round();
      } finally {
        busy = false;
      }
    };
    const round = async () => {
      this.beforeRound?.();
      this.reload(); // `browser-cert --off`, another person, or a new enrollment since the last round
      let reached = false;
      for (const [what, step] of [
        ['renewal', () => this.renewIfDue()],
        ['check-in', () => this.checkin()],
      ] as const) {
        try {
          await step();
          reached = what === 'check-in';
        } catch (e) {
          if (fatal(e)) {
            // Removed in the portal and enrolled again while this round was busy: the refusal is about the old credential.
            this.reload();
            if (this.state && this.lastToken !== this.state.token) {
              this.log('info', 'enrolled again meanwhile: going on with the new device');
              continue;
            }
            this.revoked = true;
            this.log('error', 'device credential revoked or device removed: enroll again from your portal', {
              error: (e as Error).message,
            });
            this.stop();
            return;
          }
          this.log('warn', `${what} failed, will retry`, {
            error: (e as Error).message,
            reason: (e as AgentError).reason,
          });
        }
      }
      // Without DNB there is no certificate: a key made for it would only be left behind. One that is there already can go in.
      const waiting = this.state?.browserPending;
      if (waiting && (reached || waiting.made) && Date.now() - this.triedStoreAt > 10 * 60_000)
        await this.syncBrowserCert();
    };
    this.revoked = false;
    await tick();
    if (!this.state || this.revoked) return; // revoked on the first tick: don't start the loop
    this.timer = setInterval(() => void tick(), intervalMs);
    if (lookMs <= 0 || lookMs >= intervalMs) return;
    let looking = false;
    this.lookTimer = setInterval(() => {
      if (looking || busy) return;
      looking = true;
      this.changed(againMs)
        .then((yes) => {
          if (!yes || !this.timer) return undefined;
          this.log('info', 'something changed on this computer: checking in now');
          return tick();
        })
        .catch((e: Error) => this.log('warn', 'could not look for changes', { error: e.message }))
        .finally(() => {
          looking = false;
        });
    }, lookMs);
  }
  stop() {
    clearInterval(this.timer);
    clearInterval(this.lookTimer);
    this.timer = undefined;
    this.lookTimer = undefined;
  }
  get running() {
    return !!this.timer;
  }
  get wasRevoked() {
    return this.revoked;
  }
  get statePath() {
    return join(this.stateDir, 'state.json');
  }
  get stateDirName() {
    return dirname(this.statePath);
  }
}
