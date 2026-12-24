import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, sign, webcrypto } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, constants as fsc, existsSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { dirname, join, resolve } from 'node:path';
import { homedir, platform } from 'node:os';
import * as x509 from '@peculiar/x509';
import { collectFacts, toolEnv, type Facts } from './collectors.ts';
import type { Baseline, HashCache, StartupRecord } from './detect.ts';
import { HEALTH_CHECKS, type HealthRules, type SoftwareRules } from './health.ts';
import type { BrowserCertInput, StoreResult } from './browserCert.ts';
import { fileKeyStore, type KeyStore } from './keyStore.ts';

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
 *  mTLS    : against an https control plane the agent presents its device certificate on every call
 *            (the ingress forwards it; the server binds it to this device).
 *  browser : with a browser store (the CLI passes one unless --no-browser-cert), the certificate is also put
 *            into the browsers' certificate store at enrollment and after every renewal (browserCert.ts).
 */
export interface AgentState {
  url: string; deviceId: string; token: string;
  /** The key store's reference to the private key: the PEM itself for the file store (the name is historical). */
  keyPem: string;
  certPem?: string; certNotAfter?: string; enrolledAt: string;
  /** Whose browser store, when the agent runs as root (the user who ran `sudo dnb-agent enroll`). */
  browserUid?: number;
  /** …and on Windows, the identifier (SID) of the person who uses this computer. */
  browserSid?: string;
  /** Their store could not be filled yet (they weren't signed in): the service tries again. */
  browserPending?: { previousCertPem?: string };
  /** The user opted out of putting the certificate into the browser store. */
  browserCertOff?: boolean;
  /** Deeper checks the organization asks for; nothing else is collected. */
  collect?: string[];
  /** …and the names of software it asks about. */
  software?: SoftwareRules;
  /** …and its list of known-bad files; `version` tells the server which list this agent has. */
  badFiles?: { version: string; sha256: string[] };
  /** …and the startup entries its administrators approved (approvalKey). */
  approvals?: { version: string; keys: string[] };
}
interface CheckinAnswer { status: string; failed?: string[]; collect?: string[]; software?: SoftwareRules; badFiles?: { version?: string; sha256?: string[] }; approvals?: { version?: string; keys?: string[] } }
export interface BrowserStore { install: (i: BrowserCertInput) => StoreResult[]; remove: (i: { deviceId: string; certPem?: string; uid?: number; sid?: string; stateDir?: string }) => StoreResult[] }
export interface AgentOptions { stateDir?: string; /** Called at the start of every round of the service. */ beforeRound?: () => void; log?: (level: 'info' | 'warn' | 'error', msg: string, extra?: object) => void; collect?: (want: readonly string[], rules?: HealthRules) => Promise<Facts>; browserStore?: BrowserStore; keyStore?: KeyStore; /** Makes a new state folder private (Windows; for tests). */ secureDir?: (dir: string) => void }

/** As root through sudo: the person who ran it (their browsers); otherwise nobody in particular. */
const invokingUid = () => (process.getuid?.() === 0 ? asUid(process.env.SUDO_UID) : undefined);
const asUid = (v: unknown) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : undefined; };
const storedUid = (s: AgentState) => s.browserUid;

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

/** Only this account, SYSTEM and administrators may use the folder; nothing is stored in it if that can't be set. */
export function privateOnWindows(dir: string, run: (cmd: string, args: string[]) => string = (cmd, args) => execFileSync(cmd, args, { env: toolEnv(), encoding: 'utf8', windowsHide: true })) {
  const tool = (name: string) => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', name);      // not whatever is first in PATH
  try {
    const sid = /"(S-1-[\d-]+)"/.exec(run(tool('whoami.exe'), ['/user', '/fo', 'csv', '/nh']))?.[1];
    if (!sid) throw new Error('this account\'s identifier is unknown');
    // Asked of .NET, not with Get-Acl: that needs a module, which may not load.
    // Whoever owns a folder can always let themselves in again: only our own, the system's or the administrators'.
    const owner = /S-1-[\d-]+/.exec(run(tool('WindowsPowerShell\\v1.0\\powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', `[System.IO.Directory]::GetAccessControl('${dir.replace(/'/g, '\'\'')}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value`]))?.[0];
    if (!owner || ![sid, 'S-1-5-18', 'S-1-5-32-544'].includes(owner)) throw new Error('the folder belongs to another account; delete it and try again');
    run(tool('icacls.exe'), [dir, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F']);
  } catch (e) { throw new AgentError(`Could not make ${dir} private to this account, so no key is stored there: ${(e as Error).message}`, 0); }
}

export class AgentError extends Error {
  readonly status: number;
  readonly reason?: string;
  /** The control plane's error code (absent when the answer came from something else, e.g. a proxy). */
  readonly code?: string;
  constructor(msg: string, status: number, reason?: string, code?: string) { super(msg); this.status = status; this.reason = reason; this.code = code; }
}

const MAX_ANSWER = 32 * 1024 * 1024;       // the list of known-bad files is the largest

/** Throws if this is no certificate. */
const readable = (pem: string) => { if (!new x509.X509Certificate(pem).rawData.byteLength) throw new AgentError('The control plane\'s answer holds no certificate. Nothing was changed.', 0); };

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
  private secureDir: (dir: string) => void;
  private looked = false;
  private triedStoreAt = 0;
  private beforeRound?: () => void;
  constructor(o: AgentOptions = {}) {
    this.browserStore = o.browserStore;
    this.keys = o.keyStore ?? fileKeyStore;
    this.beforeRound = o.beforeRound;
    this.secureDir = o.secureDir ?? (platform() === 'win32' ? privateOnWindows : () => undefined);
    this.stateDir = resolve(o.stateDir ?? defaultStateDir());   // whole path: a name such as /grant is never read as an option of a Windows tool
    this.log = o.log ?? ((level, msg, extra) => console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra })));
    this.collect = o.collect ?? ((want, rules) => collectFacts(undefined, undefined, want, rules));
    const f = join(this.stateDir, 'state.json');
    try { this.state = JSON.parse(readFileSync(f, 'utf8')) as AgentState; } catch (e) { if (existsSync(f) && (e as NodeJS.ErrnoException).code !== 'EACCES' && (e as NodeJS.ErrnoException).code !== 'EPERM') this.damaged = f; }
  }

  /** There is an enrollment this account may not read (made by the service or an administrator). */
  locked(): boolean {
    if (this.state) return false;
    try { readFileSync(join(this.stateDir, 'state.json')); return false; } catch (e) { return ['EACCES', 'EPERM'].includes((e as NodeJS.ErrnoException).code ?? ''); }
  }

  private save() { this.write('state.json', this.state); }
  private write(name: 'state.json' | 'startup.json' | 'hashes.json' | 'enrollment.json', data: unknown) {
    const made = mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    // File modes mean nothing on Windows, and folders in ProgramData can be read by everyone on the computer. The installer
    // (packaging/install-windows.ps1) made the folder private already; a folder made here is made private here.
    // One that was there before the first enrollment may be somebody else's trap: looked at once, too.
    if (made || (!this.state?.certPem && !this.looked)) this.secureDir(this.stateDir);
    this.looked = true;
    const f = join(this.stateDir, name); const tmp = `${f}.tmp`;
    // Fresh file, never following a planted symlink and never inheriting a leftover file's permissions.
    try { unlinkSync(tmp); } catch { /* not there */ }
    const fd = openSync(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    // On the disk before it takes the old one's place: a power cut must not leave an empty file.
    try { writeFileSync(fd, JSON.stringify(data, null, name === 'hashes.json' ? undefined : 2)); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, f);
    try { chmodSync(f, 0o600); } catch { /* windows: protected by the ProgramData ACL */ }
  }

  /**
   * Another `dnb-agent` command may have enrolled again, renewed, or opted out of browser certificates while this
   * process was running: what is on the disk is newer than what we remember.
   */
  private lastStoreNews = '';
  private reload() {
    if (!this.state) return;
    try { const disk = JSON.parse(readFileSync(join(this.stateDir, 'state.json'), 'utf8')) as AgentState; if (disk?.deviceId && disk.token) this.state = disk; } catch { /* keep what we have */ }
  }

  /** What started by itself at the first look. It belongs to one enrollment: a computer enrolled again starts over. */
  private baseline(): Baseline {
    const deviceId = this.state?.deviceId;
    return {
      load: () => { try { const r = JSON.parse(readFileSync(join(this.stateDir, 'startup.json'), 'utf8')) as StartupRecord & { deviceId?: string }; return r.deviceId === deviceId && typeof r.at === 'string' && r.known && typeof r.known === 'object' ? { at: r.at, known: r.known } : null; } catch { return null; } },
      // Enrolled again while this was being looked at: the record on the disk belongs to the new device.
      save: (r) => { this.reload(); if (this.state?.deviceId === deviceId) this.write('startup.json', { deviceId, ...r }); },
    };
  }
  /** Checksums of unchanged files, without their names: a restart doesn't begin the search again. */
  private cache(): HashCache {
    return { load: () => JSON.parse(readFileSync(join(this.stateDir, 'hashes.json'), 'utf8')) as Record<string, string>, save: (all) => this.write('hashes.json', all) };
  }
  /** What the checks of this device compare with. `show`: only look, never begin a record (dnb-agent facts). */
  rules(show = false): HealthRules {
    const b = this.baseline(); const none = () => { /* only shown */ };
    return { required: [], forbidden: [], ...this.state?.software, badFiles: this.state?.badFiles?.sha256, approved: new Set(this.state?.approvals?.keys),
      // A command run by hand (`facts`, `checkin`) waits as long as the service does, not the search's own 10 minutes.
      searchMs: this.searchMs ?? 20_000,
      baseline: show ? { load: b.load, save: none } : b, cache: show ? { load: this.cache().load, save: none } : this.cache() };
  }

  /** JSON POST (or GET without a body); https uses the device certificate for mutual TLS once we have one. */
  private post<T>(url: string, path: string, body: object | null, token?: string, more: Record<string, string> = {}): Promise<T> {
    const u = new URL(path, url); this.lastToken = token;
    const secure = u.protocol === 'https:';
    if (!secure && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) throw new AgentError('The control plane URL must use https:// (http only for localhost).', 0);
    const data = body ? Buffer.from(JSON.stringify(body)) : Buffer.alloc(0);
    // Not before this device has a credential to go with it (starting and enrolling), and not once it has expired: an ingress
    // refuses the whole connection for an expired one, before the control plane could say what to do.
    const tls = secure && token && this.state?.certPem && !this.certExpired() ? this.keys.tls(this.state.keyPem, this.state.certPem) : {};
    return new Promise((resolve, reject) => {
      const r = (secure ? httpsRequest : httpRequest)(u, { method: body ? 'POST' : 'GET', headers: { ...(body ? { 'content-type': 'application/json', 'content-length': data.length } : {}), ...more, 'user-agent': `dnb-agent/${AGENT_VERSION}`, ...(token ? { authorization: `Bearer ${token}` } : {}) }, timeout: 15_000, ...(secure ? { agent: this.https } : {}), ...tls }, (res) => {
        let raw = ''; res.setEncoding('utf8');       // a character may arrive in two pieces
        res.on('data', (d: string) => { raw += d; if (raw.length > MAX_ANSWER) { reject(new Error('the answer is too large')); res.destroy(); } });
        // Cut off after the headers: neither 'end' nor an error of the request comes, and the agent would wait for ever.
        res.on('close', () => { if (!res.complete) reject(new Error('the answer was cut off')); });
        res.on('error', reject);
        res.on('end', () => {
          let j: { error?: { message?: string; code?: string; details?: { reason?: string } } } & Record<string, unknown> = {};
          let read = true; try { j = JSON.parse(raw); } catch { read = false; }
          if ((res.statusCode ?? 500) >= 400) reject(new AgentError(j.error?.message ?? `HTTP ${res.statusCode}`, res.statusCode ?? 500, j.error?.details?.reason, j.error?.code));
          // A maintenance page or a proxy's login page with status 200 is not an answer: taken as one, it would replace the key.
          else if (!read || !j || typeof j !== 'object') reject(new AgentError(`The answer (HTTP ${res.statusCode}) did not come from the control plane (a proxy or a maintenance page?)`, 0));
          else resolve(j as T);
        });
      });
      r.on('timeout', () => r.destroy(new Error('control plane timed out')));
      const deadline = setTimeout(() => r.destroy(new Error('control plane timed out')), 60_000);   // also for one that sends a byte now and then
      r.on('close', () => clearTimeout(deadline));
      r.on('error', reject); r.end(data);
    });
  }

  private certExpired(now = Date.now()) { const s = this.state; return !!s?.certPem && new x509.X509Certificate(s.certPem).notAfter.getTime() <= now; }
  /**
   * The certificate expired while this computer was off: it can't be shown to the ingress any more, so the renewal carries it
   * itself, with a signature of its key over the new request (the token alone must not be enough).
   */
  private renewalProof(csr: string): Record<string, string> {
    const s = this.need(); const key = this.certExpired() ? this.keys.exportPem(s.keyPem) : undefined;
    if (!key) return {};
    const at = String(Math.floor(Date.now() / 1000)); const hash = createHash('sha256').update(csr).digest('hex');
    return { 'x-dnb-renewal-cert': encodeURIComponent(s.certPem!), 'x-dnb-renewal-proof': `${at}.${hash}.${sign('sha256', Buffer.from(`dnb-renewal\n${at}\n${hash}`), key).toString('base64url')}` };
  }

  /** Put the current certificate into the browser store (never throws: a browser problem must not stop the agent). */
  syncBrowserCert(previousCertPem?: string): StoreResult[] | undefined {
    const s = this.state;
    if (!this.browserStore || !s?.certPem || s.browserCertOff) return undefined;
    const keyPem = this.keys.exportPem(s.keyPem);
    let r: StoreResult[];
    if (!keyPem) r = [{ store: 'browser certificate store', ok: false, detail: `the ${this.keys.kind} key cannot be copied into a browser store` }];
    else try { r = this.browserStore.install({ keyPem, certPem: s.certPem, deviceId: s.deviceId, previousCertPem, uid: storedUid(s), sid: s.browserSid, stateDir: this.stateDir }); }
    catch (e) { r = [{ store: 'browser certificate store', ok: false, detail: (e as Error).message }]; }
    this.triedStoreAt = Date.now(); const pending = r.some((x) => x.later) ? { previousCertPem } : undefined;
    // The store can take a minute. Enrolled again, or switched off for browsers, meanwhile: what is on the disk counts.
    this.reload(); const now = this.state;
    if (now?.deviceId === s.deviceId && !now.browserCertOff && now.browserSid === s.browserSid && (pending || now.browserPending)) { this.state = { ...now, browserPending: pending }; this.save(); }
    // Tried again every ten minutes: said once, not each time.
    const news = JSON.stringify(r); const same = news === this.lastStoreNews; this.lastStoreNews = news;
    if (!same || !r.some((x) => x.later)) for (const x of r) this.log(x.ok ? 'info' : 'warn', x.ok ? 'device certificate installed for browsers' : 'could not install the device certificate for browsers', { store: x.store, detail: x.detail });
    return r;
  }

  /** `dnb-agent browser-cert [--off]`: install now (opting back in), or remove and opt out. */
  browserCert(on: boolean, person?: string): StoreResult[] {
    const s = this.need();
    const uid = invokingUid() ?? storedUid(s);
    // Handed to another person: the one before must not keep the certificate and its key.
    if (s.certPem && !s.browserCertOff && ((person && s.browserSid && person !== s.browserSid) || (uid !== undefined && storedUid(s) !== undefined && uid !== storedUid(s)))) {
      try { for (const x of this.browserStore?.remove({ deviceId: s.deviceId, certPem: s.certPem, uid: storedUid(s), sid: s.browserSid, stateDir: this.stateDir }) ?? []) this.log(x.ok ? 'info' : 'warn', x.ok ? 'device certificate taken from the earlier person' : 'the earlier person still has the device certificate', { store: x.store, detail: x.detail }); }
      catch (e) { this.log('warn', 'the earlier person still has the device certificate', { error: (e as Error).message }); }
    }
    this.state = { ...s, browserCertOff: !on, browserUid: uid, browserPending: undefined, ...(person ? { browserSid: person } : {}) };
    this.save();
    if (on) return this.syncBrowserCert() ?? [{ store: 'browser certificate store', ok: false, detail: this.state.certPem ? 'not available in this build' : 'this device has no certificate yet' }];
    return this.browserStore?.remove({ deviceId: s.deviceId, certPem: s.certPem, uid: this.state.browserUid, sid: this.state.browserSid, stateDir: this.stateDir }) ?? [];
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
    this.write('enrollment.json', { url, verifier, startedAt: new Date().toISOString() });
    return r.url;
  }

  async enroll(url: string, code: string, name?: string, opts: { browserCert?: boolean; person?: string } = {}) {
    const pendingFile = join(this.stateDir, 'enrollment.json');
    let pending: { url?: string; verifier?: string; startedAt?: string } = {};
    try { pending = JSON.parse(readFileSync(pendingFile, 'utf8')); } catch { /* not started */ }
    if (!pending.verifier || pending.url !== url || Date.now() - Date.parse(pending.startedAt ?? '') > ENROLL_WINDOW_MS) {
      throw new AgentError(`Start with "dnb-agent enroll --url ${url}" on this computer: it prints a link to open, and the portal then shows the code for it.`, 0);
    }
    const before = this.state;
    const facts = await this.collect([]);
    const { csr, ref: keyPem } = await this.keys.newKey(name ?? facts.hostname);
    const { evidence: _e, ...f } = facts;
    const r = await this.post<{ deviceId: string; agentToken: string; certificate?: string; notAfter?: string; posture: { status: string }; claimUrl?: string; webOrigin?: string; collect?: string[] }>(url, '/api/device-agent/enroll',
      { ...f, code, verifier: pending.verifier, name: (name ?? facts.hostname).slice(0, 80), csr, agentVersion: AGENT_VERSION });
    if (typeof r.deviceId !== 'string' || typeof r.agentToken !== 'string') throw new AgentError('The control plane\'s answer is incomplete. Nothing was changed.', 0);
    if (r.certificate) readable(r.certificate);          // before anything is replaced
    try { unlinkSync(pendingFile); } catch { /* gone already */ }
    this.state = { url, deviceId: r.deviceId, token: r.agentToken, keyPem, certPem: r.certificate, certNotAfter: r.notAfter, enrolledAt: new Date().toISOString(),
      ...(invokingUid() ? { browserUid: invokingUid() } : {}), ...(opts.person ? { browserSid: opts.person } : {}), ...(opts.browserCert === false ? { browserCertOff: true } : {}) };
    this.save();
    this.log('info', 'enrolled', { deviceId: r.deviceId, posture: r.posture.status, certificateUntil: r.notAfter });
    const browser = this.syncBrowserCert();
    // Re-enrolled: the earlier device's certificate must leave the browsers, or they may keep presenting it.
    if (before?.certPem && before.deviceId !== r.deviceId && this.browserStore && !before.browserCertOff) {
      try {
        for (const x of this.browserStore.remove({ deviceId: before.deviceId, certPem: before.certPem, uid: storedUid(before), sid: before.browserSid, stateDir: this.stateDir })) {
          this.log(x.ok ? 'info' : 'warn', x.ok ? 'previous device certificate removed from browsers' : 'could not remove the previous device certificate from browsers', { store: x.store, detail: x.detail, previousDeviceId: before.deviceId });
        }
      } catch (e) { this.log('warn', 'could not remove the previous device certificate from browsers', { error: (e as Error).message }); }
    }
    // The organization asks for more than a new device reports: answer at once, so it doesn't start out unchecked. Last,
    // and without the search through the files: someone is waiting at the terminal, and the service does that.
    if (r.collect?.length) {
      const was = this.searchMs; this.searchMs = 0;
      try { r.posture = await this.checkin(); } catch (e) { this.log('warn', 'first check-in failed, will retry', { error: (e as Error).message }); } finally { this.searchMs = was; }
    }
    return { deviceId: r.deviceId, posture: r.posture, facts, claimUrl: r.claimUrl, webOrigin: r.webOrigin, browser };
  }

  /** A fresh single-use link that binds a browser ON THIS MACHINE to this device. */
  async claimLink(): Promise<{ claimUrl: string; webOrigin?: string }> {
    const s = this.need();
    return this.post<{ claimUrl: string; webOrigin?: string }>(s.url, '/api/device-agent/claim-link', {}, s.token);
  }

  private need(): AgentState { if (!this.state) throw new AgentError(this.damaged ? `The saved enrollment (${this.damaged}) is damaged. Enroll this computer again: dnb-agent enroll --url <control plane>` : 'Not enrolled. Run: dnb-agent enroll --url <control plane> --code <code from your portal>', 0); return this.state; }

  async checkin(again = false): Promise<CheckinAnswer> {
    this.reload();
    const s = this.need(); const asked = s.collect ?? [];
    const { evidence, ...f } = await this.collect(asked, this.rules());
    // Looking can take minutes. Enrolled again meanwhile: these answers were for the old device, and so is its credential.
    this.reload();
    if (this.need().deviceId !== s.deviceId) { this.log('info', 'enrolled again meanwhile: starting over'); return this.checkin(again); }
    const r = await this.post<CheckinAnswer>(s.url, '/api/device-agent/checkin', { ...f, agentVersion: AGENT_VERSION, ...(s.badFiles ? { badFilesVersion: s.badFiles.version } : {}), ...(s.approvals ? { approvalsVersion: s.approvals.version } : {}) }, s.token);
    this.log('info', 'checked in', { posture: r.status, failed: r.failed, evidence });
    const want = (r.collect ?? []).filter((k) => (HEALTH_CHECKS as readonly string[]).includes(k));
    const names = (x: unknown) => (Array.isArray(x) ? x.filter((n): n is string => typeof n === 'string' && n.length <= 64).slice(0, 50) : []);
    const software = { required: names(r.software?.required), forbidden: names(r.software?.forbidden) };
    const before = s.software ?? { required: [], forbidden: [] };
    // The list itself only comes when it is not the one we have.
    const list = r.badFiles; const fresh = typeof list?.version === 'string' && Array.isArray(list.sha256) && list.version !== s.badFiles?.version;
    const badFiles = !want.includes('knownBadFiles') ? undefined : fresh ? { version: list!.version!.slice(0, 64), sha256: list!.sha256!.filter((x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x)).slice(0, 5000) } : s.badFiles;
    const ok = r.approvals; const newer = typeof ok?.version === 'string' && Array.isArray(ok.keys) && ok.version !== s.approvals?.version;
    const approvals = !want.includes('startupEntries') ? undefined : newer ? { version: ok!.version!.slice(0, 64), keys: ok!.keys!.filter((x) => typeof x === 'string' && /^[0-9a-f]{32}$/.test(x)).slice(0, 5000) } : s.approvals;
    const withdrawn = !!s.approvals && !!approvals && s.approvals.keys.some((x) => !approvals.keys.includes(x));
    if (want.join() !== asked.join() || JSON.stringify(software) !== JSON.stringify(before) || badFiles !== s.badFiles || approvals !== s.approvals) {
      this.reload();
      if (this.need().deviceId !== s.deviceId) return r;       // enrolled again meanwhile: this answer was for the old device
      this.state = { ...this.need(), collect: want, software, badFiles, approvals }; this.save();
      // Something new is asked for: answer it now instead of in five minutes (once; a server can't keep us busy).
      const added = want.some((k) => !asked.includes(k)) || software.required.some((n) => !before.required.includes(n)) || software.forbidden.some((n) => !before.forbidden.includes(n)) || fresh || withdrawn;
      if (!again && added) return this.checkin(true);
    }
    return r;
  }

  /** Renew (with a fresh key) when less than a third of the certificate lifetime remains. */
  async renewIfDue(now = Date.now(), force = false) {
    this.reload();
    const s = this.need();
    if (!force && s.certNotAfter) {
      const left = new Date(s.certNotAfter).getTime() - now;
      const issued = s.certPem ? new x509.X509Certificate(s.certPem).notBefore.getTime() : now;
      const life = new Date(s.certNotAfter).getTime() - issued;
      if (left > life / 3) return false;
    }
    const { csr, ref: keyPem } = await this.keys.newKey(s.deviceId);
    const r = await this.post<{ certificate: string; notAfter: string }>(s.url, '/api/device-agent/certificate', { csr }, s.token, this.renewalProof(csr));
    readable(r.certificate);                             // before the working key is replaced
    this.reload();
    if (this.need().deviceId !== s.deviceId) return false;     // enrolled again meanwhile: the new device has its own certificate
    const uid = storedUid(s);
    this.state = { ...this.need(), keyPem, certPem: r.certificate, certNotAfter: r.notAfter, ...(uid ? { browserUid: uid } : {}) };
    this.save();
    this.log('info', 'certificate renewed (new key)', { notAfter: r.notAfter });
    // Browsers get the new certificate too (the server accepts the previous one for 7 more days).
    // One that never got into the store has nothing to take out: the one before it is still there.
    this.syncBrowserCert(s.browserPending ? s.browserPending.previousCertPem : s.certPem);
    return true;
  }

  /** Check in now and then every `intervalMs`; stops when the credential is revoked. */
  async run(intervalMs = 5 * 60_000): Promise<void> {
    // Only a REAL revocation (the server says the credential is gone) stops the agent. A rejected
    // certificate, a suspended organization or a server error is retried, and a failed renewal never
    // blocks the check-in (the device would otherwise go stale).
    // A proxy's 401 carries no such reason: retried.
    const fatal = (e: unknown) => e instanceof AgentError && e.status === 401 && e.reason === 'DEVICE_CREDENTIAL_REVOKED';
    this.searchMs = 20_000;          // the search itself goes on behind the check-ins
    let busy = false;
    const tick = async () => { if (busy) return; busy = true; try { await round(); } finally { busy = false; } };
    const round = async () => {
      this.beforeRound?.();
      this.reload();            // `browser-cert --off`, another person, or a new enrollment since the last round
      if (this.state?.browserPending && Date.now() - this.triedStoreAt > 10 * 60_000) this.syncBrowserCert(this.state.browserPending.previousCertPem);
      for (const [what, step] of [['renewal', () => this.renewIfDue()], ['check-in', () => this.checkin()]] as const) {
        try { await step(); }
        catch (e) {
          if (fatal(e)) {
            // Removed in the portal and enrolled again while this round was busy: the refusal is about the old credential.
            this.reload();
            if (this.state && this.lastToken !== this.state.token) { this.log('info', 'enrolled again meanwhile: going on with the new device'); continue; }
            this.revoked = true; this.log('error', 'device credential revoked or device removed: enroll again from your portal', { error: (e as Error).message }); this.stop(); return;
          }
          this.log('warn', `${what} failed, will retry`, { error: (e as Error).message, reason: (e as AgentError).reason });
        }
      }
    };
    this.revoked = false;
    await tick();
    if (!this.state || this.revoked) return; // revoked on the first tick: don't start the loop
    this.timer = setInterval(() => void tick(), intervalMs);
  }
  stop() { if (this.timer) clearInterval(this.timer); this.timer = undefined; }
  get running() { return !!this.timer; }
  get wasRevoked() { return this.revoked; }
  get statePath() { return join(this.stateDir, 'state.json'); }
  get stateDirName() { return dirname(this.statePath); }
}
