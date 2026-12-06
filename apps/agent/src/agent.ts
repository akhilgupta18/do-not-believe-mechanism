import { webcrypto } from 'node:crypto';
import { chmodSync, closeSync, constants as fsc, existsSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { dirname, join } from 'node:path';
import { homedir, platform } from 'node:os';
import * as x509 from '@peculiar/x509';
import { collectFacts, type Facts } from './collectors.ts';
import type { BrowserCertInput, StoreResult } from './browserCert.ts';
import { fileKeyStore, type KeyStore } from './keyStore.ts';

export const AGENT_VERSION = '0.1.0';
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
  browserUser?: string;
  /** The user opted out of putting the certificate into the browser store. */
  browserCertOff?: boolean;
}
export interface BrowserStore { install: (i: BrowserCertInput) => StoreResult[]; remove: (i: { deviceId: string; certPem?: string; user?: string }) => StoreResult[] }
export interface AgentOptions { stateDir?: string; log?: (level: 'info' | 'warn' | 'error', msg: string, extra?: object) => void; collect?: () => Promise<Facts>; browserStore?: BrowserStore; keyStore?: KeyStore }

/** As root through sudo: the person who ran it (their browsers); otherwise nobody in particular. */
const invokingUser = () => (process.getuid?.() === 0 && process.env.SUDO_USER && process.env.SUDO_USER !== 'root' ? process.env.SUDO_USER : undefined);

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

export class AgentError extends Error {
  readonly status: number;
  readonly reason?: string;
  constructor(msg: string, status: number, reason?: string) { super(msg); this.status = status; this.reason = reason; }
}

export class DeviceAgent {
  readonly stateDir: string;
  state?: AgentState;
  private log: NonNullable<AgentOptions['log']>;
  private collect: () => Promise<Facts>;
  private timer?: NodeJS.Timeout;
  private revoked = false;
  private browserStore?: BrowserStore;
  private keys: KeyStore;
  constructor(o: AgentOptions = {}) {
    this.browserStore = o.browserStore;
    this.keys = o.keyStore ?? fileKeyStore;
    this.stateDir = o.stateDir ?? defaultStateDir();
    this.log = o.log ?? ((level, msg, extra) => console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra })));
    this.collect = o.collect ?? (() => collectFacts());
    const f = join(this.stateDir, 'state.json');
    if (existsSync(f)) this.state = JSON.parse(readFileSync(f, 'utf8')) as AgentState;
  }

  private save() {
    mkdirSync(this.stateDir, { recursive: true, mode: 0o700 });
    const f = join(this.stateDir, 'state.json'); const tmp = `${f}.tmp`;
    // Fresh file, never following a planted symlink and never inheriting a leftover file's permissions.
    try { unlinkSync(tmp); } catch { /* not there */ }
    const fd = openSync(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    try { writeSync(fd, JSON.stringify(this.state, null, 2)); } finally { closeSync(fd); }
    renameSync(tmp, f);
    try { chmodSync(f, 0o600); } catch { /* windows: protected by the ProgramData ACL */ }
  }

  /** JSON POST; https uses the device certificate for mutual TLS once we have one. */
  private post<T>(url: string, path: string, body: object, token?: string): Promise<T> {
    const u = new URL(path, url);
    const secure = u.protocol === 'https:';
    if (!secure && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) throw new AgentError('The control plane URL must use https:// (http only for localhost).', 0);
    const data = Buffer.from(JSON.stringify(body));
    const tls = secure && this.state?.certPem ? this.keys.tls(this.state.keyPem, this.state.certPem) : {};
    return new Promise((resolve, reject) => {
      const r = (secure ? httpsRequest : httpRequest)(u, { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': data.length, 'user-agent': `dnb-agent/${AGENT_VERSION}`, ...(token ? { authorization: `Bearer ${token}` } : {}) }, timeout: 15_000, ...tls }, (res) => {
        let raw = ''; res.on('data', (d) => (raw += d)); res.on('end', () => {
          let j: { error?: { message?: string; details?: { reason?: string } } } & Record<string, unknown> = {};
          try { j = JSON.parse(raw); } catch { /* non-JSON */ }
          if ((res.statusCode ?? 500) >= 400) reject(new AgentError(j.error?.message ?? `HTTP ${res.statusCode}`, res.statusCode ?? 500, j.error?.details?.reason)); else resolve(j as T);
        });
      });
      r.on('timeout', () => r.destroy(new Error('control plane timed out')));
      r.on('error', reject); r.end(data);
    });
  }

  /** Put the current certificate into the browser store (never throws: a browser problem must not stop the agent). */
  syncBrowserCert(previousCertPem?: string): StoreResult[] | undefined {
    const s = this.state;
    if (!this.browserStore || !s?.certPem || s.browserCertOff) return undefined;
    const keyPem = this.keys.exportPem(s.keyPem);
    let r: StoreResult[];
    if (!keyPem) r = [{ store: 'browser certificate store', ok: false, detail: `the ${this.keys.kind} key cannot be copied into a browser store` }];
    else try { r = this.browserStore.install({ keyPem, certPem: s.certPem, deviceId: s.deviceId, previousCertPem, user: s.browserUser }); }
    catch (e) { r = [{ store: 'browser certificate store', ok: false, detail: (e as Error).message }]; }
    for (const x of r) this.log(x.ok ? 'info' : 'warn', x.ok ? 'device certificate installed for browsers' : 'could not install the device certificate for browsers', { store: x.store, detail: x.detail });
    return r;
  }

  /** `dnb-agent browser-cert [--off]`: install now (opting back in), or remove and opt out. */
  browserCert(on: boolean): StoreResult[] {
    const s = this.need();
    this.state = { ...s, browserCertOff: !on, browserUser: invokingUser() ?? s.browserUser };
    this.save();
    if (on) return this.syncBrowserCert() ?? [{ store: 'browser certificate store', ok: false, detail: this.state.certPem ? 'not available in this build' : 'this device has no certificate yet' }];
    return this.browserStore?.remove({ deviceId: s.deviceId, certPem: s.certPem, user: this.state.browserUser }) ?? [];
  }

  async enroll(url: string, code: string, name?: string, opts: { browserCert?: boolean } = {}) {
    const before = this.state;
    const facts = await this.collect();
    const { csr, ref: keyPem } = await this.keys.newKey(name ?? facts.hostname);
    const { evidence: _e, ...f } = facts;
    const r = await this.post<{ deviceId: string; agentToken: string; certificate?: string; notAfter?: string; posture: { status: string }; claimUrl?: string }>(url, '/api/device-agent/enroll',
      { ...f, code, name: (name ?? facts.hostname).slice(0, 80), csr, agentVersion: AGENT_VERSION });
    this.state = { url, deviceId: r.deviceId, token: r.agentToken, keyPem, certPem: r.certificate, certNotAfter: r.notAfter, enrolledAt: new Date().toISOString(),
      ...(invokingUser() ? { browserUser: invokingUser() } : {}), ...(opts.browserCert === false ? { browserCertOff: true } : {}) };
    this.save();
    this.log('info', 'enrolled', { deviceId: r.deviceId, posture: r.posture.status, certificateUntil: r.notAfter });
    const browser = this.syncBrowserCert();
    // Re-enrolled: the earlier device's certificate must leave the browsers, or they may keep presenting it.
    if (before?.certPem && before.deviceId !== r.deviceId && this.browserStore && !before.browserCertOff) {
      try {
        for (const x of this.browserStore.remove({ deviceId: before.deviceId, certPem: before.certPem, user: before.browserUser })) {
          this.log(x.ok ? 'info' : 'warn', x.ok ? 'previous device certificate removed from browsers' : 'could not remove the previous device certificate from browsers', { store: x.store, detail: x.detail, previousDeviceId: before.deviceId });
        }
      } catch (e) { this.log('warn', 'could not remove the previous device certificate from browsers', { error: (e as Error).message }); }
    }
    return { deviceId: r.deviceId, posture: r.posture, facts, claimUrl: r.claimUrl, browser };
  }

  /** A fresh single-use link that binds a browser ON THIS MACHINE to this device. */
  async claimLink(): Promise<string> {
    const s = this.need();
    return (await this.post<{ claimUrl: string }>(s.url, '/api/device-agent/claim-link', {}, s.token)).claimUrl;
  }

  private need(): AgentState { if (!this.state) throw new AgentError('Not enrolled. Run: dnb-agent enroll --url <control plane> --code <code from your portal>', 0); return this.state; }

  async checkin() {
    const s = this.need();
    const { evidence, ...f } = await this.collect();
    const r = await this.post<{ status: string; failed?: string[] }>(s.url, '/api/device-agent/checkin', { ...f, agentVersion: AGENT_VERSION }, s.token);
    this.log('info', 'checked in', { posture: r.status, failed: r.failed, evidence });
    return r;
  }

  /** Renew (with a fresh key) when less than a third of the certificate lifetime remains. */
  async renewIfDue(now = Date.now(), force = false) {
    const s = this.need();
    if (!force && s.certNotAfter) {
      const left = new Date(s.certNotAfter).getTime() - now;
      const issued = s.certPem ? new x509.X509Certificate(s.certPem).notBefore.getTime() : now;
      const life = new Date(s.certNotAfter).getTime() - issued;
      if (left > life / 3) return false;
    }
    const { csr, ref: keyPem } = await this.keys.newKey(s.deviceId);
    const r = await this.post<{ certificate: string; notAfter: string }>(s.url, '/api/device-agent/certificate', { csr }, s.token);
    this.state = { ...s, keyPem, certPem: r.certificate, certNotAfter: r.notAfter };
    this.save();
    this.log('info', 'certificate renewed (new key)', { notAfter: r.notAfter });
    // Browsers get the new certificate too (the server accepts the previous one for 7 more days).
    this.syncBrowserCert(s.certPem);
    return true;
  }

  /** Check in now and then every `intervalMs`; stops when the credential is revoked. */
  async run(intervalMs = 5 * 60_000): Promise<void> {
    // Only a REAL revocation (the server says the credential is gone) stops the agent. A rejected
    // certificate, a suspended organization or a server error is retried, and a failed renewal never
    // blocks the check-in (the device would otherwise go stale).
    const fatal = (e: unknown) => e instanceof AgentError && e.status === 401 && (e.reason === 'DEVICE_CREDENTIAL_REVOKED' || e.reason === undefined);
    const tick = async () => {
      for (const [what, step] of [['renewal', () => this.renewIfDue()], ['check-in', () => this.checkin()]] as const) {
        try { await step(); }
        catch (e) {
          if (fatal(e)) { this.revoked = true; this.log('error', 'device credential revoked or device removed: enroll again from your portal', { error: (e as Error).message }); this.stop(); return; }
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
