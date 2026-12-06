import { connect, isIP, type Socket } from 'node:net';
import WebSocket from 'ws';
import { keepAlive } from '@dnb/shared/keepalive';
import { forbiddenAddress, guardedLookup, targetDenied } from './target-guard.ts';
import { accessSync, chmodSync, closeSync, constants as fsc, existsSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { join } from 'node:path';
import { hostname as osHostname } from 'node:os';
import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';

/**
 * Private-network connector.
 *
 *  - Outbound only: registers, heartbeats and long-polls the control plane over HTTPS. It never
 *    listens on a port, so private apps need no inbound exposure.
 *  - Least privilege: it only serves jobs for applications the control plane assigned to its
 *    connector group (refreshed on every heartbeat) and only to the exact host:port of that app.
 *    A compromised or confused broker cannot use it to scan the private network.
 *  - Credentials: the one-time enrollment token is exchanged for a connector secret and a client
 *    certificate for a key generated HERE (CSR; the private key never leaves the connector), stored in
 *    the state directory with 0600 permissions. The certificate lives 7 days; when a third is left the
 *    connector renews it with a NEW key, and the secret is rotated with it. Behind an ingress that
 *    checks client certificates (mTLS), the secret alone is not enough.
 */

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
async function newKeyAndCsr(cn: string) {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({ name: `CN=${cn.replace(/[,=+<>#;\\"]/g, '_')}`, keys, signingAlgorithm: ALG });
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
  return { csr: csr.toString('pem'), keyPem: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n` };
}
/** 401 reasons that mean the credential is gone (stop); any other 401 is a certificate problem (keep retrying). */
const REVOKED = new Set(['CONNECTOR_CREDENTIAL_REVOKED', undefined]);

export interface ConnectorOptions {
  controlPlaneUrl: string;
  enrollmentToken?: string;
  stateDir: string;
  name?: string;
  version?: string;
  log?: (level: 'info' | 'warn' | 'error', msg: string, extra?: Record<string, unknown>) => void;
  fetchImpl?: typeof fetch;
  pollWaitSeconds?: number;
  /** Allow plain http to a non-local control plane (container networks in local demos only). */
  allowInsecure?: boolean;
  /** Called once when the control plane rejects this connector's credential (revoked/deleted). */
  onRevoked?: () => void;
}

interface State { connectorId: string; secret: string; connectorGroupId: string; keyPem?: string; certPem?: string; certNotAfter?: string }
interface AssignedApp { id: string; host: string; port: number; protocol: string }
interface Job { id: string; kind: 'http' | 'probe'; appId: string; target: { host: string; port: number; protocol: string }; method?: string; path?: string; headers?: Record<string, string>; bodyB64?: string }

export const VERSION = '0.1.0';
const MAX_BODY = 10 * 1024 * 1024;
/** Per-stream receive window (flow control v2, see apps/api/src/services/streams.ts). */
const STREAM_WINDOW = 512 * 1024;

export class Connector {
  private state?: State;
  private apps = new Map<string, AssignedApp>();
  private running = false;
  private hbTimer?: NodeJS.Timeout;
  private hbInterval = 10;
  private ws?: WebSocket;
  private tcp = new Map<number, Socket>();
  /** Flow control v2 state per stream (only when the broker negotiated it with `win`). */
  private flow = new Map<number, { win: number; out: number; paused: boolean; inUnacked: number }>();
  readonly stats = { served: 0, rejected: 0, errors: 0, startedAt: Date.now() };
  private log: NonNullable<ConnectorOptions['log']>;
  private f: typeof fetch;

  private o: ConnectorOptions;
  constructor(o: ConnectorOptions) { this.o = o;
    this.log = o.log ?? ((level, msg, extra) => console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra })));
    this.f = o.fetchImpl ?? this.cpFetch;
    const u = new URL(o.controlPlaneUrl);
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1', '[::1]'].includes(u.hostname) && !o.allowInsecure) {
      throw new Error('Control plane URL must use https:// (plain http is only allowed for localhost development, or with DNB_ALLOW_INSECURE_CONTROL_PLANE=true on a private container network).');
    }
  }

  get id() { return this.state?.connectorId; }
  get assignedApps() { return [...this.apps.values()]; }

  private url(p: string) { return this.o.controlPlaneUrl.replace(/\/$/, '') + p; }
  private headers() { return { authorization: `Bearer ${this.state!.secret}`, 'content-type': 'application/json', 'user-agent': `dnb-connector/${this.o.version ?? VERSION}` }; }
  private statePath() { return join(this.o.stateDir, 'connector.json'); }
  /** Atomic, 0600, never following a planted symlink: a torn write would lose the only credential. */
  private save(state: State) {
    const f = this.statePath(); const tmp = `${f}.tmp`;
    try { unlinkSync(tmp); } catch { /* not there */ }
    const fd = openSync(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    try { writeSync(fd, JSON.stringify(state)); } finally { closeSync(fd); }
    renameSync(tmp, f);
    chmodSync(f, 0o600);
  }
  private tls() { return this.state?.certPem && this.state.keyPem ? { cert: this.state.certPem, key: this.state.keyPem } : {}; }

  /** fetch() that presents this connector's client certificate (the global fetch can't). */
  private cpFetch: typeof fetch = (input, init = {}) => new Promise<Response>((resolve, reject) => {
    const u = new URL(String(input));
    const secure = u.protocol === 'https:';
    const req = (secure ? httpsRequest : httpRequest)(u, { method: init.method ?? 'GET', headers: init.headers as Record<string, string>, signal: init.signal ?? undefined, ...(secure ? this.tls() : {}) }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (d: Buffer) => chunks.push(d));
      res.on('error', reject);
      res.on('end', () => {
        const status = res.statusCode ?? 502;
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) for (const one of [v].flat()) headers.append(k, one);
        resolve(new Response([204, 205, 304].includes(status) ? null : Buffer.concat(chunks), { status, headers }));
      });
    });
    req.on('error', reject);
    req.end(init.body as string | undefined);
  });

  /** A 401: stop only when the credential itself is gone; a certificate problem is logged and retried. */
  private async unauthorized(r: Response, where: string): Promise<boolean> {
    const reason = ((await r.json().catch(() => ({}))) as { error?: { details?: { reason?: string } } }).error?.details?.reason;
    if (REVOKED.has(reason)) { this.revoked(where); return true; }
    this.log('error', 'control plane rejected this connector\'s client certificate; will retry', { where, reason });
    return false;
  }

  private renewRetryAt = 0;
  /** The server says we still use the previous credential: renew now, whatever the certificate's age. */
  private renewNow = false;
  /** Get a certificate (older connectors have none), or renew it with a NEW key when a third of its life is left. */
  async renewIfDue(now = Date.now(), force = false): Promise<boolean> {
    const s = this.state;
    if (!s || now < this.renewRetryAt) return false;
    if (!force && !this.renewNow && s.certPem && s.certNotAfter) {
      const notAfter = new Date(s.certNotAfter).getTime();
      const life = notAfter - new x509.X509Certificate(s.certPem).notBefore.getTime();
      if (notAfter - now > life / 3) return false;
    }
    const { csr, keyPem } = await newKeyAndCsr(s.connectorId);
    const r = await this.f(this.url('/connector/v1/certificate'), { method: 'POST', headers: this.headers(), body: JSON.stringify({ csr }), signal: AbortSignal.timeout(15_000) });
    if (r.status === 404) { this.renewRetryAt = now + 3_600_000; this.log('warn', 'control plane does not issue connector certificates yet (older version); using the secret only'); return false; }
    if (r.status === 401) { await this.unauthorized(r, 'certificate renewal'); return false; }
    if (!r.ok) throw new Error(`certificate renewal HTTP ${r.status}`);
    const b = await r.json() as { certificate: string; notAfter: string; secret: string };
    // Save BEFORE switching: if the save fails, keep using the old pair (the server still accepts it), so a
    // restart can never find an old secret on disk that the server has already dropped.
    const next: State = { ...s, secret: b.secret, keyPem, certPem: b.certificate, certNotAfter: b.notAfter };
    this.save(next);
    this.state = next;
    this.renewNow = false;
    this.log('info', s.certPem ? 'certificate renewed (new key) and secret rotated' : 'certificate issued', { notAfter: b.notAfter });
    return true;
  }

  async ensureRegistered(): Promise<void> {
    if (existsSync(this.statePath())) {
      this.state = JSON.parse(readFileSync(this.statePath(), 'utf8')) as State;
      return;
    }
    if (!this.o.enrollmentToken) throw new Error('No saved credential and no enrollment token. Generate one in the admin console (Connectors → Deploy connector).');
    // Before spending the token: a state directory we can't write to would lose the credential it buys.
    mkdirSync(this.o.stateDir, { recursive: true, mode: 0o700 });
    accessSync(this.o.stateDir, fsc.W_OK);
    const { csr, keyPem } = await newKeyAndCsr(this.o.name ?? osHostname());
    const r = await this.f(this.url('/connector/v1/register'), {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: this.o.enrollmentToken, name: this.o.name, hostname: osHostname(), version: this.o.version ?? VERSION, csr }),
    });
    const body = await r.json().catch(() => ({})) as { connectorId?: string; secret?: string; connectorGroupId?: string; heartbeatIntervalSeconds?: number; certificate?: string; notAfter?: string; error?: { message: string } };
    if (r.status !== 201 || !body.secret) throw new Error(`Registration failed: ${body.error?.message ?? `HTTP ${r.status}`}`);
    this.state = { connectorId: body.connectorId!, secret: body.secret, connectorGroupId: body.connectorGroupId!, ...(body.certificate ? { keyPem, certPem: body.certificate, certNotAfter: body.notAfter } : {}) };
    this.save(this.state);
    this.log('info', 'registered with control plane', { connectorId: this.state.connectorId, certificateUntil: body.notAfter });
  }

  async heartbeat(): Promise<boolean> {
    try {
      const r = await this.f(this.url('/connector/v1/heartbeat'), {
        method: 'POST', headers: this.headers(),
        body: JSON.stringify({ version: this.o.version ?? VERSION, hostname: osHostname(), metrics: { served: this.stats.served, rejected: this.stats.rejected, errors: this.stats.errors, uptimeSeconds: Math.round((Date.now() - this.stats.startedAt) / 1000) } }),
        signal: AbortSignal.timeout(10_000),
      });
      if (r.status === 401) { await this.unauthorized(r, 'heartbeat'); return false; }
      if (!r.ok) { this.log('warn', 'heartbeat failed', { status: r.status }); return false; }
      const body = await r.json() as { apps: AssignedApp[]; heartbeatIntervalSeconds: number; renewCredential?: boolean };
      if (body.renewCredential) this.renewNow = true;
      this.apps = new Map(body.apps.map((a) => [a.id, a]));
      this.hbInterval = body.heartbeatIntervalSeconds ?? 10;
      return true;
    } catch (e) {
      this.log('warn', 'control plane unreachable', { error: (e as Error).message });
      return false;
    }
  }

  async start(): Promise<void> {
    await this.ensureRegistered();
    this.running = true;
    await this.renew();
    await this.heartbeat();
    const beat = async () => { if (!this.running) return; await this.renew(); await this.heartbeat(); this.hbTimer = setTimeout(beat, this.hbInterval * 1000); };
    this.hbTimer = setTimeout(beat, this.hbInterval * 1000);
    void this.pollLoop();
    this.connectStream();
    this.log('info', 'connector running', { connectorId: this.id, apps: this.apps.size });
  }

  /** A failed renewal never stops the connector: the current certificate is still valid for days. */
  private async renew() {
    try { await this.renewIfDue(); }
    catch (e) {
      this.renewRetryAt = Date.now() + 60_000; // at most once a minute (the endpoint is rate-limited)
      this.log('warn', 'certificate renewal failed, will retry', { error: (e as Error).message });
    }
  }

  private revokedOnce = false;
  /** The credential is gone: stop serving, and tell the host process (which exits, so it's visible). */
  private revoked(where: string) {
    if (this.revokedOnce) return; this.revokedOnce = true;
    this.log('error', 'connector credential rejected (revoked or deleted): stopping. If this is not a suspended organization, enroll again: delete the saved credential and start with a new token.', { where, savedCredential: this.statePath() });
    this.stop();
    this.o.onRevoked?.();
  }

  stop() {
    this.running = false;
    if (this.hbTimer) clearTimeout(this.hbTimer);
    this.ws?.close();
    for (const s of this.tcp.values()) s.destroy();
    this.tcp.clear();
  }

  // ---- Streaming tunnel for native TCP apps (SSH, databases, Kubernetes) ------------------------
  /** One persistent outbound WebSocket; many TCP streams multiplexed over it. Reconnects with backoff. */
  private connectStream(attempt = 0) {
    if (!this.running) return;
    const url = this.url('/connector/v1/stream').replace(/^http/, 'ws');
    const ws = new WebSocket(url, { headers: { authorization: `Bearer ${this.state!.secret}`, 'user-agent': `dnb-connector/${this.o.version ?? VERSION}` }, handshakeTimeout: 15_000, ...(url.startsWith('wss:') ? this.tls() : {}) });
    this.ws = ws;
    keepAlive(ws);
    ws.on('open', () => { attempt = 0; this.log('info', 'stream channel connected'); });
    ws.on('message', (data, isBinary) => void this.onStreamMessage(ws, data as Buffer, isBinary));
    ws.on('close', (code) => {
      for (const s of this.tcp.values()) s.destroy();
      this.tcp.clear(); this.flow.clear();
      if (!this.running) return;
      if (code === 4401) { this.revoked('stream channel'); return; }
      if (code === 4495) this.log('error', 'control plane rejected this connector\'s client certificate on the stream channel; will retry');
      const wait = Math.min(30_000, 500 * 2 ** attempt);
      this.log('warn', 'stream channel closed, reconnecting', { code, retryMs: wait });
      setTimeout(() => this.connectStream(attempt + 1), wait);
    });
    ws.on('error', () => undefined); // 'close' follows and handles reconnection
  }

  private async onStreamMessage(ws: WebSocket, data: Buffer, isBinary: boolean) {
    if (isBinary) {
      if (data.length < 4) return;
      const sid = data.readUInt32BE(0);
      const sock = this.tcp.get(sid);
      if (!sock) return;
      const fm = this.flow.get(sid);
      const payload = data.subarray(4);
      if (fm) {
        // v2: acknowledge once the bytes are handed to the app; the broker stops at our window, so a
        // slow app only stalls its own stream, never the shared channel.
        sock.write(payload, () => {
          fm.inUnacked += payload.length;
          if (fm.inUnacked >= STREAM_WINDOW / 4 && ws.readyState === ws.OPEN) { ws.send(JSON.stringify({ t: 'ack', sid, n: fm.inUnacked })); fm.inUnacked = 0; }
        });
      } else if (!sock.write(payload)) ws.pause?.(); // legacy broker: channel-level backpressure
      return;
    }
    let m: { t?: string; sid?: number; appId?: string; host?: string; port?: number; win?: number; n?: number } | null;
    try { m = JSON.parse(String(data)); } catch { return; }
    if (typeof m?.sid !== 'number') return;
    const sid = m.sid;
    const send = (o: object) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(o)); };
    // destroySoon: bytes already handed over (the end of an upload) still reach the app before it closes.
    if (m.t === 'close') { this.tcp.get(sid)?.destroySoon(); this.tcp.delete(sid); this.flow.delete(sid); return; }
    if (m.t === 'ack') {
      const fm = this.flow.get(sid);
      if (fm && typeof m.n === 'number' && m.n > 0) {
        fm.out = Math.max(0, fm.out - m.n);
        if (fm.paused && fm.out < fm.win) { fm.paused = false; this.tcp.get(sid)?.resume(); }
      }
      return;
    }
    if (m.t !== 'open') return;
    const job = { id: String(sid), kind: 'probe' as const, appId: String(m.appId), target: { host: String(m.host), port: Number(m.port), protocol: 'tcp' } };
    let deny = this.authorize(job);
    if (deny) { await this.heartbeat(); deny = this.authorize(job); } // app may have been assigned seconds ago
    deny ??= await targetDenied(job.target.host);
    if (deny) {
      this.stats.rejected++;
      this.log('warn', 'rejected stream', { sid, appId: m.appId, reason: deny });
      return send({ t: 'error', sid, msg: `connector refused: ${deny}` });
    }
    const sock = connect({ host: job.target.host, port: job.target.port, lookup: guardedLookup });
    sock.setNoDelay(true);
    sock.setTimeout(10_000, () => { if (!this.tcp.has(sid)) { sock.destroy(); send({ t: 'error', sid, msg: 'connection timed out' }); } });
    const peerWin = typeof m.win === 'number' && m.win > 0 ? Math.min(Math.max(m.win, 64 * 1024), 16 * 1024 * 1024) : 0;
    const fm = peerWin ? { win: peerWin, out: 0, paused: false, inUnacked: 0 } : undefined;
    sock.once('connect', () => {
      if (ws.readyState !== ws.OPEN) { sock.destroy(); return; } // the channel went away while we dialled
      sock.setTimeout(0); this.tcp.set(sid, sock); this.stats.served++;
      if (fm) this.flow.set(sid, fm);
      send(fm ? { t: 'opened', sid, win: STREAM_WINDOW } : { t: 'opened', sid });
    });
    sock.on('data', (chunk) => {
      if (ws.readyState !== ws.OPEN) return;
      const header = Buffer.alloc(4); header.writeUInt32BE(sid);
      ws.send(Buffer.concat([header, chunk]));
      if (fm) { fm.out += chunk.length; if (fm.out >= fm.win && !fm.paused) { fm.paused = true; sock.pause(); } }
      // Channel-level cap as well (protects the shared socket's memory in every mode).
      if (ws.bufferedAmount > 4 * 1024 * 1024) { sock.pause(); const t = setInterval(() => { if (ws.readyState !== ws.OPEN || ws.bufferedAmount < 1024 * 1024) { clearInterval(t); if (!fm?.paused) sock.resume(); } }, 20); }
    });
    sock.on('drain', () => ws.resume?.());
    sock.on('error', (e: NodeJS.ErrnoException) => {
      if (!this.tcp.has(sid)) send({ t: 'error', sid, msg: e.code === 'ECONNREFUSED' ? 'connection refused' : e.code === 'ENOTFOUND' ? 'hostname not found (DNS)' : e.message });
    });
    sock.on('close', () => { this.flow.delete(sid); if (this.tcp.delete(sid)) send({ t: 'close', sid }); });
  }

  private async pollLoop() {
    let backoff = 500;
    while (this.running) {
      try {
        const r = await this.f(this.url(`/connector/v1/poll?wait=${this.o.pollWaitSeconds ?? 25}`), { headers: this.headers(), signal: AbortSignal.timeout(((this.o.pollWaitSeconds ?? 25) + 10) * 1000) });
        if (r.status === 401) { if (await this.unauthorized(r, 'poll')) break; throw new Error('client certificate rejected'); }
        if (!r.ok) throw new Error(`poll HTTP ${r.status}`);
        backoff = 500;
        const { jobs } = await r.json() as { jobs: Job[] };
        for (const j of jobs) void this.handle(j);
      } catch (e) {
        if (!this.running) break;
        this.log('warn', 'poll failed, retrying', { error: (e as Error).message, retryMs: backoff });
        await new Promise((res) => setTimeout(res, backoff));
        backoff = Math.min(backoff * 2, 30_000);
      }
    }
  }

  /** Allowlist enforcement: job must reference an assigned app and its exact target. */
  authorize(j: Job): string | null {
    const a = this.apps.get(j.appId);
    if (!a) return 'application is not assigned to this connector group';
    if (a.host !== j.target.host || Number(a.port) !== Number(j.target.port)) return 'target does not match the assigned application address';
    return null;
  }

  async handle(j: Job): Promise<void> {
    let deny = this.authorize(j);
    // The app may have been created or retargeted since the last heartbeat (e.g. "Test connectivity"
    // right after saving it in the wizard): refresh the allowlist once before refusing.
    if (deny) { await this.heartbeat(); deny = this.authorize(j); }
    deny ??= await targetDenied(j.target.host);
    let result: Record<string, unknown>;
    if (deny) {
      this.stats.rejected++;
      this.log('warn', 'rejected job', { jobId: j.id, appId: j.appId, reason: deny });
      result = { ok: false, error: `connector refused: ${deny}` };
    } else if (j.kind === 'probe') {
      result = await probe(j.target.host, j.target.port);
    } else {
      result = await this.forward(j);
    }
    try {
      let r = await this.f(this.url(`/connector/v1/respond/${encodeURIComponent(j.id)}`), { method: 'POST', headers: this.headers(), body: JSON.stringify(result), signal: AbortSignal.timeout(15_000) });
      if (r.status === 413) {
        // Tell the broker instead of leaving the user waiting for a timeout.
        r = await this.f(this.url(`/connector/v1/respond/${encodeURIComponent(j.id)}`), { method: 'POST', headers: this.headers(), body: JSON.stringify({ ok: false, error: 'response too large for the tunnel' }), signal: AbortSignal.timeout(15_000) });
      }
      if (!r.ok) { this.stats.errors++; this.log('warn', 'control plane rejected job response', { jobId: j.id, status: r.status }); }
    } catch (e) { this.stats.errors++; this.log('warn', 'failed to deliver response', { jobId: j.id, error: (e as Error).message }); }
  }

  private async forward(j: Job): Promise<Record<string, unknown>> {
    const scheme = j.target.protocol === 'https' ? 'https' : 'http';
    const started = Date.now();
    try {
      // Plain http(s) with the guarded lookup: the address actually dialled is re-checked (no DNS
      // rebinding to metadata), and the body is capped while streaming (never buffered unbounded).
      const body = j.bodyB64 && !['GET', 'HEAD'].includes(j.method ?? 'GET') ? Buffer.from(j.bodyB64, 'base64') : undefined;
      const res = await upstreamRequest(scheme, j.target.host, Number(j.target.port), j.path ?? '/', j.method ?? 'GET', j.headers ?? {}, body, 15_000, MAX_BODY);
      if (res === 'too_large') return { ok: false, error: 'response too large for the tunnel (10 MiB limit)' };
      const headers: Record<string, string> = {}; const setCookies: string[] = [];
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (k === 'set-cookie') setCookies.push(...([] as string[]).concat(v)); // every cookie, not just the first
        else headers[k] = Array.isArray(v) ? v.join(', ') : v;
      }
      this.stats.served++;
      return { ok: true, status: res.status, headers, setCookies, bodyB64: res.body.toString('base64'), latencyMs: Date.now() - started };
    } catch (e) {
      this.stats.errors++;
      return { ok: false, error: (e as Error).name === 'TimeoutError' ? 'upstream timed out' : `upstream unreachable (${(e as Error).message})` };
    }
  }
}

export function probe(host: string, port: number, timeoutMs = 5000): Promise<{ ok: boolean; latencyMs?: number; error?: string }> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    // net.connect skips `lookup` for IP literals, so check those explicitly.
    const bare = host.replace(/^\[|\]$/g, '');
    if (isIP(bare) && forbiddenAddress(bare)) return resolve({ ok: false, error: 'connector refused: link-local/metadata address' });
    const s = connect({ host, port, lookup: guardedLookup });
    const done = (r: { ok: boolean; latencyMs?: number; error?: string }) => { s.destroy(); resolve(r); };
    s.setTimeout(timeoutMs, () => done({ ok: false, error: 'connection timed out' }));
    s.once('connect', () => done({ ok: true, latencyMs: Date.now() - t0 }));
    s.once('error', (e: NodeJS.ErrnoException) => done({ ok: false, error: e.code === 'ECONNREFUSED' ? 'connection refused' : e.code === 'ENOTFOUND' ? 'hostname not found (DNS)' : e.message }));
  });
}

/** One upstream HTTP request through the guarded DNS lookup, with a streaming size cap. */
function upstreamRequest(scheme: 'http' | 'https', host: string, port: number, path: string, method: string, headers: Record<string, string>, body: Buffer | undefined, timeoutMs: number, maxBytes: number):
  Promise<{ status: number; headers: IncomingHttpHeaders; body: Buffer } | 'too_large'> {
  // The path goes out EXACTLY as the broker signed and logged it: no URL parsing (which would turn
  // `/a/%2e%2e/admin` into `/admin`).
  const hostname = host.replace(/^\[|\]$/g, '');
  return new Promise((resolve, reject) => {
    const req = (scheme === 'https' ? httpsRequest : httpRequest)({ hostname, port, path, method, headers, lookup: guardedLookup, timeout: timeoutMs, ...(scheme === 'https' ? { servername: isIP(hostname) ? undefined : hostname } : {}) }, (res) => {
      const chunks: Buffer[] = []; let n = 0;
      res.on('data', (c: Buffer) => {
        n += c.length;
        if (n > maxBytes) { res.destroy(); req.destroy(); resolve('too_large'); return; }
        chunks.push(c);
      });
      res.on('end', () => resolve({ status: res.statusCode ?? 502, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('upstream timed out'), { name: 'TimeoutError' })));
    req.on('error', reject);
    req.end(body);
  });
}
