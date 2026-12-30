import { connect, isIP, type Socket } from 'node:net';
import WebSocket from 'ws';
import { keepAlive } from '@dnb/shared/keepalive';
import { forbiddenAddress, guardedLookup, onOwnList, ownList, targetDenied } from './target-guard.ts';
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsc,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { createHash, sign, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { join } from 'node:path';
import { hostname as osHostname } from 'node:os';
import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';

/**
 * Private-network connector.
 *
 *  - Outbound only: registers, heartbeats and long-polls the control plane over HTTPS. It never
 *    listens on a port, so private apps need no inbound exposure.
 *  - Least privilege: it only serves jobs for applications the control plane assigned to its
 *    connector group (refreshed on every heartbeat) and only to the exact host:port of that app, so a confused
 *    broker (a bug that sends a job to the wrong group or address) can't reach anything else. The list itself comes
 *    from the control plane: one that is compromised can add any address, and only the local guard
 *    (target-guard.ts: cloud metadata, link-local, loopback by name) still holds. Limit what the connector's
 *    network can reach (firewall, its own subnet) to the apps it serves.
 *  - Credentials: the one-time enrollment token is exchanged for a connector secret and a client
 *    certificate for a key generated HERE (CSR; the private key never leaves the connector), stored in
 *    the state directory with 0600 permissions. The certificate lives 7 days; when a third is left the
 *    connector renews it with a NEW key, and the secret is rotated with it. Behind an ingress that
 *    checks client certificates (mTLS), the secret alone is not enough.
 */

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
export async function newKeyAndCsr(cn: string) {
  const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: `CN=${cn.replace(/[,=+<>#;\\"]/g, '_')}`,
    keys,
    signingAlgorithm: ALG,
  });
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
  return {
    csr: csr.toString('pem'),
    keyPem: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`,
  };
}
/** Is a 401 a revocation (stop for good)? Only when the control plane says so; a 401 from a proxy, WAF or maintenance page: retry. */
export const isRevocation = (body: { error?: { code?: string; details?: { reason?: string } } }) =>
  body.error?.details?.reason === 'CONNECTOR_CREDENTIAL_REVOKED';

export interface ConnectorOptions {
  controlPlaneUrl: string;
  enrollmentToken?: string;
  stateDir: string;
  name?: string;
  version?: string;
  log?: (level: 'info' | 'warn' | 'error', msg: string, extra?: Record<string, unknown>) => void;
  fetchImpl?: typeof fetch;
  pollWaitSeconds?: number;
  /** Requests that came by asking (long polling) and are worked on at the same time. */
  maxJobs?: number;
  /** Connections to apps that may be open at once. */
  maxStreams?: number;
  /** Allow plain http to a non-local control plane (container networks in local demos only). */
  allowInsecure?: boolean;
  /** Called once when the control plane rejects this connector's credential (revoked/deleted). */
  onRevoked?: () => void;
}

interface State {
  connectorId: string;
  secret: string;
  connectorGroupId: string;
  keyPem?: string;
  certPem?: string;
  certNotAfter?: string;
}
interface AssignedApp {
  id: string;
  host: string;
  port: number;
  protocol: string;
}
interface Job {
  id: string;
  kind: 'http' | 'probe';
  appId: string;
  target: { host: string; port: number; protocol: string };
  method?: string;
  path?: string;
  headers?: Record<string, string>;
  bodyB64?: string;
}

export const VERSION = '0.1.0';
const MAX_BODY = 10 * 1024 * 1024;
const MAX_JOBS = 32;
const MAX_STREAMS = 4096;
/** The largest answer is a request for an app: up to 1 MB of content (as base64) and its headers. */
export const MAX_CONTROL_ANSWER = 4 * 1024 * 1024;
const CONTROL_TIMEOUT_MS = 60_000;
/** Per-stream receive window (flow control, see apps/api/src/services/streams.ts). */
const STREAM_WINDOW = 512 * 1024;

export class Connector {
  private state?: State;
  private apps = new Map<string, AssignedApp>();
  private running = false;
  private hbTimer?: NodeJS.Timeout;
  private hbInterval = 10;
  private ws?: WebSocket;
  private tcp = new Map<number, Socket>();
  /** Flow control state per stream. */
  private flow = new Map<number, { win: number; out: number; paused: boolean; inUnacked: number }>();
  readonly stats = { served: 0, rejected: 0, errors: 0, streamsRefused: 0, startedAt: Date.now() };
  private log: NonNullable<ConnectorOptions['log']>;
  private f: typeof fetch;

  private o: ConnectorOptions;
  constructor(o: ConnectorOptions) {
    this.o = o;
    this.log =
      o.log ??
      ((level, msg, extra) => console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, ...extra })));
    this.f = o.fetchImpl ?? this.cpFetch;
    const u = new URL(o.controlPlaneUrl);
    if (
      u.protocol !== 'https:' &&
      !['localhost', '127.0.0.1', '::1', '[::1]'].includes(u.hostname) &&
      !o.allowInsecure
    ) {
      throw new Error(
        'Control plane URL must use https:// (plain http is only allowed for localhost development, or with DNB_ALLOW_INSECURE_CONTROL_PLANE=true on a private container network).',
      );
    }
  }

  get id() {
    return this.state?.connectorId;
  }
  get assignedApps() {
    return [...this.apps.values()];
  }

  private url(p: string) {
    return this.o.controlPlaneUrl.replace(/\/$/, '') + p;
  }
  private headers() {
    return {
      authorization: `Bearer ${this.state!.secret}`,
      'content-type': 'application/json',
      'user-agent': `dnb-connector/${this.o.version ?? VERSION}`,
    };
  }
  private statePath() {
    return join(this.o.stateDir, 'connector.json');
  }
  /** Atomic, 0600, never following a planted symlink: a torn write, or a power cut, would lose the only credential. */
  private save(state: State) {
    const f = this.statePath();
    const tmp = `${f}.tmp`;
    try {
      unlinkSync(tmp);
    } catch {
      /* not there */
    }
    const fd = openSync(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
    try {
      writeSync(fd, JSON.stringify(state));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, f);
    chmodSync(f, 0o600);
  }
  /**
   * Never resumes a TLS session: one made before the ingress asked for client certificates would go on without ours, and the
   * control plane would refuse us until a restart.
   */
  private agent = new HttpsAgent({ keepAlive: true, timeout: 5_000, maxCachedSessions: 0 });
  private certExpired(now = Date.now()) {
    return !!this.state?.certNotAfter && new Date(this.state.certNotAfter).getTime() <= now;
  }
  /**
   * The certificate ended while this connector was off. It can't be shown any more (an ingress refuses the whole connection,
   * before the control plane could say anything), so the renewal carries it, with its key's signature over the new request.
   */
  private renewalProof(csr: string): Record<string, string> {
    const s = this.state!;
    if (!s.certPem || !s.keyPem || !this.certExpired()) return {};
    const at = String(Math.floor(Date.now() / 1000));
    const hash = createHash('sha256').update(csr).digest('hex');
    return {
      'x-dnb-renewal-cert': encodeURIComponent(s.certPem),
      'x-dnb-renewal-proof': `${at}.${hash}.${sign('sha256', Buffer.from(`dnb-renewal\n${at}\n${hash}`), s.keyPem).toString('base64url')}`,
    };
  }
  private tls() {
    return this.state?.certPem && this.state.keyPem && !this.certExpired()
      ? { cert: this.state.certPem, key: this.state.keyPem }
      : {};
  }

  /** fetch() that presents this connector's client certificate (the global fetch can't). */
  private cpFetch: typeof fetch = (input, init = {}) =>
    new Promise<Response>((resolve, reject) => {
      const u = new URL(String(input));
      const secure = u.protocol === 'https:';
      const req = (secure ? httpsRequest : httpRequest)(
        u,
        {
          method: init.method ?? 'GET',
          headers: init.headers as Record<string, string>,
          signal: init.signal ?? AbortSignal.timeout(CONTROL_TIMEOUT_MS),
          ...(secure ? { agent: this.agent, ...this.tls() } : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (d: Buffer) => {
            size += d.length;
            if (size > MAX_CONTROL_ANSWER) res.destroy(new Error('the answer of the control plane is too large'));
            else chunks.push(d);
          });
          res.on('error', reject);
          res.on('end', () => {
            const status = res.statusCode ?? 502;
            const headers = new Headers();
            for (const [k, v] of Object.entries(res.headers))
              if (v !== undefined) for (const one of [v].flat()) headers.append(k, one);
            resolve(new Response([204, 205, 304].includes(status) ? null : Buffer.concat(chunks), { status, headers }));
          });
        },
      );
      req.on('error', reject);
      req.end(init.body as string | undefined);
    });

  /** A 401: stop only when the credential itself is gone; a certificate problem is logged and retried. */
  private async unauthorized(r: Response, where: string): Promise<boolean> {
    const body = (await r.json().catch(() => ({}))) as { error?: { code?: string; details?: { reason?: string } } };
    if (isRevocation(body)) {
      this.revoked(where);
      return true;
    }
    const reason = body.error?.details?.reason;
    this.log(
      'error',
      reason
        ? "control plane rejected this connector's client certificate; will retry"
        : 'got a 401 that is not from the control plane (proxy?); will retry',
      { where, reason },
    );
    return false;
  }

  private renewRetryAt = 0;
  /** The server says we still use the previous credential: renew now, whatever the certificate's age. */
  private renewNow = false;
  /** Get the first certificate, or renew it with a NEW key when a third of its life is left. */
  async renewIfDue(now = Date.now(), force = false): Promise<boolean> {
    const s = this.state;
    if (!s || now < this.renewRetryAt) return false;
    if (!force && !this.renewNow && s.certPem && s.certNotAfter) {
      const notAfter = new Date(s.certNotAfter).getTime();
      const life = notAfter - new x509.X509Certificate(s.certPem).notBefore.getTime();
      if (notAfter - now > life / 3) return false;
    }
    const { csr, keyPem } = await newKeyAndCsr(s.connectorId);
    const r = await this.f(this.url('/connector/v1/certificate'), {
      method: 'POST',
      headers: { ...this.headers(), ...this.renewalProof(csr) },
      body: JSON.stringify({ csr }),
      signal: AbortSignal.timeout(15_000),
    });
    if (r.status === 401) {
      await this.unauthorized(r, 'certificate renewal');
      return false;
    }
    if (!r.ok) throw new Error(`certificate renewal HTTP ${r.status}`);
    const b = (await r.json()) as { certificate: string; notAfter: string; secret: string };
    // Save BEFORE switching: if the save fails, keep using the old pair (the server still accepts it), so a
    // restart can never find an old secret on disk that the server has already dropped.
    const next: State = { ...s, secret: b.secret, keyPem, certPem: b.certificate, certNotAfter: b.notAfter };
    this.save(next);
    this.state = next;
    this.renewNow = false;
    // The stream channel was opened with the old secret and would end with it: show the new one there.
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ t: 'auth', secret: b.secret }));
    this.log('info', s.certPem ? 'certificate renewed (new key) and secret rotated' : 'certificate issued', {
      notAfter: b.notAfter,
    });
    return true;
  }

  async ensureRegistered(): Promise<void> {
    if (existsSync(this.statePath())) {
      this.state = JSON.parse(readFileSync(this.statePath(), 'utf8')) as State;
      return;
    }
    if (!this.o.enrollmentToken)
      throw new Error(
        'No saved credential and no enrollment token. Generate one in the admin console (Connectors → Deploy connector).',
      );
    // Before spending the token: a state directory we can't write to would lose the credential it buys.
    mkdirSync(this.o.stateDir, { recursive: true, mode: 0o700 });
    accessSync(this.o.stateDir, fsc.W_OK);
    const { csr, keyPem } = await newKeyAndCsr(this.o.name ?? osHostname());
    const r = await this.f(this.url('/connector/v1/register'), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        token: this.o.enrollmentToken,
        name: this.o.name,
        hostname: osHostname(),
        version: this.o.version ?? VERSION,
        csr,
      }),
      signal: AbortSignal.timeout(30_000),
    });
    const body = (await r.json().catch(() => ({}))) as {
      connectorId?: string;
      secret?: string;
      connectorGroupId?: string;
      heartbeatIntervalSeconds?: number;
      certificate?: string;
      notAfter?: string;
      error?: { message: string };
    };
    if (r.status !== 201 || !body.secret)
      throw new Error(`Registration failed: ${body.error?.message ?? `HTTP ${r.status}`}`);
    this.state = {
      connectorId: body.connectorId!,
      secret: body.secret,
      connectorGroupId: body.connectorGroupId!,
      ...(body.certificate ? { keyPem, certPem: body.certificate, certNotAfter: body.notAfter } : {}),
    };
    this.save(this.state);
    this.log('info', 'registered with control plane', {
      connectorId: this.state.connectorId,
      certificateUntil: body.notAfter,
    });
  }

  async heartbeat(): Promise<boolean> {
    try {
      const r = await this.f(this.url('/connector/v1/heartbeat'), {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({
          version: this.o.version ?? VERSION,
          hostname: osHostname(),
          metrics: {
            served: this.stats.served,
            rejected: this.stats.rejected,
            errors: this.stats.errors,
            streams: this.sockets.size,
            streamsRefused: this.stats.streamsRefused,
            ownList: ownList()?.size ?? 0, // entries of DNB_ALLOWED_TARGETS; 0: no limit of its own
            uptimeSeconds: Math.round((Date.now() - this.stats.startedAt) / 1000),
          },
        }),
        signal: AbortSignal.timeout(10_000),
      });
      if (r.status === 401) {
        await this.unauthorized(r, 'heartbeat');
        return false;
      }
      if (!r.ok) {
        this.log('warn', 'heartbeat failed', { status: r.status });
        return false;
      }
      const body = (await r.json()) as {
        apps: AssignedApp[];
        heartbeatIntervalSeconds: number;
        renewCredential?: boolean;
      };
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
    const beat = async () => {
      if (!this.running) return;
      await this.renew();
      await this.heartbeat();
      this.hbTimer = setTimeout(beat, this.hbInterval * 1000);
    };
    this.hbTimer = setTimeout(beat, this.hbInterval * 1000);
    void this.pollLoop();
    this.connectStream();
    this.log('info', 'connector running', { connectorId: this.id, apps: this.apps.size });
  }

  /** A failed renewal never stops the connector: the current certificate is still valid for days. */
  private async renew() {
    try {
      await this.renewIfDue();
    } catch (e) {
      this.renewRetryAt = Date.now() + 60_000; // at most once a minute (the endpoint is rate-limited)
      this.log('warn', 'certificate renewal failed, will retry', { error: (e as Error).message });
    }
  }

  private revokedOnce = false;
  /** The credential is gone: stop serving, and tell the host process (which exits, so it's visible). */
  private revoked(where: string) {
    if (this.revokedOnce) return;
    this.revokedOnce = true;
    this.log(
      'error',
      'connector credential rejected (revoked or deleted): stopping. If this is not a suspended organization, enroll again: delete the saved credential and start with a new token.',
      { where, savedCredential: this.statePath() },
    );
    this.stop();
    this.o.onRevoked?.();
  }

  stop() {
    this.running = false;
    this.roomAgain?.();
    if (this.hbTimer) clearTimeout(this.hbTimer);
    this.ws?.close();
    this.dropStreams();
  }
  /**
   * The channel is gone, and with it everybody who wanted these: the open ones, and those that are still dialling. One that was closed
   * properly and is handing over its last bytes goes on: the app was promised them.
   */
  private dropStreams() {
    for (const s of [...this.tcp.values(), ...this.dialling]) s.destroy();
    this.tcp.clear();
    this.dialling.clear();
    this.flow.clear();
  }

  // ---- Streaming tunnel for native TCP apps (SSH, databases, Kubernetes) ------------------------
  /** One persistent outbound WebSocket; many TCP streams multiplexed over it. Reconnects with backoff. */
  private connectStream(attempt = 0) {
    if (!this.running) return;
    const url = this.url('/connector/v1/stream').replace(/^http/, 'ws');
    const ws = new WebSocket(url, {
      headers: {
        authorization: `Bearer ${this.state!.secret}`,
        'user-agent': `dnb-connector/${this.o.version ?? VERSION}`,
      },
      handshakeTimeout: 15_000,
      // As the control plane's own limit. Nothing is compressed: mostly it is encrypted already, and a small message can't grow.
      maxPayload: 1024 * 1024,
      perMessageDeflate: false,
      ...(url.startsWith('wss:') ? this.tls() : {}),
    });
    this.ws = ws;
    keepAlive(ws);
    let openedAt = 0;
    ws.on('open', () => {
      openedAt = Date.now();
      this.log('info', 'stream channel connected');
    });
    ws.on('message', (data, isBinary) => void this.onStreamMessage(ws, data as Buffer, isBinary));
    ws.on('close', (code) => {
      this.dropStreams();
      if (!this.running) return;
      if (code === 4401) {
        this.revoked('stream channel');
        return;
      }
      if (code === 4495)
        this.log(
          'error',
          "control plane rejected this connector's client certificate on the stream channel; will retry",
        );
      // An open socket proves nothing yet: the control plane checks the credential afterwards. Only a channel that lasted starts over.
      if (openedAt && Date.now() - openedAt > 30_000) attempt = 0;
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
      if (!fm) return;
      const payload = data.subarray(4);
      // Acknowledged once the bytes are handed to the app; the broker stops at our window, so a slow app only
      // stalls its own stream, never the shared channel.
      sock.write(payload, () => {
        fm.inUnacked += payload.length;
        if (fm.inUnacked >= STREAM_WINDOW / 4 && ws.readyState === ws.OPEN) {
          ws.send(JSON.stringify({ t: 'ack', sid, n: fm.inUnacked }));
          fm.inUnacked = 0;
        }
      });
      return;
    }
    let m: {
      t?: string;
      sid?: number;
      appId?: string;
      host?: string;
      port?: number;
      win?: number;
      n?: number;
      lost?: boolean;
    } | null;
    try {
      m = JSON.parse(String(data));
    } catch {
      return;
    }
    if (typeof m?.sid !== 'number') return;
    const sid = m.sid;
    const send = (o: object) => {
      if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(o));
    };
    // destroySoon: bytes already handed over (the end of an upload) still reach the app before it closes.
    if (m.t === 'close') {
      const s = this.tcp.get(sid);
      this.tcp.delete(sid);
      this.flow.delete(sid);
      if (s && m.lost)
        s.resetAndDestroy(); // it has only a part: an error for the app too, not a normal end
      else if (s) {
        s.destroySoon();
        const t = setTimeout(() => s.resetAndDestroy(), CLOSE_WITHIN_MS);
        t.unref();
        s.once('close', () => clearTimeout(t));
      } // an app that reads nothing any more
      return;
    }
    if (m.t === 'ack') {
      const fm = this.flow.get(sid);
      if (fm && typeof m.n === 'number' && m.n > 0) {
        fm.out = Math.max(0, fm.out - m.n);
        if (fm.paused && fm.out < fm.win) {
          fm.paused = false;
          this.tcp.get(sid)?.resume();
        }
      }
      return;
    }
    if (m.t !== 'open') return;
    if (!(typeof m.win === 'number' && m.win > 0))
      return send({ t: 'error', sid, msg: 'the broker offered no receive window' });
    const job = {
      id: String(sid),
      kind: 'probe' as const,
      appId: String(m.appId),
      target: { host: String(m.host), port: Number(m.port), protocol: 'tcp' },
    };
    let deny = this.authorize(job);
    if (deny) {
      await this.heartbeat();
      deny = this.authorize(job);
    } // app may have been assigned seconds ago
    deny ??= await targetDenied(job.target.host, job.target.port);
    if (deny) {
      this.stats.rejected++;
      this.log('warn', 'rejected stream', { sid, appId: m.appId, reason: deny });
      return send({ t: 'error', sid, msg: `connector refused: ${deny}` });
    }
    if (ws.readyState !== ws.OPEN) return; // it closed while we looked: nobody waits for this one any more
    // Checked here too, whatever the control plane thinks: each one is a socket of this computer and of the app. Another connector of the
    // group gets the connection then.
    if (this.sockets.size >= (this.o.maxStreams ?? MAX_STREAMS)) {
      this.stats.streamsRefused++;
      return send({ t: 'error', sid, msg: 'this connector has as many connections open as it may' });
    }
    const sock = connect({ host: job.target.host, port: job.target.port, lookup: guardedLookup(job.target.port) });
    // Until it is really closed: one that is still dialling, or sends its last bytes, counts as well.
    this.sockets.add(sock);
    this.dialling.add(sock);
    sock.once('close', () => {
      this.sockets.delete(sock);
      this.dialling.delete(sock);
    });
    sock.setNoDelay(true);
    // Stream numbers start again on every channel: an old connection that ends late must not touch the new stream with its number.
    let opened = false;
    const mine = () => this.tcp.get(sid) === sock;
    sock.setTimeout(10_000, () => {
      if (!opened) {
        sock.destroy();
        send({ t: 'error', sid, msg: 'connection timed out' });
      }
    });
    const fm = { win: Math.min(Math.max(m.win, 64 * 1024), 16 * 1024 * 1024), out: 0, paused: false, inUnacked: 0 };
    sock.once('connect', () => {
      this.dialling.delete(sock);
      if (ws.readyState !== ws.OPEN) {
        sock.destroy();
        return;
      } // the channel went away while we dialled
      opened = true;
      sock.setTimeout(0);
      this.tcp.set(sid, sock);
      this.stats.served++;
      this.flow.set(sid, fm);
      send({ t: 'opened', sid, win: STREAM_WINDOW });
    });
    sock.on('data', (chunk) => {
      if (ws.readyState !== ws.OPEN) return;
      const header = Buffer.alloc(4);
      header.writeUInt32BE(sid);
      ws.send(Buffer.concat([header, chunk]));
      fm.out += chunk.length;
      if (fm.out >= fm.win && !fm.paused) {
        fm.paused = true;
        sock.pause();
      }
      // Channel-level cap as well (protects the shared socket's memory).
      if (ws.bufferedAmount > 4 * 1024 * 1024) {
        sock.pause();
        const t = setInterval(() => {
          if (ws.readyState !== ws.OPEN || ws.bufferedAmount < 1024 * 1024) {
            clearInterval(t);
            if (!fm.paused) sock.resume();
          }
        }, 20);
      }
    });
    sock.on('error', (e: NodeJS.ErrnoException) => {
      if (!opened)
        send({
          t: 'error',
          sid,
          msg:
            e.code === 'ECONNREFUSED'
              ? 'connection refused'
              : e.code === 'ENOTFOUND'
                ? 'hostname not found (DNS)'
                : e.message,
        });
    });
    // With an error (the app reset the connection): what was sent may not be all of it, and must not look like a normal end.
    sock.on('close', (hadError) => {
      if (!mine()) return;
      this.flow.delete(sid);
      this.tcp.delete(sid);
      send({ t: 'close', sid, ...(hadError ? { lost: true } : {}) });
    });
  }

  /** Jobs being worked on, and who waits for one of them to end. */
  private working = 0;
  private sockets = new Set<Socket>();
  private dialling = new Set<Socket>();
  private roomAgain: (() => void) | undefined;
  /** Starts a job; whatever happens to it, it is answered if the control plane can be reached, and never ends the program. */
  private take(j: Job) {
    this.working++;
    void this.handle(j)
      .catch((e: unknown) => {
        this.stats.errors++;
        this.log('error', 'connector job failed', { jobId: j.id, error: (e as Error).message });
      })
      .finally(() => {
        this.working--;
        this.roomAgain?.();
      });
  }

  private async pollLoop() {
    let backoff = 500;
    while (this.running) {
      try {
        // Full: another connector of the group gets the next ones, or they wait where they are, with their time limit.
        while (this.working >= (this.o.maxJobs ?? MAX_JOBS) && this.running)
          await new Promise<void>((go) => {
            this.roomAgain = go;
          });
        if (!this.running) break;
        // Not more than there is room for: what this connector has been given, no other one can take.
        const room = Math.min(16, (this.o.maxJobs ?? MAX_JOBS) - this.working);
        const r = await this.f(this.url(`/connector/v1/poll?wait=${this.o.pollWaitSeconds ?? 25}&max=${room}`), {
          headers: this.headers(),
          signal: AbortSignal.timeout(((this.o.pollWaitSeconds ?? 25) + 10) * 1000),
        });
        if (r.status === 401) {
          if (await this.unauthorized(r, 'poll')) break;
          throw new Error('client certificate rejected');
        }
        if (!r.ok) throw new Error(`poll HTTP ${r.status}`);
        backoff = 500;
        const { jobs } = (await r.json()) as { jobs: Job[] };
        for (const j of jobs) this.take(j);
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
    if (a.host !== j.target.host || Number(a.port) !== Number(j.target.port))
      return 'target does not match the assigned application address';
    return null;
  }

  async handle(j: Job): Promise<void> {
    let result: Record<string, unknown>;
    try {
      result = await this.work(j);
    } catch (e) {
      this.stats.errors++;
      this.log('error', 'connector job failed', { jobId: j.id, error: (e as Error).message });
      result = { ok: false, error: 'the connector could not carry out this request' };
    }
    await this.respond(j, result);
  }

  private async work(j: Job): Promise<Record<string, unknown>> {
    let deny = this.authorize(j);
    // The app may have been created or retargeted since the last heartbeat (e.g. "Test connectivity"
    // right after saving it in the wizard): refresh the allowlist once before refusing.
    if (deny) {
      await this.heartbeat();
      deny = this.authorize(j);
    }
    deny ??= await targetDenied(j.target.host, Number(j.target.port));
    if (deny) {
      this.stats.rejected++;
      this.log('warn', 'rejected job', { jobId: j.id, appId: j.appId, reason: deny });
      return { ok: false, error: `connector refused: ${deny}` };
    }
    return j.kind === 'probe' ? await probe(j.target.host, j.target.port) : this.forward(j);
  }

  private async respond(j: Job, result: Record<string, unknown>): Promise<void> {
    try {
      let r = await this.f(this.url(`/connector/v1/respond/${encodeURIComponent(j.id)}`), {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(result),
        signal: AbortSignal.timeout(15_000),
      });
      if (r.status >= 400 && r.status < 500 && r.status !== 401 && r.status !== 404) {
        // Too large, or a shape the broker refuses (too many cookies, an odd status): say so instead of leaving the user waiting for a timeout.
        r = await this.f(this.url(`/connector/v1/respond/${encodeURIComponent(j.id)}`), {
          method: 'POST',
          headers: this.headers(),
          body: JSON.stringify({
            ok: false,
            error:
              r.status === 413
                ? 'response too large for the tunnel'
                : 'the tunnel refused the response of the application',
          }),
          signal: AbortSignal.timeout(15_000),
        });
      }
      if (!r.ok) {
        this.stats.errors++;
        this.log('warn', 'control plane rejected job response', { jobId: j.id, status: r.status });
      }
    } catch (e) {
      this.stats.errors++;
      this.log('warn', 'failed to deliver response', { jobId: j.id, error: (e as Error).message });
    }
  }

  private async forward(j: Job): Promise<Record<string, unknown>> {
    const scheme = j.target.protocol === 'https' ? 'https' : 'http';
    const started = Date.now();
    try {
      // Plain http(s) with the guarded lookup: the address actually dialled is re-checked (no DNS
      // rebinding to metadata), and the body is capped while streaming (never buffered unbounded).
      const body = j.bodyB64 ? Buffer.from(j.bodyB64, 'base64') : undefined;
      const res = await upstreamRequest(
        scheme,
        j.target.host,
        Number(j.target.port),
        j.path ?? '/',
        j.method ?? 'GET',
        j.headers ?? {},
        body,
        15_000,
        MAX_BODY,
      );
      if (res === 'too_large') return { ok: false, error: 'response too large for the tunnel (10 MiB limit)' };
      const headers: Record<string, string> = {};
      const setCookies: string[] = [];
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (k === 'set-cookie')
          setCookies.push(...([] as string[]).concat(v)); // every cookie, not just the first
        else headers[k] = Array.isArray(v) ? v.join(', ') : v;
      }
      this.stats.served++;
      return {
        ok: true,
        status: res.status,
        headers,
        setCookies,
        bodyB64: res.body.toString('base64'),
        latencyMs: Date.now() - started,
      };
    } catch (e) {
      this.stats.errors++;
      return {
        ok: false,
        error:
          (e as Error).name === 'TimeoutError'
            ? 'upstream timed out'
            : `upstream unreachable (${(e as Error).message})`,
      };
    }
  }
}

export function probe(
  host: string,
  port: number,
  timeoutMs = 5000,
): Promise<{ ok: boolean; latencyMs?: number; error?: string }> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    // net.connect skips `lookup` for IP literals, so check those explicitly.
    const bare = host.replace(/^\[|\]$/g, '');
    if (isIP(bare) && forbiddenAddress(bare))
      return resolve({ ok: false, error: 'connector refused: link-local/metadata address' });
    if (isIP(bare) && !onOwnList(bare, port, [bare]))
      return resolve({ ok: false, error: 'connector refused: not on its own list (DNB_ALLOWED_TARGETS)' });
    const s = connect({ host, port, lookup: guardedLookup(port) });
    const done = (r: { ok: boolean; latencyMs?: number; error?: string }) => {
      s.destroy();
      resolve(r);
    };
    s.setTimeout(timeoutMs, () => done({ ok: false, error: 'connection timed out' }));
    s.once('connect', () => done({ ok: true, latencyMs: Date.now() - t0 }));
    s.once('error', (e: NodeJS.ErrnoException) =>
      done({
        ok: false,
        error:
          e.code === 'ECONNREFUSED'
            ? 'connection refused'
            : e.code === 'ENOTFOUND'
              ? 'hostname not found (DNS)'
              : e.message,
      }),
    );
  });
}

/** An app gets this long to take the last bytes of a closed connection. */
const CLOSE_WITHIN_MS = 5 * 60_000;

/** One upstream HTTP request through the guarded DNS lookup, with a streaming size cap. */
function upstreamRequest(
  scheme: 'http' | 'https',
  host: string,
  port: number,
  path: string,
  method: string,
  headers: Record<string, string>,
  body: Buffer | undefined,
  timeoutMs: number,
  maxBytes: number,
): Promise<{ status: number; headers: IncomingHttpHeaders; body: Buffer } | 'too_large'> {
  // The path goes out EXACTLY as the broker signed and logged it: no URL parsing (which would turn
  // `/a/%2e%2e/admin` into `/admin`).
  const hostname = host.replace(/^\[|\]$/g, '');
  return new Promise((resolve, reject) => {
    const req = (scheme === 'https' ? httpsRequest : httpRequest)(
      {
        // Always with its length: without one, Node sends the body of a GET or DELETE as if it were the next request.
        hostname,
        port,
        path,
        method,
        headers: { ...headers, ...(body ? { 'content-length': String(body.length) } : {}) },
        agent: false, // never someone else's connection: some apps sign in the connection (NTLM)
        lookup: guardedLookup(port),
        timeout: timeoutMs,
        ...(scheme === 'https' ? { servername: isIP(hostname) ? undefined : hostname } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let n = 0;
        res.on('data', (c: Buffer) => {
          n += c.length;
          if (n > maxBytes) {
            res.destroy();
            req.destroy();
            resolve('too_large');
            return;
          }
          chunks.push(c);
        });
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 502, headers: res.headers, body: Buffer.concat(chunks) }),
        );
        res.on('error', reject);
      },
    );
    const late = () => req.destroy(Object.assign(new Error('upstream timed out'), { name: 'TimeoutError' }));
    req.on('timeout', late);
    // An app that sends a little now and then is never idle; the broker gave up long ago.
    const end = setTimeout(late, timeoutMs * 4);
    req.on('close', () => {
      clearTimeout(end);
      reject(new Error('the connection ended'));
    }); // nothing happens if it was answered already
    req.on('upgrade', (_res, socket) => {
      socket.destroy();
      reject(new Error('the application switched protocols without being asked'));
    });
    req.on('error', reject);
    req.end(body);
  });
}
