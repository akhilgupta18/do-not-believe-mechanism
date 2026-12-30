import { Duplex, pipeline, Transform, type Readable } from 'node:stream';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import type { Socket } from 'node:net';
import type { TunnelStream } from './streams.ts';

/**
 * Streaming web data path: the broker speaks HTTP/1.1 to the private app *itself*, over a TCP stream
 * that the connector opens to the app's exact host:port (the same allowlisted path as native TCP).
 *
 *  - no size limit, true streaming with backpressure both ways (flow-controlled tunnel streams)
 *  - keep-alive connection pooling per app (one `open` round trip amortised over many requests)
 *  - for https apps, TLS runs broker ↔ app end to end: the connector only relays ciphertext
 *  - the connector stays a dumb, allowlisted TCP relay (no HTTP parsing on the customer network)
 */

/** A net.Socket look-alike over a tunnel stream, so Node's HTTP/TLS clients can run over it. */
export class TunnelSocket extends Duplex {
  private s?: TunnelStream;
  private readonly ready: Promise<TunnelStream>;
  private timeoutMs = 0;
  private timer?: NodeJS.Timeout;
  connecting = true;
  /** The way to the app broke; it did not close the connection itself. */
  lost = false;
  constructor(open: () => Promise<TunnelStream>) {
    super({ allowHalfOpen: false });
    this.on('error', () => undefined); // also when nobody uses the connection right now
    /* eslint-disable sonarjs/no-async-constructor -- mimics net.Socket, which connects asynchronously from its constructor; errors are handled */
    this.ready = open();
    this.ready.then(
      (s) => {
        if (this.destroyed) {
          s.end();
          return;
        }
        this.s = s;
        this.connecting = false;
        s.on('data', (d: Buffer) => {
          this.held = !this.push(d);
          if (this.held) s.pause();
          this.touch();
        });
        s.on('close', (_why?: string, lost?: boolean) => {
          // An answer without a length would look complete: end it with an error instead.
          if (lost) {
            this.lost = true;
            this.emit('lost');
            this.destroy(
              Object.assign(new Error('the connection to the application was lost'), { code: 'ECONNRESET' }),
            );
            return;
          }
          this.push(null);
          // Bytes the reader has not taken yet (a slow client) must still reach it: destroying now would cut the
          // end off the response. With nothing buffered (an idle pooled connection) it goes away at once.
          if (this.readableLength === 0) this.hangUp();
          else this.once('end', () => this.hangUp());
        });
        this.emit('connect');
        this.emit('ready');
        this.touch();
      },
      (e: Error) => this.destroy(e),
    );
    this.ready.catch(() => undefined);
    /* eslint-enable sonarjs/no-async-constructor */
  }
  private hangUp() {
    setImmediate(() => {
      if (!this.destroyed) this.destroy();
    });
  }
  /**
   * Same contract as net.Socket#destroySoon. Node's HTTP client calls it after a `Connection: close` response and
   * asserts that the socket is no longer writable when it returns: deferring the end would crash the process.
   */
  destroySoon() {
    if (this.writable) this.end();
    if (this.writableFinished) this.destroy();
    else this.once('finish', () => this.destroy());
  }
  override _write(chunk: Buffer, _enc: BufferEncoding, cb: (e?: Error | null) => void) {
    this.touch();
    const go = (s: TunnelStream) => {
      if (s.write(chunk)) cb();
      else s.once('drain', () => cb());
    };
    if (this.s) go(this.s);
    else this.ready.then(go, (e: Error) => cb(e));
  }
  override _read() {
    if (this.held) {
      this.held = false;
      this.touch();
    }
    this.s?.resume();
  }
  override _final(cb: (e?: Error | null) => void) {
    cb();
  }
  override _destroy(err: Error | null, cb: (e: Error | null) => void) {
    if (this.timer) clearTimeout(this.timer);
    if (this.s) this.s.end();
    else
      this.ready.then(
        (s) => s.end(),
        () => undefined,
      );
    cb(err);
  }
  /** Same contract as net.Socket#setTimeout: 0 disarms AND removes `cb` (keep-alive reuse adds one per request). */
  setTimeout(ms: number, cb?: () => void) {
    this.timeoutMs = ms;
    if (cb) {
      if (ms === 0) this.removeListener('timeout', cb);
      else this.once('timeout', cb);
    }
    this.touch();
    return this;
  }
  /** Paused because the visitor isn't reading: that the app sends nothing meanwhile says nothing about the app. */
  private held = false;
  private touch() {
    if (this.timer) clearTimeout(this.timer);
    if (!this.held && this.timeoutMs > 0 && !this.destroyed) {
      this.timer = setTimeout(() => this.emit('timeout'), this.timeoutMs);
      this.timer.unref?.();
    }
  }
  setNoDelay() {
    return this;
  }
  setKeepAlive() {
    return this;
  }
  ref() {
    return this;
  }
  unref() {
    return this;
  }
}

/**
 * An answer without a length ends with the connection. If that broke on the way (connector gone, replica stopping), Node still
 * calls it complete; the visitor would keep half a file and think it is whole. So it ends with an error here.
 */
export function wholeOrError(res: http.IncomingMessage, method: string): Readable {
  const h = res.headers;
  const s = res.socket as Socket & { lost?: boolean };
  if (
    h['content-length'] !== undefined ||
    h['transfer-encoding'] !== undefined ||
    method === 'HEAD' ||
    res.statusCode === 204 ||
    res.statusCode === 304
  )
    return res;
  const out = new Transform({
    transform: (c, _e, cb) => cb(null, c),
    flush: (cb) => cb(s.lost ? new Error('the answer was cut off') : null),
  });
  pipeline(res, out, () => undefined);
  return out;
}

type Opener = () => Promise<TunnelStream>;

/** Sockets in use or requests waiting for one (free keep-alive sockets don't count). */
export const busy = (a: http.Agent) =>
  Object.values(a.sockets).some((l) => (l?.length ?? 0) > 0) ||
  Object.values(a.requests).some((l) => (l?.length ?? 0) > 0);

class TunnelHttpAgent extends http.Agent {
  private opener: Opener;
  constructor(opener: Opener, opts: http.AgentOptions) {
    super(opts);
    this.opener = opener;
  }
  override createConnection(): Socket {
    return new TunnelSocket(this.opener) as unknown as Socket;
  }
}

export class TunnelHttpsAgent extends https.Agent {
  private opener: Opener;
  private servername: string;
  constructor(opener: Opener, servername: string, opts: https.AgentOptions) {
    super(opts);
    this.opener = opener;
    this.servername = servername;
  }
  override createConnection(...args: unknown[]): Socket {
    const options = (args.find((a) => a && typeof a === 'object') ?? {}) as tls.ConnectionOptions;
    const servername = this.servername.match(/^[\d.]+$|:/) ? undefined : this.servername; // no SNI for IP literals
    const raw = new TunnelSocket(this.opener);
    const s = tls.connect({ ...options, servername, socket: raw as unknown as Socket });
    raw.once('lost', () => {
      (s as { lost?: boolean }).lost = true;
    });
    return s;
  }
}

const AGENT_OPTS = {
  keepAlive: true,
  maxSockets: 256,
  maxFreeSockets: 32,
  timeout: 60_000,
  scheduling: 'lifo' as const,
};

/**
 * One connection pool per (app target, PRINCIPAL). Upstream connections are never shared between
 * principals: apps that authenticate the CONNECTION (NTLM / Negotiate on IIS, client-cert
 * renegotiation) would otherwise let one user act as whoever last authenticated that connection.
 * Pools idle for 2 minutes are destroyed. A changed target or connector group gets fresh pools.
 */
export class WebStreamAgents {
  /** Used last, so at the end. */
  private agents = new Map<string, { agent: http.Agent; used: number; target: string; appId: string }>();
  /** The pools of each app, to find those of an older target without going through all. */
  private byApp = new Map<string, Set<string>>();
  private sweeper: NodeJS.Timeout;
  private open: (
    groupId: string,
    appId: string,
    host: string,
    port: number,
    principal: string,
  ) => Promise<TunnelStream>;
  private idleMs: number;
  private max: number;
  constructor(
    open: (groupId: string, appId: string, host: string, port: number, principal: string) => Promise<TunnelStream>,
    idleMs: number = 120_000,
    max: number = 20_000,
  ) {
    this.open = open;
    this.idleMs = idleMs;
    this.max = max;
    this.sweeper = setInterval(() => this.sweep(), 30_000);
    this.sweeper.unref?.();
  }

  private drop(key: string) {
    const e = this.agents.get(key);
    if (!e) return;
    e.agent.destroy();
    this.agents.delete(key);
    const all = this.byApp.get(e.appId);
    all?.delete(key);
    if (!all?.size) this.byApp.delete(e.appId);
  }
  /** Room for one more: the pool that has been without work the longest goes. false: every one of them is at work. */
  private room(): boolean {
    if (this.agents.size < this.max) return true;
    for (const [k, e] of this.agents)
      if (!busy(e.agent)) {
        this.drop(k);
        return true;
      }
    return false;
  }

  /** undefined: as many people and agents as this copy can serve have connections at work. Sharing one is never the way out. */
  get(
    groupId: string,
    appId: string,
    host: string,
    port: number,
    secure: boolean,
    principal: string,
  ): http.Agent | undefined {
    const target = `${secure ? 'https' : 'http'}|${groupId}|${appId}|${host}|${port}`;
    const key = `${target}|${principal}`;
    let e = this.agents.get(key);
    if (!e) {
      // Drop pools for an older target of the same app (retargeted / moved to another group).
      for (const k of [...(this.byApp.get(appId) ?? [])]) if (this.agents.get(k)!.target !== target) this.drop(k);
      if (!this.room()) return undefined;
      const opener = () => this.open(groupId, appId, host, port, principal);
      e = {
        agent: secure ? new TunnelHttpsAgent(opener, host, AGENT_OPTS) : new TunnelHttpAgent(opener, AGENT_OPTS),
        used: Date.now(),
        target,
        appId,
      };
      if (!this.byApp.has(appId)) this.byApp.set(appId, new Set());
      this.byApp.get(appId)!.add(key);
    }
    this.agents.delete(key);
    this.agents.set(key, e);
    e.used = Date.now();
    return e.agent;
  }

  /**
   * Drop pools idle for idleMs. "Idle" means no socket in use and no request waiting: a long download, an upload or
   * a server-sent-event stream keeps its pool however long it runs (Agent.destroy() would cut it mid-transfer).
   */
  sweep(now = Date.now()) {
    for (const [k, e] of this.agents) {
      if (now - e.used <= this.idleMs) continue;
      if (busy(e.agent)) {
        e.used = now;
        continue;
      }
      this.drop(k);
    }
  }
  /** Closes the connections nobody uses at the moment: others need the room. */
  releaseIdle() {
    for (const [k, e] of this.agents) if (!busy(e.agent)) this.drop(k);
  }
  get size() {
    return this.agents.size;
  }
  /** For /metrics. */
  connections() {
    const n = { active: 0, idle: 0, waiting: 0 };
    const count = (x: NodeJS.ReadOnlyDict<unknown[]>) => Object.values(x).reduce((sum, l) => sum + (l?.length ?? 0), 0);
    for (const { agent } of this.agents.values()) {
      n.active += count(agent.sockets);
      n.idle += count(agent.freeSockets);
      n.waiting += count(agent.requests);
    }
    return n;
  }
  close() {
    clearInterval(this.sweeper);
    for (const e of this.agents.values()) e.agent.destroy();
    this.agents.clear();
    this.byApp.clear();
  }
}
