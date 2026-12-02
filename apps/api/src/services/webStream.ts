import { Duplex } from 'node:stream';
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
  constructor(open: () => Promise<TunnelStream>) {
    super({ allowHalfOpen: false });
    this.ready = open();
    this.ready.then((s) => {
      if (this.destroyed) { s.end(); return; }
      this.s = s;
      this.connecting = false;
      s.on('data', (d: Buffer) => { this.touch(); if (!this.push(d)) s.pause(); });
      s.on('close', () => {
        this.push(null);
        // Bytes the reader has not taken yet (a slow client) must still reach it: destroying now would cut the
        // end off the response. With nothing buffered (an idle pooled connection) it goes away at once.
        if (this.readableLength === 0) this.hangUp(); else this.once('end', () => this.hangUp());
      });
      this.emit('connect');
      this.emit('ready');
      this.touch();
    }, (e: Error) => this.destroy(e));
    this.ready.catch(() => undefined);
  }
  private hangUp() { setImmediate(() => { if (!this.destroyed) this.destroy(); }); }
  /**
   * Same contract as net.Socket#destroySoon. Node's HTTP client calls it after a `Connection: close` response and
   * asserts that the socket is no longer writable when it returns: deferring the end would crash the process.
   */
  destroySoon() {
    if (this.writable) this.end();
    if (this.writableFinished) this.destroy(); else this.once('finish', () => this.destroy());
  }
  override _write(chunk: Buffer, _enc: BufferEncoding, cb: (e?: Error | null) => void) {
    this.touch();
    const go = (s: TunnelStream) => { if (s.write(chunk)) cb(); else s.once('drain', () => cb()); };
    if (this.s) go(this.s); else this.ready.then(go, (e: Error) => cb(e));
  }
  override _read() { this.s?.resume(); }
  override _final(cb: (e?: Error | null) => void) { cb(); }
  override _destroy(err: Error | null, cb: (e: Error | null) => void) {
    if (this.timer) clearTimeout(this.timer);
    if (this.s) this.s.end(); else this.ready.then((s) => s.end(), () => undefined);
    cb(err);
  }
  /** Same contract as net.Socket#setTimeout: 0 disarms AND removes `cb` (keep-alive reuse adds one per request). */
  setTimeout(ms: number, cb?: () => void) {
    this.timeoutMs = ms;
    if (cb) { if (ms === 0) this.removeListener('timeout', cb); else this.once('timeout', cb); }
    this.touch();
    return this;
  }
  private touch() {
    if (this.timer) clearTimeout(this.timer);
    if (this.timeoutMs > 0 && !this.destroyed) { this.timer = setTimeout(() => this.emit('timeout'), this.timeoutMs); this.timer.unref?.(); }
  }
  setNoDelay() { return this; }
  setKeepAlive() { return this; }
  ref() { return this; }
  unref() { return this; }
}

type Opener = () => Promise<TunnelStream>;

class TunnelHttpAgent extends http.Agent {
  private opener: Opener;
  constructor(opener: Opener, opts: http.AgentOptions) { super(opts); this.opener = opener; }
  override createConnection(): Socket { return new TunnelSocket(this.opener) as unknown as Socket; }
}

class TunnelHttpsAgent extends https.Agent {
  private opener: Opener;
  private servername: string;
  constructor(opener: Opener, servername: string, opts: https.AgentOptions) { super(opts); this.opener = opener; this.servername = servername; }
  override createConnection(...args: unknown[]): Socket {
    const options = (args.find((a) => a && typeof a === 'object') ?? {}) as tls.ConnectionOptions;
    const servername = this.servername.match(/^[\d.]+$|:/) ? undefined : this.servername; // no SNI for IP literals
    return tls.connect({ ...options, servername, socket: new TunnelSocket(this.opener) as unknown as Socket });
  }
}

const AGENT_OPTS = { keepAlive: true, maxSockets: 256, maxFreeSockets: 32, timeout: 60_000, scheduling: 'lifo' as const };

/**
 * One connection pool per (app target, PRINCIPAL). Upstream connections are never shared between
 * principals: apps that authenticate the CONNECTION (NTLM / Negotiate on IIS, client-cert
 * renegotiation) would otherwise let one user act as whoever last authenticated that connection.
 * Pools idle for 2 minutes are destroyed. A changed target or connector group gets fresh pools.
 */
export class WebStreamAgents {
  private agents = new Map<string, { agent: http.Agent; used: number; target: string }>();
  private sweeper: NodeJS.Timeout;
  private open: (groupId: string, appId: string, host: string, port: number) => Promise<TunnelStream>;
  private idleMs: number;
  constructor(open: (groupId: string, appId: string, host: string, port: number) => Promise<TunnelStream>, idleMs: number = 120_000) { this.open = open; this.idleMs = idleMs;
    this.sweeper = setInterval(() => this.sweep(), 30_000); this.sweeper.unref?.();
  }

  get(groupId: string, appId: string, host: string, port: number, secure: boolean, principal: string): http.Agent {
    const target = `${secure ? 'https' : 'http'}|${groupId}|${appId}|${host}|${port}`;
    const key = `${target}|${principal}`;
    let e = this.agents.get(key);
    if (!e) {
      // Drop pools for an older target of the same app (retargeted / moved to another group).
      for (const [k, old] of this.agents) if (k.split('|')[2] === appId && old.target !== target) { old.agent.destroy(); this.agents.delete(k); }
      const opener = () => this.open(groupId, appId, host, port);
      e = { agent: secure ? new TunnelHttpsAgent(opener, host, AGENT_OPTS) : new TunnelHttpAgent(opener, AGENT_OPTS), used: Date.now(), target };
      this.agents.set(key, e);
    }
    e.used = Date.now();
    return e.agent;
  }

  sweep(now = Date.now()) { for (const [k, e] of this.agents) if (now - e.used > this.idleMs) { e.agent.destroy(); this.agents.delete(k); } }
  get size() { return this.agents.size; }
  close() { clearInterval(this.sweeper); for (const e of this.agents.values()) e.agent.destroy(); this.agents.clear(); }
}
