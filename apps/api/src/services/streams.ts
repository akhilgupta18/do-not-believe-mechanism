import { EventEmitter } from 'node:events';
import type { WebSocket } from 'ws';
import { keepAlive } from '@dnb/shared/keepalive';

/**
 * Streaming tunnel fabric (control-plane side): native TCP apps (SSH, databases, Kubernetes) and,
 * since the streaming data path, web apps too (the broker speaks HTTP/1.1 over a stream).
 *
 * Each connector keeps ONE persistent, outbound WebSocket to the control plane
 * (`/connector/v1/stream`). Many TCP streams are multiplexed over it:
 *
 *   text frames  : JSON control  {t:'open', sid, appId, host, port, win} → {t:'opened', sid, win} | {t:'error', sid, msg}
 *                                {t:'ack', sid, n}  (either direction: n bytes consumed, flow control v2)
 *                                {t:'close', sid}  (either direction)
 *   binary frames: [u32 sid][payload]  (either direction)
 *
 * The connector independently checks every `open` against its app allowlist (exact host:port of
 * an app assigned to its group), so the control plane cannot use it to reach anything else.
 */

export const OPEN_TIMEOUT_MS = 10_000;
const MAX_BUFFERED = 4 * 1024 * 1024; // channel-level cap: writers wait while the socket has this much queued
/**
 * Per-stream receive window (flow control v2). The peer may have at most this many unacknowledged
 * bytes in flight on one stream; the receiver acknowledges ({t:'ack', sid, n}) as its consumer takes
 * the data. A slow consumer therefore stalls only ITS stream (no head-of-line blocking of the shared
 * channel) and per-stream memory is bounded. Negotiated: `open` carries `win`, and a v2 connector
 * answers `opened` with its own `win`; without it both sides fall back to channel-level backpressure.
 */
export const STREAM_WINDOW = 512 * 1024;

export interface TunnelStream extends EventEmitter {
  readonly sid: number;
  readonly connectorId: string;
  write(data: Buffer): boolean;
  end(): void;
  /** Stop delivering 'data' (bytes are held, the peer stops at its window). */
  pause(): void;
  resume(): void;
  bytesIn: number;
  bytesOut: number;
  // events: 'data' (Buffer), 'close' (reason?: string), 'drain'
}

/** Emits 'drain' on `target` once the socket's queue is low again (ws has no drain event). */
export function waitForSocket(ws: { bufferedAmount: number; readyState: number; OPEN: number }, target: EventEmitter) {
  const t = setInterval(() => {
    if (ws.readyState !== ws.OPEN) { clearInterval(t); return; }
    if (ws.bufferedAmount < MAX_BUFFERED / 4) { clearInterval(t); target.emit('drain'); }
  }, 10);
  t.unref?.();
}

class Stream extends EventEmitter implements TunnelStream {
  bytesIn = 0;
  bytesOut = 0;
  closed = false;
  /** Flow control v2 negotiated with the connector for this stream. */
  flow = false;
  peerWin = 0;
  private outstanding = 0;   // bytes we sent that the connector has not acknowledged
  private unacked = 0;       // bytes we delivered to our consumer but have not acknowledged yet
  private paused = false;
  private blocked = false;
  /** Data not yet delivered: arrived before a listener attached, or while paused. */
  private queue: Buffer[] = [];
  private queued = 0;
  private channelPaused = false;
  private closeReason: string | undefined;
  private closedEarly = false;
  readonly sid: number;
  readonly connectorId: string;
  private conn: ConnectorConn;
  constructor(sid: number, connectorId: string, conn: ConnectorConn) {
    super(); this.sid = sid; this.connectorId = connectorId; this.conn = conn;
    this.on('newListener', (event: string) => {
      if (event === 'data' && this.queue.length) queueMicrotask(() => this.flush());
      if (event === 'close' && this.closedEarly && !this.queue.length) queueMicrotask(() => this.emit('close', this.closeReason));
    });
  }
  /** Deliver upstream bytes, holding them until the consumer listens and is not paused. */
  deliver(payload: Buffer) {
    this.bytesIn += payload.length;
    if (this.paused || !this.listenerCount('data') || this.queue.length) {
      this.queue.push(Buffer.from(payload)); this.queued += payload.length;
      // Bounded memory: a flow-controlled peer may never have more than the window outstanding (plus
      // one ack's worth of slack); exceeding it is a protocol violation and ends this stream. Legacy
      // peers (no window) are throttled by pausing their channel until the consumer catches up.
      if (this.flow && this.queued > STREAM_WINDOW * 2) { this.queue = []; this.queued = 0; this.end(); return; }
      if (!this.flow && this.queued > MAX_BUFFERED && !this.channelPaused) this.holdChannel(true);
      return;
    }
    this.emit('data', payload);
    this.consumed(payload.length);
  }
  private flush() {
    while (this.queue.length && !this.paused && this.listenerCount('data')) {
      const b = this.queue.shift()!;
      this.queued -= b.length;
      this.emit('data', b);
      this.consumed(b.length);
    }
    if (this.channelPaused && this.queued < MAX_BUFFERED / 2) this.holdChannel(false);
    if (!this.queue.length && this.closedEarly && this.listenerCount('close')) { this.closedEarly = false; this.emit('close', this.closeReason); }
  }
  private consumed(n: number) {
    if (!this.flow || this.closed) return;
    this.unacked += n;
    if (this.unacked >= STREAM_WINDOW / 4) { this.conn.sendJson({ t: 'ack', sid: this.sid, n: this.unacked }); this.unacked = 0; }
  }
  /** The channel is shared by all streams of a legacy connector: pause it while ANY stream is over the
   *  cap, resume only when none is (one stream draining must not release another one's backpressure). */
  private holdChannel(hold: boolean) {
    if (hold === this.channelPaused) return;
    this.channelPaused = hold;
    this.conn.overCap += hold ? 1 : -1;
    if (hold && this.conn.overCap === 1) this.conn.ws.pause?.();
    if (!hold && this.conn.overCap === 0) this.conn.ws.resume?.();
  }
  pause() { this.paused = true; }
  resume() { if (!this.paused) return; this.paused = false; this.flush(); }
  onAck(n: number) {
    this.outstanding = Math.max(0, this.outstanding - n);
    if (this.blocked && this.outstanding < this.peerWin && this.conn.ws.bufferedAmount < MAX_BUFFERED) { this.blocked = false; this.emit('drain'); }
  }
  write(data: Buffer): boolean {
    if (this.closed) return false;
    this.bytesOut += data.length;
    const header = Buffer.alloc(4); header.writeUInt32BE(this.sid);
    this.conn.ws.send(Buffer.concat([header, data]));
    if (this.flow) this.outstanding += data.length;
    const windowFull = this.flow && this.outstanding >= this.peerWin;
    const socketFull = this.conn.ws.bufferedAmount >= MAX_BUFFERED;
    if (!windowFull && !socketFull) return true;
    this.blocked = true;
    if (socketFull && !windowFull) {
      const relay = new EventEmitter();
      relay.once('drain', () => { if (this.blocked && (!this.flow || this.outstanding < this.peerWin)) { this.blocked = false; this.emit('drain'); } });
      waitForSocket(this.conn.ws, relay);
    }
    return false;
  }
  end() { if (!this.closed) { this.conn.sendJson({ t: 'close', sid: this.sid }); this.finish('closed by broker'); } }
  finish(reason?: string) {
    if (this.closed) return;
    this.closed = true;
    if (this.channelPaused) this.holdChannel(false);
    this.conn.streams.delete(this.sid);
    if (this.listenerCount('close') && !this.queue.length) this.emit('close', reason);
    else { this.closedEarly = true; this.closeReason = reason; }
  }
}

interface ConnectorConn {
  connectorId: string; groupId: string; ws: WebSocket;
  streams: Map<number, Stream>;
  pending: Map<number, { resolve: (s: Stream) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>;
  sendJson: (m: object) => void;
  /** Legacy (no window) streams currently over the buffer cap; the channel is paused while > 0. */
  overCap: number;
}

/**
 * A control message of a connector, or null. Connectors are not trusted here: an exception in a socket handler ends the
 * whole process, so one hijacked connector (`null` is valid JSON) would take the gateway down for everyone.
 */
export function controlMessage(raw: string): { t?: string; sid: number; msg?: string; win?: number; n?: number } | null {
  let m: Record<string, unknown> | null;
  try { m = JSON.parse(raw) as Record<string, unknown> | null; } catch { return null; }
  if (!m || typeof m !== 'object' || typeof m.sid !== 'number') return null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  return { t: typeof m.t === 'string' ? m.t : undefined, sid: m.sid, msg: typeof m.msg === 'string' ? m.msg.slice(0, 300) : undefined, win: num(m.win), n: num(m.n) };
}

/** WebSocket close reasons may have 123 BYTES; a longer one throws, and the connection would stay open. */
export function closeReason(text: string): string {
  const b = Buffer.from(text);
  if (b.length <= 123) return text;
  let end = 120; while ((b[end]! & 0xc0) === 0x80) end--;   // not in the middle of a character
  return b.subarray(0, end).toString('utf8');
}

/** No connector of the group has a stream channel on any replica (old connector, or all offline). */
export class NoStreamError extends Error {
  readonly code = 'DNB_NO_STREAM';
  constructor() { super('no connector in this group has a stream connection'); }
}

export class StreamHub {
  private conns = new Map<string, ConnectorConn>();
  private nextSid = 1;
  /** Multi-replica hooks (set by the app): presence announcements and cross-replica forwarding. */
  onAttach?: (connectorId: string, groupId: string) => void;
  onDetach?: (connectorId: string) => void;
  forwarder?: (groupId: string, appId: string, host: string, port: number) => Promise<TunnelStream | null>;

  /** Drop a connector's stream channel and every stream on it (revocation). */
  kick(connectorId: string, reason = 'connector revoked'): boolean {
    const c = this.conns.get(connectorId);
    if (!c) return false;
    for (const s of c.streams.values()) s.finish(reason);
    c.ws.close(4401, reason);
    c.ws.terminate();
    this.detach(connectorId, c.ws);
    return true;
  }

  /** Connector streams attached to this replica (for presence refresh). */
  local(): { connectorId: string; groupId: string }[] {
    return [...this.conns.values()].filter((c) => c.ws.readyState === c.ws.OPEN).map((c) => ({ connectorId: c.connectorId, groupId: c.groupId }));
  }

  /** Register a connector's stream socket. A reconnect replaces the previous socket. */
  attach(connectorId: string, groupId: string, ws: WebSocket) {
    // A reconnect supersedes the old channel: end ITS streams and pending opens now. (Its 'close' event
    // arrives later and is ignored by detach, which only acts on the current channel.)
    const old = this.conns.get(connectorId);
    if (old) { old.ws.close(4000, 'superseded'); this.closeConn(old, 'connector reconnected'); }
    const conn: ConnectorConn = {
      connectorId, groupId, ws, streams: new Map(), pending: new Map(), overCap: 0,
      sendJson: (m) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(m)); },
    };
    this.conns.set(connectorId, conn);
    this.onAttach?.(connectorId, groupId);
    keepAlive(ws);
    ws.on('message', (data, isBinary) => {
      if (isBinary) {
        const buf = data as Buffer;
        if (buf.length < 4) return;
        const s = conn.streams.get(buf.readUInt32BE(0));
        if (s) s.deliver(buf.subarray(4));
        return;
      }
      const m = controlMessage(String(data));
      if (!m) return;
      if (m.t === 'opened' || m.t === 'error') {
        const p = conn.pending.get(m.sid);
        // Opened after we gave up (open timeout) or for a sid we never asked for: tell the connector to
        // close it, or it keeps a socket to the app open forever.
        if (!p) { if (m.t === 'opened' && !conn.streams.has(m.sid)) conn.sendJson({ t: 'close', sid: m.sid }); return; }
        clearTimeout(p.timer); conn.pending.delete(m.sid);
        if (m.t === 'opened') {
          const s = new Stream(m.sid, connectorId, conn);
          if (typeof m.win === 'number' && m.win > 0) { s.flow = true; s.peerWin = Math.min(Math.max(m.win, 64 * 1024), 16 * 1024 * 1024); }
          conn.streams.set(m.sid, s); p.resolve(s);
        }
        else p.reject(new Error(m.msg ?? 'connector refused the stream'));
      } else if (m.t === 'ack' && typeof m.n === 'number' && m.n > 0) conn.streams.get(m.sid)?.onAck(m.n);
      else if (m.t === 'close') conn.streams.get(m.sid)?.finish(m.msg ?? 'closed by connector');
    });
    ws.on('close', () => this.detach(connectorId, ws));
    ws.on('error', () => this.detach(connectorId, ws));
  }

  detach(connectorId: string, ws: WebSocket) {
    const c = this.conns.get(connectorId);
    if (!c || c.ws !== ws) return;
    this.conns.delete(connectorId);
    this.onDetach?.(connectorId);
    this.closeConn(c, 'connector disconnected');
  }
  private closeConn(c: ConnectorConn, reason: string) {
    for (const s of [...c.streams.values()]) s.finish(reason);
    for (const p of c.pending.values()) { clearTimeout(p.timer); p.reject(new Error(reason)); }
    c.pending.clear();
  }

  /** Connected connectors for a group (for health and load spreading). */
  connected(groupId: string): string[] {
    return [...this.conns.values()].filter((c) => c.groupId === groupId && c.ws.readyState === c.ws.OPEN).map((c) => c.connectorId);
  }

  /** Open a TCP stream to host:port through any connected connector of the group. */
  async open(groupId: string, appId: string, host: string, port: number, opts: { localOnly?: boolean } = {}): Promise<TunnelStream> {
    const candidates = [...this.conns.values()].filter((c) => c.groupId === groupId && c.ws.readyState === c.ws.OPEN);
    if (!candidates.length && !opts.localOnly && this.forwarder) {
      const remote = await this.forwarder(groupId, appId, host, port);
      if (remote) return remote;
    }
    if (!candidates.length) throw new NoStreamError();
    // Least-loaded connector first.
    const conn = candidates.sort((a, b) => a.streams.size - b.streams.size)[0]!;
    if (this.nextSid >= 0xfffffff0) this.nextSid = 1; // u32 stream ids, wrap safely
    const sid = this.nextSid++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { conn.pending.delete(sid); reject(new Error('connector did not open the stream in time')); }, OPEN_TIMEOUT_MS);
      conn.pending.set(sid, { resolve, reject, timer });
      conn.sendJson({ t: 'open', sid, appId, host, port, win: STREAM_WINDOW });
    });
  }

  /** Shutdown: drop every connector socket immediately (connectors reconnect to another replica). */
  close() { for (const c of [...this.conns.values()]) c.ws.terminate(); this.conns.clear(); }
}
