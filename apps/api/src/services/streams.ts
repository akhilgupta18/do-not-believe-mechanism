import { EventEmitter } from 'node:events';
import type { WebSocket } from 'ws';
import { keepAlive } from '@dnb/shared/keepalive';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';

export const CONNECTOR_GONE = 'dnb_connector_gone';
/** What a waiting message costs beside its content (a Buffer of its own): a million of one byte each are not one megabyte. */
export const COST_OF_A_PIECE = 128;

/** Whichever replica holds the channels of these connectors closes them now. */
export const tellConnectorsGone = (db: Pick<Db, 'query'>, ids: string[]) =>
  asSystem(() => db.query(`SELECT pg_notify('${CONNECTOR_GONE}', id) FROM unnest($1::text[]) AS id`, [ids]));

/**
 * Streaming tunnel fabric (control-plane side): native TCP apps (SSH, databases, Kubernetes) and,
 * since the streaming data path, web apps too (the broker speaks HTTP/1.1 over a stream).
 *
 * Each connector keeps ONE persistent, outbound WebSocket to the control plane
 * (`/connector/v1/stream`). Many TCP streams are multiplexed over it:
 *
 *   text frames  : JSON control  {t:'open', sid, appId, host, port, win} → {t:'opened', sid, win} | {t:'error', sid, msg}
 *                                {t:'ack', sid, n}  (either direction: n bytes consumed, flow control)
 *                                {t:'close', sid, lost?}  (either direction; lost: the broker says that the upload is not complete)
 *   binary frames: [u32 sid][payload]  (either direction)
 *
 * The connector independently checks every `open` against its app allowlist (exact host:port of
 * an app assigned to its group), so the control plane cannot use it to reach anything else.
 */

export const OPEN_TIMEOUT_MS = 10_000;
const FAILED_LATELY_MS = 30_000;
const MAX_BUFFERED = 4 * 1024 * 1024; // channel-level cap: writers wait while the socket has this much queued
/**
 * Per-stream receive window (flow control). The peer may have at most this many unacknowledged
 * bytes in flight on one stream; the receiver acknowledges ({t:'ack', sid, n}) as its consumer takes
 * the data. A slow consumer therefore stalls only ITS stream (no head-of-line blocking of the shared
 * channel) and per-stream memory is bounded. `open` carries the broker's `win`, and the connector answers `opened`
 * with its own (a stream without one is refused).
 */
export const STREAM_WINDOW = 512 * 1024;
const BLOCK = 16 * 1024;
const FRAME = 256 * 1024;

export interface TunnelStream extends EventEmitter {
  readonly sid: number;
  readonly connectorId: string;
  write(data: Buffer): boolean;
  /** lost: what the app got so far is not all of it, so it must not look like a normal end. */
  end(lost?: boolean): void;
  /** Stop delivering 'data' (bytes are held, the peer stops at its window). */
  pause(): void;
  resume(): void;
  bytesIn: number;
  bytesOut: number;
  // events: 'data' (Buffer), 'close' (reason?: string, lost?: boolean), 'drain'
  // lost: the way to the app broke (connector gone, replica stopping). What came so far may be only part of an answer.
}

/** As the hub hands it out. */
export interface OpenStream extends TunnelStream {
  /** Calls back once it is over, at once if it is already. Not the event 'close': that one is kept for whoever reads the stream. */
  whenOver(f: () => void): void;
}

/** Emits 'drain' on `target` once the socket's queue is low again (ws has no drain event). */
export function waitForSocket(
  ws: { bufferedAmount: number; readyState: number; OPEN: number },
  target: EventEmitter,
  low = MAX_BUFFERED / 4,
) {
  const t = setInterval(() => {
    if (ws.readyState !== ws.OPEN) {
      clearInterval(t);
      return;
    }
    if (ws.bufferedAmount < low) {
      clearInterval(t);
      target.emit('drain');
    }
  }, 10);
  t.unref?.();
}

class Stream extends EventEmitter implements OpenStream {
  bytesIn = 0;
  bytesOut = 0;
  closed = false;
  /** The connector's receive window for this stream. */
  peerWin = 0;
  private outstanding = 0; // bytes we sent that the connector has not acknowledged
  private unacked = 0; // bytes we delivered to our consumer but have not acknowledged yet
  private paused = false;
  private blocked = false;
  /** Data not yet delivered: arrived before a listener attached, or while paused. */
  private queue: Buffer[] = [];
  private queued = 0;
  /** The last piece of the queue, while there is room in it for more small ones. */
  private block?: { buf: Buffer; used: number };
  private closeReason: string | undefined;
  private lost = false;
  private closedEarly = false;
  readonly sid: number;
  readonly connectorId: string;
  private conn: ConnectorConn;
  constructor(sid: number, connectorId: string, conn: ConnectorConn) {
    super();
    this.sid = sid;
    this.connectorId = connectorId;
    this.conn = conn;
    this.on('newListener', (event: string) => {
      if (event === 'data' && this.queue.length) queueMicrotask(() => this.flush());
      if (event === 'close' && this.closedEarly && !this.queue.length)
        queueMicrotask(() => this.emit('close', this.closeReason, this.lost));
    });
  }
  /** Deliver upstream bytes, holding them until the consumer listens and is not paused. */
  deliver(payload: Buffer) {
    if (!payload.length) return; // says nothing, and held it would cost memory that nobody counts
    this.bytesIn += payload.length;
    if (this.paused || !this.listenerCount('data') || this.queue.length) {
      this.hold(payload);
      // Bounded memory: the peer may never have more than the window outstanding (plus one ack's worth of
      // slack); exceeding it is a protocol violation and ends this stream.
      if (this.queued > STREAM_WINDOW * 2) {
        this.queue = [];
        this.block = undefined;
        this.queued = 0;
        this.end();
        return;
      }
      return;
    }
    this.emit('data', payload);
    this.consumed(payload.length);
  }
  /**
   * Small pieces share a block (elsewhere they are counted with COST_OF_A_PIECE). Each buffer of its own costs a hundred bytes or more on top: a hijacked connector that sends
   * single bytes would fill the memory of the server long before the limit on what they say is reached.
   */
  private hold(payload: Buffer) {
    const b = this.block;
    if (b && b.used + payload.length <= b.buf.length) {
      payload.copy(b.buf, b.used);
      b.used += payload.length;
      this.queue[this.queue.length - 1] = b.buf.subarray(0, b.used);
    } else if (payload.length < BLOCK / 4) {
      const buf = Buffer.alloc(BLOCK);
      payload.copy(buf);
      this.block = { buf, used: payload.length };
      this.queue.push(buf.subarray(0, payload.length));
    } else {
      this.block = undefined;
      this.queue.push(Buffer.from(payload));
    }
    this.queued += payload.length;
  }
  private flush() {
    while (this.queue.length && !this.paused && this.listenerCount('data')) {
      const b = this.queue.shift()!;
      if (!this.queue.length) this.block = undefined; // it is on its way: nothing may be added to it
      this.queued -= b.length;
      this.emit('data', b);
      this.consumed(b.length);
    }
    if (!this.queue.length && this.closedEarly && this.listenerCount('close')) {
      this.closedEarly = false;
      this.emit('close', this.closeReason, this.lost);
    }
  }
  private consumed(n: number) {
    if (this.closed) return;
    this.unacked += n;
    if (this.unacked >= STREAM_WINDOW / 4) {
      this.conn.sendJson({ t: 'ack', sid: this.sid, n: this.unacked });
      this.unacked = 0;
    }
  }
  pause() {
    this.paused = true;
  }
  resume() {
    if (!this.paused) return;
    this.paused = false;
    this.flush();
  }
  onAck(n: number) {
    this.outstanding = Math.max(0, this.outstanding - n);
    this.tryDrain();
  }
  /**
   * A blocked writer resumes once BOTH its window (acks) and the shared socket have room. Whichever opens last
   * triggers it: an ack that reopens the window while the socket is still full waits for the socket, so a
   * stream can never stay blocked with nothing left to wake it.
   */
  private socketWait = false;
  private tryDrain() {
    if (!this.blocked || this.closed) return;
    if (this.outstanding >= this.peerWin) return; // the next ack calls us again
    if (this.conn.ws.bufferedAmount >= MAX_BUFFERED) {
      if (this.socketWait) return;
      this.socketWait = true;
      const relay = new EventEmitter();
      relay.once('drain', () => {
        this.socketWait = false;
        this.tryDrain();
      });
      waitForSocket(this.conn.ws, relay);
      return;
    }
    this.blocked = false;
    this.emit('drain');
  }
  write(data: Buffer): boolean {
    if (this.closed) return false;
    this.bytesOut += data.length;
    const header = Buffer.alloc(4);
    header.writeUInt32BE(this.sid);
    // In pieces well below what a connector takes in one message (1 MB).
    for (let i = 0; i < data.length; i += FRAME)
      this.conn.ws.send(Buffer.concat([header, data.subarray(i, i + FRAME)]));
    this.outstanding += data.length;
    const windowFull = this.outstanding >= this.peerWin;
    const socketFull = this.conn.ws.bufferedAmount >= MAX_BUFFERED;
    if (!windowFull && !socketFull) return true;
    this.blocked = true;
    this.tryDrain(); // window open but socket full: wait for the socket; window full: wait for an ack
    return false;
  }
  end(lost = false) {
    if (!this.closed) {
      this.conn.sendJson({ t: 'close', sid: this.sid, ...(lost ? { lost } : {}) });
      this.finish('closed by broker');
    }
  }
  private over: (() => void)[] = [];
  whenOver(f: () => void) {
    if (this.closed) f();
    else this.over.push(f);
  }
  finish(reason?: string, lost = false) {
    if (this.closed) return;
    this.closed = true;
    for (const f of this.over.splice(0)) f();
    this.lost = lost;
    this.conn.streams.delete(this.sid);
    if (this.listenerCount('close') && !this.queue.length) this.emit('close', reason, lost);
    else {
      this.closedEarly = true;
      this.closeReason = reason;
    }
  }
}

interface ConnectorConn {
  connectorId: string;
  groupId: string;
  ws: WebSocket;
  /** Hash of the secret this channel was opened with (or confirmed later): it ends with that secret. */
  secretHash?: string;
  streams: Map<number, Stream>;
  pending: Map<number, { resolve: (s: Stream) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>;
  sendJson: (m: object) => void;
}

/**
 * A control message of a connector, or null. Connectors are not trusted here: an exception in a socket handler ends the
 * whole process, so one hijacked connector (`null` is valid JSON) would take the gateway down for everyone.
 */
export function controlMessage(
  raw: string,
): { t?: string; sid: number; msg?: string; win?: number; n?: number; lost?: boolean } | null {
  let m: Record<string, unknown> | null;
  try {
    m = JSON.parse(raw) as Record<string, unknown> | null;
  } catch {
    return null;
  }
  if (!m || typeof m !== 'object' || typeof m.sid !== 'number') return null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  return {
    t: typeof m.t === 'string' ? m.t : undefined,
    sid: m.sid,
    msg: typeof m.msg === 'string' ? m.msg.slice(0, 300) : undefined,
    win: num(m.win),
    n: num(m.n),
    ...(m.lost === true ? { lost: true } : {}),
  };
}

/** WebSocket close reasons may have 123 BYTES; a longer one throws, and the connection would stay open. */
export function closeReason(text: string): string {
  const b = Buffer.from(text);
  if (b.length <= 123) return text;
  let end = 120;
  while ((b[end]! & 0xc0) === 0x80) end--; // not in the middle of a character
  return b.subarray(0, end).toString('utf8');
}

/** No connector of the group has a stream channel on any replica (all offline, or none connected yet). */
export class NoStreamError extends Error {
  readonly code = 'DNB_NO_STREAM';
  constructor() {
    super('no connector in this group has a stream connection');
  }
}

export class StreamHub {
  private conns = new Map<string, ConnectorConn>();
  private nextSid = 1;
  /** Multi-replica hooks (set by the app): presence announcements and cross-replica forwarding. */
  onAttach?: (connectorId: string, groupId: string) => void;
  onDetach?: (connectorId: string) => void;
  forwarder?: (groupId: string, appId: string, host: string, port: number) => Promise<OpenStream | null>;

  /** Drop a connector's stream channel and every stream on it (revocation). */
  kick(connectorId: string, reason = 'connector revoked', code = 4401): boolean {
    const c = this.conns.get(connectorId);
    if (!c) return false;
    for (const s of c.streams.values()) s.finish(reason, true);
    c.ws.close(code, reason);
    c.ws.terminate();
    this.detach(connectorId, c.ws);
    return true;
  }

  /** Connector streams attached to this replica (for presence refresh). */
  local(): { connectorId: string; groupId: string; secretHash?: string }[] {
    return [...this.conns.values()]
      .filter((c) => c.ws.readyState === c.ws.OPEN)
      .map((c) => ({
        connectorId: c.connectorId,
        groupId: c.groupId,
        ...(c.secretHash ? { secretHash: c.secretHash } : {}),
      }));
  }

  /** Register a connector's stream socket. A reconnect replaces the previous socket. */
  attach(connectorId: string, groupId: string, ws: WebSocket, secretHash?: string) {
    // A reconnect supersedes the old channel: end ITS streams and pending opens now. (Its 'close' event
    // arrives later and is ignored by detach, which only acts on the current channel.)
    const old = this.conns.get(connectorId);
    if (old) {
      old.ws.close(4000, 'superseded');
      this.closeConn(old, 'connector reconnected');
    }
    const conn: ConnectorConn = {
      connectorId,
      groupId,
      ws,
      secretHash,
      streams: new Map(),
      pending: new Map(),
      sendJson: (m) => {
        if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(m));
      },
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
        if (!p) {
          if (m.t === 'opened' && !conn.streams.has(m.sid)) conn.sendJson({ t: 'close', sid: m.sid });
          return;
        }
        clearTimeout(p.timer);
        conn.pending.delete(m.sid);
        if (m.t === 'opened' && !(typeof m.win === 'number' && m.win > 0)) {
          conn.sendJson({ t: 'close', sid: m.sid });
          p.reject(new Error('the connector offered no receive window'));
        } else if (m.t === 'opened') {
          const s = new Stream(m.sid, connectorId, conn);
          s.peerWin = Math.min(Math.max(m.win!, 64 * 1024), 16 * 1024 * 1024);
          conn.streams.set(m.sid, s);
          p.resolve(s);
        } else p.reject(new Error(m.msg ?? 'connector refused the stream'));
      } else if (m.t === 'ack' && typeof m.n === 'number' && m.n > 0) conn.streams.get(m.sid)?.onAck(m.n);
      else if (m.t === 'close')
        conn.streams
          .get(m.sid)
          ?.finish(m.msg ?? (m.lost ? 'the app broke the connection' : 'closed by connector'), m.lost === true);
    });
    ws.on('close', () => this.detach(connectorId, ws));
    ws.on('error', () => this.detach(connectorId, ws));
  }

  /** The connector showed its new secret on this channel, so it may stay open after the old one ends. */
  confirm(connectorId: string, ws: WebSocket, secretHash: string) {
    const c = this.conns.get(connectorId);
    if (c?.ws === ws) c.secretHash = secretHash;
  }

  detach(connectorId: string, ws: WebSocket) {
    const c = this.conns.get(connectorId);
    if (!c || c.ws !== ws) return;
    this.conns.delete(connectorId);
    this.onDetach?.(connectorId);
    this.closeConn(c, 'connector disconnected');
  }
  private closeConn(c: ConnectorConn, reason: string) {
    for (const s of [...c.streams.values()]) s.finish(reason, true);
    for (const p of c.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    c.pending.clear();
  }

  /** Connected connectors for a group (for health and load spreading). */
  connected(groupId: string): string[] {
    return [...this.conns.values()]
      .filter((c) => c.groupId === groupId && c.ws.readyState === c.ws.OPEN)
      .map((c) => c.connectorId);
  }

  /** Open a TCP stream to host:port through any connected connector of the group. */
  async open(
    groupId: string,
    appId: string,
    host: string,
    port: number,
    opts: { localOnly?: boolean } = {},
  ): Promise<OpenStream> {
    const candidates = [...this.conns.values()].filter((c) => c.groupId === groupId && c.ws.readyState === c.ws.OPEN);
    if (!candidates.length && !opts.localOnly && this.forwarder) {
      const remote = await this.forwarder(groupId, appId, host, port);
      if (remote) return remote;
    }
    if (!candidates.length) throw new NoStreamError();
    // Least-loaded connector first, but one that just failed for this app last: it has no open streams, so it would always
    // look least loaded and get nearly every connection.
    const failedLately = (c: ConnectorConn) =>
      Date.now() - (this.failures.get(`${c.connectorId} ${appId}`) ?? 0) < FAILED_LATELY_MS ? 1 : 0;
    candidates.sort((a, b) => failedLately(a) - failedLately(b) || a.streams.size - b.streams.size);
    // Another connector gets a chance if one says no. But an address that swallows everything takes the whole time with each of
    // them: then the person hears it now, not after 10 seconds for every connector.
    let first: unknown;
    const enough = Date.now() + OPEN_TIMEOUT_MS * 0.9;
    for (const conn of candidates) {
      if (first !== undefined && Date.now() >= enough) throw first;
      try {
        const s = await this.openOn(conn, appId, host, port);
        this.failures.delete(`${conn.connectorId} ${appId}`);
        return s;
      } catch (e) {
        first ??= e;
        if (this.failures.size > 10_000) this.failures.clear();
        this.failures.set(`${conn.connectorId} ${appId}`, Date.now());
      }
    }
    // The group's other connectors may be attached to another replica.
    if (!opts.localOnly && this.forwarder && Date.now() < enough) {
      const remote = await this.forwarder(groupId, appId, host, port).catch(() => null);
      if (remote) return remote;
    }
    throw first;
  }
  private failures = new Map<string, number>();
  private openOn(conn: ConnectorConn, appId: string, host: string, port: number): Promise<OpenStream> {
    if (this.nextSid >= 0xfffffff0) this.nextSid = 1; // u32 stream ids, wrap safely
    const sid = this.nextSid++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        conn.pending.delete(sid);
        reject(new Error('connector did not open the stream in time'));
      }, OPEN_TIMEOUT_MS);
      conn.pending.set(sid, { resolve, reject, timer });
      conn.sendJson({ t: 'open', sid, appId, host, port, win: STREAM_WINDOW });
    });
  }

  /**
   * Shutdown: end every stream and pending open now (their 'close' events would find the map already empty),
   * withdraw this replica's presence for each connector so others stop routing here, and drop the sockets
   * (connectors reconnect to another replica).
   */
  close() {
    // Out of the map first: the socket's own 'close' (sync or later) must not report the same connector again.
    for (const [id, c] of [...this.conns]) {
      this.conns.delete(id);
      this.closeConn(c, 'shutting down');
      this.onDetach?.(id);
      c.ws.terminate();
    }
  }
}
