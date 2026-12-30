import { EventEmitter } from 'node:events';
import type { ServerResponse } from 'node:http';
import type { TunnelStream } from './streams.ts';

/**
 * How much of the line one person, one agent or one organization may take, so that a big copy doesn't slow everybody down.
 * Counted by each copy of DNB for itself, in both directions together.
 */
export class Bandwidth {
  private buckets = new Map<string, { debt: number; at: number }>();

  /** `n` bytes went through for `key`. How many milliseconds until the next ones may (0: at once)? A second's worth may come in a rush. */
  spend(key: string, bytesPerSecond: number, n: number, now = Date.now()): number {
    if (!(bytesPerSecond > 0)) return 0;
    const b = this.buckets.get(key) ?? { debt: -bytesPerSecond, at: now };
    b.debt = Math.max(-bytesPerSecond, b.debt - ((now - b.at) / 1000) * bytesPerSecond) + n;
    b.at = now;
    this.buckets.set(key, b);
    if (this.buckets.size > 10_000) this.forget(now);
    return b.debt > 0 ? Math.ceil((b.debt / bytesPerSecond) * 1000) : 0;
  }
  private forget(now: number) {
    for (const [k, b] of this.buckets) if (b.debt <= 0 && now - b.at > 1000) this.buckets.delete(k);
  }
  get size() {
    return this.buckets.size;
  }
}
export const bytesPerSecond = (mbit: number | undefined) => ((mbit ?? 0) * 1_000_000) / 8;

/**
 * The same stream, no faster than `pace` allows: after each piece it says how long to wait. Waiting uses the flow control that is there
 * anyway, so nothing piles up: the other side stops sending.
 */
export class PacedStream extends EventEmitter implements TunnelStream {
  private s: TunnelStream;
  private pace: (bytes: number) => number;
  private paused = false;
  private resting?: NodeJS.Timeout;
  private writing?: NodeJS.Timeout;
  /** The stream itself has room again, or never lacked it. */
  private room = true;
  constructor(s: TunnelStream, pace: (bytes: number) => number) {
    super();
    this.s = s;
    this.pace = pace;
    // Only when somebody listens here: until then the stream keeps what arrives.
    this.on('newListener', (event: string) => {
      if (event === 'data' && !this.listenerCount('data')) queueMicrotask(() => this.take());
      if (event === 'close' && !this.listenerCount('close'))
        queueMicrotask(() =>
          s.on('close', (why?: string, lost?: boolean) => {
            clearTimeout(this.resting);
            clearTimeout(this.writing);
            this.emit('close', why, lost);
          }),
        );
    });
    s.on('drain', () => {
      this.room = true;
      if (!this.writing) this.emit('drain');
    });
  }
  private take() {
    this.s.on('data', (d: Buffer) => {
      this.emit('data', d);
      const wait = this.pace(d.length);
      if (wait <= 0 || this.resting) return;
      this.s.pause();
      this.resting = setTimeout(() => {
        this.resting = undefined;
        if (!this.paused) this.s.resume();
      }, wait);
    });
  }
  write(data: Buffer): boolean {
    this.room = this.s.write(data);
    const wait = this.pace(data.length);
    if (wait > 0 && !this.writing)
      this.writing = setTimeout(() => {
        this.writing = undefined;
        if (this.room) this.emit('drain');
      }, wait);
    return this.room && !this.writing;
  }
  end(lost?: boolean) {
    clearTimeout(this.resting);
    clearTimeout(this.writing);
    this.s.end(lost);
  }
  pause() {
    this.paused = true;
    this.s.pause();
  }
  resume() {
    this.paused = false;
    if (!this.resting) this.s.resume();
  }
  get sid() {
    return this.s.sid;
  }
  get connectorId() {
    return this.s.connectorId;
  }
  get bytesIn() {
    return this.s.bytesIn;
  }
  get bytesOut() {
    return this.s.bytesOut;
  }
}

const LOOK_MS = 10_000;
/** Below this (bytes a second), while something waits to be read, nobody is really reading. */
const SLOWEST = 1024;
export const UNREAD_AFTER_MS = 30_000;
export const MAX_UNREAD = 20;
export const LONGEST_UNREAD_MS = 10 * 60_000;

/**
 * Answers that nobody reads. Each holds about a megabyte, for as long as the access lasts. A paused download is fine; hundreds of them
 * are not: of one person, the oldest beyond MAX_UNREAD end, and each ends after ten minutes.
 */
export class Unread {
  private open = new Set<{
    who: string;
    raw: ServerResponse;
    written: number;
    at: number;
    since?: number;
    end: () => void;
  }>();
  private timer: NodeJS.Timeout;
  constructor() {
    this.timer = setInterval(() => this.look(), LOOK_MS);
    this.timer.unref?.();
  }
  /** Returns what to call when the answer is over. */
  watch(who: string, raw: ServerResponse, end: () => void, now = Date.now()): () => void {
    const e = { who, raw, written: raw.socket?.bytesWritten ?? 0, at: now, end };
    this.open.add(e);
    return () => this.open.delete(e);
  }
  look(now = Date.now()) {
    const unread = new Map<string, { since: number; end: () => void }[]>();
    for (const e of this.open) {
      const written = e.raw.socket?.bytesWritten ?? 0;
      const slow = e.raw.writableNeedDrain && written - e.written < (SLOWEST * (now - e.at)) / 1000;
      e.since = slow ? (e.since ?? e.at) : undefined;
      e.written = written;
      e.at = now;
      if (e.since === undefined || now - e.since < UNREAD_AFTER_MS) continue;
      if (now - e.since >= LONGEST_UNREAD_MS) e.end();
      else unread.set(e.who, [...(unread.get(e.who) ?? []), { since: e.since, end: e.end }]);
    }
    for (const list of unread.values())
      for (const e of list.sort((a, b) => a.since - b.since).slice(0, Math.max(0, list.length - MAX_UNREAD))) e.end();
  }
  close() {
    clearInterval(this.timer);
  }
}
