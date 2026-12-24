import { systemDb, type Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';

/**
 * Cluster-wide request budgets (tenant plan budgets, per-session and per-agent limits).
 *
 * Fixed one-minute windows. Each replica counts locally and, once per second, adds its deltas to
 * `rate_counters` with ONE batched upsert, learning the cluster-wide totals in the same round trip.
 * A decision uses (last known cluster total + local unflushed count), so the cluster as a whole stays
 * within the limit up to about one flush interval of traffic, with no per-request database write.
 */
export class SharedRateLimiter {
  private local = new Map<string, number>();   // `${window}|${key}` → unflushed increments
  private global = new Map<string, number>();  // `${window}|${key}` → last known cluster total
  private timer?: NodeJS.Timeout;
  private flushing?: Promise<void>;
  private sweeps = 0;
  private db: Db;
  private flushMs: number;
  /** Counts handed to the database by a flush still in progress. */
  private inflight = new Map<string, number>();
  constructor(db: Db, flushMs: number = 1000) { this.db = systemDb(db) /* rate_counters: installation-wide */; this.flushMs = flushMs; }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => void this.flush().catch(() => undefined), this.flushMs);
    this.timer.unref?.();
  }
  async stop() { if (this.timer) clearInterval(this.timer); this.timer = undefined; await this.flush().catch(() => undefined); }

  private window(now = Date.now()) { return Math.floor(now / 60_000) * 60_000; }

  /** Count one request against `key`; false when the cluster-wide budget for this minute is used up. */
  take(key: string, limitPerMinute: number): boolean {
    if (!(limitPerMinute > 0)) return true;
    const k = `${this.window()}|${key}`;
    // Counts being written right now are in neither map until the write returns: count them too.
    const used = (this.global.get(k) ?? 0) + (this.local.get(k) ?? 0) + (this.inflight.get(k) ?? 0);
    if (used >= limitPerMinute) return false;
    this.local.set(k, (this.local.get(k) ?? 0) + 1);
    return true;
  }

  async flush(): Promise<void> {
    if (this.flushing) return this.flushing;
    this.flushing = (async () => {
      const cur = this.window();
      for (const k of this.global.keys()) if (Number(k.split('|')[0]) < cur) this.global.delete(k);
      if (!this.local.size) {
        // Nothing to send: still refresh the cluster totals of keys this replica is tracking.
        const tracked = [...this.global.keys()].map((k) => k.slice(k.indexOf('|') + 1));
        if (!tracked.length) return;
        const rows = await asSystem(() => this.db.query<{ key: string; count: number }>(`SELECT key, count FROM rate_counters WHERE window_start = $1 AND key = ANY($2::text[])`, [new Date(cur).toISOString(), tracked])).catch(() => []);
        for (const r of rows) this.global.set(`${cur}|${r.key}`, r.count);
        return;
      }
      // Sorted: replicas upserting overlapping keys in the same order can't deadlock each other.
      const entries = [...this.local].sort(([a], [b]) => (a < b ? -1 : 1)); this.local.clear(); this.inflight = new Map(entries);
      const windows = entries.map(([k]) => new Date(Number(k.split('|')[0])).toISOString());
      const keys = entries.map(([k]) => k.slice(k.indexOf('|') + 1));
      const counts = entries.map(([, c]) => c);
      try {
        const rows = await asSystem(() => this.db.query<{ key: string; window_start: Date; count: number }>(
          `INSERT INTO rate_counters (key, window_start, count) SELECT * FROM unnest($1::text[], $2::timestamptz[], $3::int[])
           ON CONFLICT (key, window_start) DO UPDATE SET count = rate_counters.count + EXCLUDED.count RETURNING key, window_start, count`, [keys, windows, counts]));
        for (const r of rows) {
          const w = new Date(r.window_start).getTime();
          if (w >= cur) this.global.set(`${w}|${r.key}`, r.count);
        }
        this.inflight = new Map();        // now part of the cluster totals
      } catch {
        this.inflight = new Map();        // merged back into the local counts below
        // DB unavailable: keep counting locally (fail open on the shared part only).
        // Past minutes no longer matter: dropping them keeps memory bounded during a long outage.
        for (const [k, c] of entries) if (Number(k.split('|')[0]) >= cur) this.local.set(k, (this.local.get(k) ?? 0) + c);
      }
      if (++this.sweeps % 60 === 0) await asSystem(() => this.db.query(`DELETE FROM rate_counters WHERE window_start < now() - interval '10 minutes'`)).catch(() => undefined);
    })().finally(() => { this.flushing = undefined; });
    return this.flushing;
  }
}

/** How much may be going on at the same moment (on this replica), per key. `take` returns the way to give the place back. */
export class InFlight {
  private n = new Map<string, number>();
  take(key: string, limit: number): (() => void) | null {
    const now = this.n.get(key) ?? 0;
    if (now >= limit) return null;
    this.n.set(key, now + 1);
    let done = false;
    return () => {
      if (done) return; done = true;
      const left = (this.n.get(key) ?? 1) - 1;
      if (left > 0) this.n.set(key, left); else this.n.delete(key);
    };
  }
  /** All of them or none. */
  takeAll(wanted: [string, number][]): (() => void) | null {
    const got: (() => void)[] = []; const giveBack = () => { for (const g of got) g(); };
    for (const [key, limit] of wanted) { const g = this.take(key, limit); if (!g) { giveBack(); return null; } got.push(g); }
    return giveBack;
  }
}
