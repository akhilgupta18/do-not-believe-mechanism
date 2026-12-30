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
  private local = new Map<string, number>(); // `${window}|${key}` → unflushed increments
  private global = new Map<string, number>(); // `${window}|${key}` → last known cluster total
  private timer?: NodeJS.Timeout;
  private flushing?: Promise<void>;
  private sweeps = 0;
  private db: Db;
  private flushMs: number;
  /** Counts handed to the database by a flush still in progress. */
  private inflight = new Map<string, number>();
  constructor(db: Db, flushMs: number = 1000) {
    this.db = systemDb(db); /* rate_counters: installation-wide */
    this.flushMs = flushMs;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => void this.flush().catch(() => undefined), this.flushMs);
    this.timer.unref?.();
  }
  async stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
    await this.flush().catch(() => undefined);
  }

  private window(now = Date.now()) {
    return Math.floor(now / 60_000) * 60_000;
  }

  /** Is there something left of this minute's budget? Counts nothing. */
  left(key: string, limitPerMinute: number): boolean {
    if (!(limitPerMinute > 0)) return true;
    const k = `${this.window()}|${key}`;
    // Counts being written right now are in neither map until the write returns: count them too.
    return (this.global.get(k) ?? 0) + (this.local.get(k) ?? 0) + (this.inflight.get(k) ?? 0) < limitPerMinute;
  }

  /** Count one request against `key`; false when the cluster-wide budget for this minute is used up. */
  take(key: string, limitPerMinute: number): boolean {
    if (!(limitPerMinute > 0)) return true;
    if (!this.left(key, limitPerMinute)) return false;
    const k = `${this.window()}|${key}`;
    this.local.set(k, (this.local.get(k) ?? 0) + 1);
    return true;
  }

  /** Counts, and says how many it is now this minute, as far as this copy knows. For limits that decide by themselves. */
  add(key: string): number {
    const k = `${this.window()}|${key}`;
    this.local.set(k, (this.local.get(k) ?? 0) + 1);
    return (this.global.get(k) ?? 0) + this.local.get(k)! + (this.inflight.get(k) ?? 0);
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
        const rows = await asSystem(() =>
          this.db.query<{ key: string; count: number }>(
            `SELECT key, count FROM rate_counters WHERE window_start = $1 AND key = ANY($2::text[])`,
            [new Date(cur).toISOString(), tracked],
          ),
        ).catch(() => []);
        for (const r of rows) this.global.set(`${cur}|${r.key}`, r.count);
        return;
      }
      // Sorted: replicas upserting overlapping keys in the same order can't deadlock each other.
      const entries = [...this.local].sort(([a], [b]) => (a < b ? -1 : 1));
      this.local.clear();
      this.inflight = new Map(entries);
      const windows = entries.map(([k]) => new Date(Number(k.split('|')[0])).toISOString());
      const keys = entries.map(([k]) => k.slice(k.indexOf('|') + 1));
      const counts = entries.map(([, c]) => c);
      try {
        const rows = await asSystem(() =>
          this.db.query<{ key: string; window_start: Date; count: number }>(
            `INSERT INTO rate_counters (key, window_start, count) SELECT * FROM unnest($1::text[], $2::timestamptz[], $3::int[])
           ON CONFLICT (key, window_start) DO UPDATE SET count = rate_counters.count + EXCLUDED.count RETURNING key, window_start, count`,
            [keys, windows, counts],
          ),
        );
        for (const r of rows) {
          const w = new Date(r.window_start).getTime();
          if (w >= cur) this.global.set(`${w}|${r.key}`, r.count);
        }
        this.inflight = new Map(); // now part of the cluster totals
      } catch {
        this.inflight = new Map(); // merged back into the local counts below
        // DB unavailable: keep counting locally (fail open on the shared part only).
        // Past minutes no longer matter: dropping them keeps memory bounded during a long outage.
        for (const [k, c] of entries)
          if (Number(k.split('|')[0]) >= cur) this.local.set(k, (this.local.get(k) ?? 0) + c);
      }
      // Without an index on window_start on purpose. Measured with 300,000 rows: it saves 11 ms here, once a minute, and costs 10 to 20 ms
      // for every 5,000 counters written, once a second.
      if (++this.sweeps % 60 === 0)
        await asSystem(() =>
          this.db.query(`DELETE FROM rate_counters WHERE window_start < now() - interval '10 minutes'`),
        ).catch(() => undefined);
    })().finally(() => {
      this.flushing = undefined;
    });
    return this.flushing;
  }
}

/** Counts for each minute in the memory of this copy only. */
export class LocalLimiter {
  private minute = 0;
  private seen = new Map<string, number>();
  take(key: string, limit: number): boolean {
    if (!(limit > 0)) return true;
    const now = Math.floor(Date.now() / 60_000);
    if (now !== this.minute) {
      this.minute = now;
      this.seen.clear();
    }
    const n = (this.seen.get(key) ?? 0) + 1;
    if (n > 1 || this.seen.size < 100_000) this.seen.set(key, n);
    return n <= limit;
  }
}

type Counted = (e: Error | null, r: { current: number; ttl: number }) => void;
interface RouteOptions {
  routeInfo?: { method?: string | string[]; url?: string };
}
/**
 * Where @fastify/rate-limit counts. The limits of single addresses (signing in, codes, registrations) hold for all copies of DNB
 * together: somebody who guesses must not get as many tries again from each. The general limit per internet address stays with each
 * copy: it is there to ward off floods, and a flood from many addresses must not become a flood of rows in the database.
 */
export function sharedStore(limiter: Pick<SharedRateLimiter, 'add'>) {
  return class Store {
    private seen = new Map<string, { n: number; since: number }>();
    private route: string | undefined;
    constructor(_o: unknown, route?: string) {
      this.route = route;
    }
    incr(key: string, done: Counted, timeWindow: number) {
      const now = Date.now();
      let e = this.seen.get(key);
      if (!e || now - e.since >= timeWindow) {
        e = { n: 0, since: now };
        this.seen.delete(key);
        this.seen.set(key, e);
        if (this.seen.size > 20_000) this.seen.delete(this.seen.keys().next().value!); // the oldest
      }
      e.n++;
      // The shared counter knows whole minutes only; longer limits (a few, each for one signed-in person) count here.
      const together = this.route !== undefined && timeWindow <= 60_000 ? limiter.add(`rl:${this.route}:${key}`) : 0;
      done(null, { current: Math.max(e.n, together), ttl: timeWindow - (now - e.since) });
    }
    child(o: RouteOptions) {
      return new Store(o, o.routeInfo?.url ? `${String(o.routeInfo.method)} ${o.routeInfo.url}` : undefined);
    }
  };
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
      if (done) return;
      done = true;
      const left = (this.n.get(key) ?? 1) - 1;
      if (left > 0) this.n.set(key, left);
      else this.n.delete(key);
    };
  }
  count(key: string): number {
    return this.n.get(key) ?? 0;
  }
  /** All of them or none. */
  takeAll(wanted: [string, number][]): (() => void) | null {
    const got: (() => void)[] = [];
    const giveBack = () => {
      for (const g of got) g();
    };
    for (const [key, limit] of wanted) {
      const g = this.take(key, limit);
      if (!g) {
        giveBack();
        return null;
      }
      got.push(g);
    }
    return giveBack;
  }
}
