import { envNumber } from '../config.ts';
import type { Db } from '../db/index.ts';

/**
 * Authorization cache: sessions, app sessions, user facts, policies, settings, risk scores and app
 * lookups, kept for a short TTL (DNB_AUTH_CACHE_SECONDS, default 15; 0 disables) and dropped the
 * moment anything security-relevant changes: database triggers NOTIFY `dnb_invalidate` with the tenant
 * id (triggers in the schema) and every replica LISTENs; the replica that made the change also drops it synchronously,
 * right after the commit, from a NOTICE the same trigger raises on the writing connection. If the listener connection drops, everything is
 * cleared (a missed notification never leaves stale grants beyond that point).
 *
 * Keys are principal-specific (token hashes, user ids, tenant ids), so a cached value is only ever
 * returned to the same principal or tenant it was loaded for. Values must be treated as read-only.
 */
interface Entry {
  tenant: string | null;
  v: unknown;
  exp: number;
}
const MAX_ENTRIES = 200_000;

export class AuthCache {
  private m = new Map<string, Entry>();
  private byTenant = new Map<string, Set<string>>();
  private gens = new Map<string, number>();
  private inflight = new Map<string, { p: Promise<unknown>; at: number }>();
  /** Bumped by clear() (listener gap): invalidates every derived cache. */
  private epoch = 0;
  /** Bumped by ANY invalidation: a load that overlapped one is returned but not stored. */
  private changes = 0;
  private stop?: () => Promise<void>;
  private unhook?: () => void;
  readonly ttlMs = envNumber('DNB_AUTH_CACHE_SECONDS', 15, { integer: false }) * 1000;
  stats = { hits: 0, misses: 0, invalidations: 0 };

  /** Get or load. `tenantOf` names the tenant whose changes invalidate the value. Falsy values are not cached. */
  async get<T>(
    key: string,
    load: () => Promise<T>,
    tenantOf: (v: NonNullable<T>) => string | null | undefined,
    ttlMs = this.ttlMs,
  ): Promise<T> {
    if (ttlMs <= 0) return load();
    const e = this.m.get(key);
    if (e && e.exp > Date.now()) {
      this.stats.hits++;
      return e.v as T;
    }
    // Join a load already in flight only if nothing was invalidated since it started: a load that read
    // the session BEFORE a revocation must not answer requests that arrive AFTER it.
    const pending = this.inflight.get(key);
    if (pending && pending.at === this.changes) return pending.p as Promise<T>;
    this.stats.misses++;
    const before = this.changes;
    const p = load()
      .then((v) => {
        if (v && this.changes === before) this.put(key, tenantOf(v as NonNullable<T>) ?? null, v, ttlMs);
        return v;
      })
      .finally(() => {
        if (this.inflight.get(key)?.p === p) this.inflight.delete(key);
      });
    this.inflight.set(key, { p, at: before });
    return p;
  }

  private put(key: string, tenant: string | null, v: unknown, ttlMs: number) {
    if (this.m.size >= MAX_ENTRIES) {
      const first = this.m.keys().next().value;
      if (first !== undefined) this.drop(first);
    }
    this.m.set(key, { tenant, v, exp: Date.now() + ttlMs });
    if (tenant) {
      let s = this.byTenant.get(tenant);
      if (!s) this.byTenant.set(tenant, (s = new Set()));
      s.add(key);
    }
  }
  private drop(key: string) {
    const e = this.m.get(key);
    if (e?.tenant) this.byTenant.get(e.tenant)?.delete(key);
    this.m.delete(key);
  }

  /** Generation of a tenant's authorization state: derived caches (decisions) are valid while unchanged. */
  gen(tenant: string): string {
    return `${this.epoch}.${this.gens.get(tenant) ?? 0}`;
  }

  invalidateTenant(tenant: string) {
    this.stats.invalidations++;
    this.changes++;
    this.gens.set(tenant, (this.gens.get(tenant) ?? 0) + 1);
    for (const k of this.byTenant.get(tenant) ?? []) this.m.delete(k);
    this.byTenant.delete(tenant);
  }
  clear() {
    this.m.clear();
    this.byTenant.clear();
    this.epoch++;
    this.changes++;
  }

  /** Drop expired entries (keeps memory proportional to live sessions, not to history). */
  sweep(now = Date.now()) {
    for (const [k, e] of this.m) if (e.exp <= now) this.drop(k);
  }
  private sweeper?: NodeJS.Timeout;

  async attach(db: Db) {
    if (this.stop) return;
    // Also with 0, which keeps no values: decisions made elsewhere (web apps, for some seconds) hold only as long as `gen` says so.
    if (this.ttlMs > 0) {
      this.sweeper = setInterval(() => this.sweep(), 60_000);
      this.sweeper.unref?.();
    }
    // This replica's own writes: at once, before it replies. Everyone's (other replicas too): via LISTEN.
    this.unhook = db.onCommittedChange?.((t) => (t ? this.invalidateTenant(t) : this.clear()));
    this.stop = await db.listen(
      'dnb_invalidate',
      (t) => (t ? this.invalidateTenant(t) : this.clear()),
      () => this.clear(),
    );
  }
  async detach() {
    if (this.sweeper) clearInterval(this.sweeper);
    this.unhook?.();
    this.unhook = undefined;
    await this.stop?.();
    this.stop = undefined;
    this.clear();
  }
}

const caches = new WeakMap<Db, AuthCache>();
/** One cache per database (per app instance in tests). */
export function authCache(db: Db): AuthCache {
  let c = caches.get(db);
  if (!c) {
    c = new AuthCache();
    caches.set(db, c);
  }
  return c;
}
