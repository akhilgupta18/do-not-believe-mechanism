import { readdirSync, readFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { envNumber } from '../config.ts';
import { currentScope, type DbScope } from './scope.ts';

/**
 * Minimal database abstraction. All SQL in the codebase is parameterised ($1, $2, ...);
 * string interpolation of user input into SQL is forbidden (see docs/development/README.md).
 *
 * Two drivers:
 *   - `pg`     : real PostgreSQL (production, docker compose). Selected when DATABASE_URL is set.
 *   - `pglite` : embedded PostgreSQL (WASM) for zero-dependency local dev and tests.
 */
export interface Db {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  one<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined>;
  tx<T>(fn: (db: Db) => Promise<T>): Promise<T>;
  exec(sql: string): Promise<void>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
  driver: 'pg' | 'pglite';
  /** Turn on row-level security enforcement (after migrations). Returns false if the DB can't do it. */
  enableRls(): Promise<boolean>;
  readonly rls: boolean;
  /** LISTEN on a channel. `onGap` fires when notifications may have been missed (reconnect). */
  listen(channel: string, cb: (payload: string) => void, onGap?: () => void): Promise<() => Promise<void>>;
  /** pg driver only: the connection URL (tests open a second, independent pool with it). */
  readonly url?: string;
}

/** Applied (once per connection, then only when it changes) before a query runs. */
const APPLY_SCOPE = `SELECT set_config('dnb.tenant_id', $1, false), set_config('dnb.bypass', $2, false)`;
const scopeKey = (s: DbScope) => (s.system ? 'S' : `T:${s.tenantId ?? ''}`);
const scopeParams = (s: DbScope) => [s.system ? '' : (s.tenantId ?? ''), s.system ? 'on' : 'off'];

/** `snapshot`: an in-memory database starts as a copy of this data directory (tests). */
export async function createDb(opts: { url?: string; dataDir?: string; snapshot?: Blob }): Promise<Db> {
  if (opts.url) return createPgDb(opts.url);
  return createPgliteDb(opts.dataDir, opts.snapshot);
}

async function createPgliteDb(dataDir?: string, snapshot?: Blob): Promise<Db> {
  const { PGlite } = await import('@electric-sql/pglite');
  if (dataDir) mkdirSync(dataDir, { recursive: true });
  const pg = dataDir ? new PGlite(dataDir) : new PGlite({ loadDataDir: snapshot });
  await pg.waitReady;
  // PGlite is single-connection; serialise transactions so concurrent requests can't interleave.
  let chain: Promise<unknown> = Promise.resolve();
  const lock = <T>(fn: () => Promise<T>): Promise<T> => {
    const run = chain.then(fn, fn);
    chain = run.catch(() => undefined);
    return run;
  };
  const raw = {
    query: async <T>(sql: string, params: unknown[] = []) => (await pg.query<T>(sql, params as any[])).rows,
  };
  // Single connection: track the applied scope and switch only when it changes.
  let rls = false; let applied = '';
  const applyScope = async (s: DbScope) => {
    if (!rls) return;
    const k = scopeKey(s);
    if (k === applied) return;
    await raw.query(APPLY_SCOPE, scopeParams(s));
    applied = k;
  };
  const make = (direct: boolean): Db => ({
    driver: 'pglite',
    get rls() { return rls; },
    enableRls: async () => {
      rls = true; applied = '';
      try { await pg.exec('SET ROLE dnb_app'); return true; } catch { return false; }
    },
    query: <T>(sql: string, params?: unknown[]) => {
      if (direct) return raw.query<T>(sql, params);
      const scope = currentScope();
      return lock(async () => { await applyScope(scope); return raw.query<T>(sql, params); });
    },
    one: async <T>(sql: string, params?: unknown[]) => (await make(direct).query<T>(sql, params))[0],
    tx: <T>(fn: (db: Db) => Promise<T>): Promise<T> => direct ? fn(make(true)) : lock(async () => {
      // NOTE: inside fn, always use the provided handle; using the outer db would deadlock.
      await applyScope(currentScope());
      await pg.exec('BEGIN');
      try { const r = await fn(make(true)); await pg.exec('COMMIT'); return r; }
      catch (e) { await pg.exec('ROLLBACK'); throw e; }
    }),
    exec: (sql: string) => (direct ? pg.exec(sql).then(() => undefined) : lock(async () => { await pg.exec(sql); })),
    ping: async () => { await raw.query('SELECT 1'); return true; },
    close: () => pg.close(),
    listen: async (channel, cb) => { const un = await pg.listen(channel, (p: string) => cb(p)); return async () => { await un(); }; },
  });
  return make(false);
}

async function createPgDb(url: string): Promise<Db> {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool({ connectionString: url, max: envNumber('DATABASE_POOL_MAX', 10, { min: 1 }) });
  // An idle pooled connection can be ended by the server (restart, failover, admin terminate). pg then
  // emits 'error' on the pool; unhandled, that would crash the process. The pool replaces the client.
  pool.on('error', (err) => console.error(JSON.stringify({ level: 'warn', msg: 'idle database connection lost; it will be replaced', code: (err as { code?: string }).code })));
  const wrap = (c: { query: (s: string, p?: unknown[]) => Promise<{ rows: any[] }> }): Pick<Db, 'query' | 'one' | 'exec' | 'ping'> => ({
    query: async (sql, params = []) => (await c.query(sql, params)).rows,
    one: async (sql, params = []) => (await c.query(sql, params)).rows[0],
    exec: async (sql) => { await c.query(sql); },
    ping: async () => { await c.query('SELECT 1'); return true; },
  });
  let rls = false; let useRole = false;
  const listeners = new Set<() => Promise<void>>();
  type Client = import('pg').PoolClient & { __dnbScope?: string; __dnbRole?: boolean };
  // A pooled connection keeps its scope; re-apply only when this query's scope differs.
  const applyScope = async (c: Client, s: DbScope) => {
    if (!rls) return;
    if (useRole && !c.__dnbRole) { await c.query('SET ROLE dnb_app'); c.__dnbRole = true; }
    const k = scopeKey(s);
    if (c.__dnbScope === k) return;
    await c.query(APPLY_SCOPE, scopeParams(s));
    c.__dnbScope = k;
  };
  const scoped = async <T>(fn: (c: Client) => Promise<T>): Promise<T> => {
    const scope = currentScope();
    const c = (await pool.connect()) as Client;
    try { await applyScope(c, scope); const r = await fn(c); c.release(); return r; }
    catch (e) { c.release(e instanceof Error && /terminat|connection/i.test(e.message) ? e : undefined); throw e; }
  };
  const db: Db = {
    driver: 'pg',
    url,
    get rls() { return rls; },
    enableRls: async () => {
      const c = await pool.connect();
      rls = true;
      try { await c.query('SET ROLE dnb_app'); await c.query('RESET ROLE'); useRole = true; return true; }
      catch { return false; } finally { c.release(); }
    },
    query: async (sql, params = []) => (await (rls ? scoped((c) => c.query(sql, params)) : pool.query(sql, params))).rows,
    one: async (sql, params = []) => (await (rls ? scoped((c) => c.query(sql, params)) : pool.query(sql, params))).rows[0],
    exec: async (sql) => { await (rls ? scoped((c) => c.query(sql)) : pool.query(sql)); },
    ping: async () => { await pool.query('SELECT 1'); return true; },
    tx: async (fn) => {
      const client = (await pool.connect()) as Client;
      let broken: Error | undefined;
      try {
        await applyScope(client, currentScope());
        await client.query('BEGIN');
        const inner: Db = { ...wrap(client), driver: 'pg', tx: (f) => f(inner), close: async () => {}, enableRls: async () => rls, get rls() { return rls; }, listen: db.listen };
        const r = await fn(inner);
        await client.query('COMMIT');
        return r;
      } catch (e) {
        // A connection that can't roll back is dead: drop it from the pool, and report the ORIGINAL error.
        try { await client.query('ROLLBACK'); } catch (r) { broken = r as Error; }
        throw e;
      } finally { client.release(broken); }
    },
    close: async () => { for (const stop of [...listeners]) await stop(); await pool.end(); },
    listen: async (channel, cb, onGap) => {
      if (!/^[a-z_][a-z0-9_]*$/.test(channel)) throw new Error('bad channel');
      let client: InstanceType<typeof pg.Client> | undefined; let stopped = false;
      const connect = async (): Promise<void> => {
        if (stopped) return;
        const c = new pg.Client({ connectionString: url });
        // Exactly one retry per attempt: a failed connect() both rejects AND emits 'end', and scheduling from
        // each would double the number of reconnect loops every second for as long as the database is down.
        let lost = false;
        const retry = () => {
          if (stopped || lost) return;
          lost = true; onGap?.();
          setTimeout(() => void connect().catch(() => undefined), 1000).unref();
        };
        c.on('notification', (n) => { if (n.channel === channel) cb(n.payload ?? ''); });
        c.on('error', () => undefined);
        c.on('end', retry);
        client = c;
        try { await c.connect(); await c.query(`LISTEN ${channel}`); onGap?.(); }
        catch { retry(); try { await c.end(); } catch { /* ignore */ } }
      };
      await connect();
      const stop = async () => { stopped = true; listeners.delete(stop); try { await client?.end(); } catch { /* ignore */ } };
      listeners.add(stop);
      return stop;
    },
  };
  return db;
}

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'migrations');

/**
 * Cluster-wide lock for schema changes and first-run setup: several replicas start at once (a fresh
 * Helm install with 2 replicas, a rolling upgrade with surge). Transaction-scoped, so it is released at
 * commit/rollback even if the process dies.
 */
export const SCHEMA_LOCK = `SELECT pg_advisory_xact_lock(hashtext('dnb:schema'))`;

/** Migrations this version knows, in order. */
export const migrationFiles = () => readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith('.sql')).sort();

export async function migrate(db: Db): Promise<string[]> {
  await db.tx(async (t) => {
    await t.query(SCHEMA_LOCK); // concurrent CREATE TABLE IF NOT EXISTS can otherwise fail on pg_type
    await t.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  });
  const applied = new Set((await db.query<{ name: string }>('SELECT name FROM schema_migrations')).map((r) => r.name));
  const files = migrationFiles();
  const ran: string[] = [];
  for (const f of files) {
    if (applied.has(f)) continue;
    const sql = readFileSync(join(MIGRATIONS_DIR, f), 'utf8');
    const did = await db.tx(async (t) => {
      // One replica at a time; whoever waited re-checks and skips what the other one already applied.
      await t.query(SCHEMA_LOCK);
      if (await t.one('SELECT 1 FROM schema_migrations WHERE name = $1', [f])) return false;
      // Migrations run in system mode (row-level security policies must not hide rows from them).
      await t.query(`SELECT set_config('dnb.bypass', 'on', true)`);
      await t.exec(sql);
      await t.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f]);
      return true;
    });
    if (did) ran.push(f);
  }
  return ran;
}
