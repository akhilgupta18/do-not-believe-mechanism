import { readdirSync, readFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Minimal database abstraction. All SQL in the codebase is parameterised ($1, $2, ...);
 * string interpolation of user input into SQL is forbidden (see docs/developer-guide.md).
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
}

export async function createDb(opts: { url?: string; dataDir?: string }): Promise<Db> {
  if (opts.url) return createPgDb(opts.url);
  return createPgliteDb(opts.dataDir);
}

async function createPgliteDb(dataDir?: string): Promise<Db> {
  const { PGlite } = await import('@electric-sql/pglite');
  if (dataDir) mkdirSync(dataDir, { recursive: true });
  const pg = dataDir ? new PGlite(dataDir) : new PGlite();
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
  const make = (direct: boolean): Db => ({
    driver: 'pglite',
    query: <T>(sql: string, params?: unknown[]) => (direct ? raw.query<T>(sql, params) : lock(() => raw.query<T>(sql, params))),
    one: async <T>(sql: string, params?: unknown[]) => (await make(direct).query<T>(sql, params))[0],
    tx: <T>(fn: (db: Db) => Promise<T>): Promise<T> => direct ? fn(make(true)) : lock(async () => {
      // NOTE: inside fn, always use the provided handle; using the outer db would deadlock.
      await pg.exec('BEGIN');
      try { const r = await fn(make(true)); await pg.exec('COMMIT'); return r; }
      catch (e) { await pg.exec('ROLLBACK'); throw e; }
    }),
    exec: (sql: string) => (direct ? pg.exec(sql).then(() => undefined) : lock(async () => { await pg.exec(sql); })),
    ping: async () => { await raw.query('SELECT 1'); return true; },
    close: () => pg.close(),
  });
  return make(false);
}

async function createPgDb(url: string): Promise<Db> {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool({ connectionString: url, max: Number(process.env.DATABASE_POOL_MAX ?? 10) });
  const wrap = (c: { query: (s: string, p?: unknown[]) => Promise<{ rows: any[] }> }): Omit<Db, 'tx' | 'close' | 'driver'> => ({
    query: async (sql, params = []) => (await c.query(sql, params)).rows,
    one: async (sql, params = []) => (await c.query(sql, params)).rows[0],
    exec: async (sql) => { await c.query(sql); },
    ping: async () => { await c.query('SELECT 1'); return true; },
  });
  const db: Db = {
    driver: 'pg',
    ...wrap(pool),
    tx: async (fn) => {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const inner: Db = { ...wrap(client), driver: 'pg', tx: (f) => f(inner), close: async () => {} };
        const r = await fn(inner);
        await client.query('COMMIT');
        return r;
      } catch (e) { await client.query('ROLLBACK'); throw e; }
      finally { client.release(); }
    },
    close: () => pool.end(),
  };
  return db;
}

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'migrations');

export async function migrate(db: Db): Promise<string[]> {
  await db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
  const applied = new Set((await db.query<{ name: string }>('SELECT name FROM schema_migrations')).map((r) => r.name));
  const files = readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith('.sql')).sort();
  const ran: string[] = [];
  for (const f of files) {
    if (applied.has(f)) continue;
    const sql = readFileSync(join(MIGRATIONS_DIR, f), 'utf8');
    await db.tx(async (t) => {
      await t.exec(sql);
      await t.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f]);
    });
    ran.push(f);
  }
  return ran;
}
