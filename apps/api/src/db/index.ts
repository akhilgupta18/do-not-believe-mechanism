import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { envNumber } from '../config.ts';
import { asSystem, currentScope, type DbScope } from './scope.ts';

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
  /** A transaction as the owner of the tables (migrations, maintenance tools, tests): no row-level security, no scope. */
  ownerTx<T>(fn: (db: Db) => Promise<T>): Promise<T>;
  exec(sql: string): Promise<void>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
  driver: 'pg' | 'pglite';
  /** Turn on row-level security enforcement (after migrations). Returns false if the DB can't do it. */
  /** `look`: only when everything is there already; nothing is created or changed (diagnostics). */
  enableRls(look?: boolean): Promise<boolean>;
  readonly rls: boolean;
  /**
   * pg driver: does something between us and the database hand its connections around (a pooler in transaction or statement
   * mode)? Then what we set on a connection, such as the organization, would hold for whoever gets it next.
   */
  sharesConnections?(): Promise<boolean>;
  /** LISTEN on a channel. `onGap` fires when notifications may have been missed (reconnect). */
  listen(
    channel: string,
    cb: (payload: string) => void,
    onGap?: () => void,
    /** How often to check that the connection still lives. */ probeMs?: number,
  ): Promise<() => Promise<void>>;
  /** pg driver only: the connection URL (tests open a second, independent pool with it). */
  readonly url?: string;
  /**
   * pg driver: called on THIS replica, right after a write that changed authorization state has committed
   * (before the request that made it replies), with the tenant id ('' = unknown). Other replicas learn
   * through LISTEN dnb_invalidate, a few milliseconds later.
   */
  onCommittedChange?(cb: (tenant: string) => void): () => void;
}

/**
 * The request scope, set per connection (then only when it changes) before a query runs: settings that row-level
 * security accepts only with a tag made with the scope key (001_schema.sql: dnb_system, dnb_tenant). The app role can't
 * read the key, so a statement that sets them itself (an SQL injection) sees no rows.
 */
const APPLY_SCOPE = `SELECT set_config('dnb.tenant_id', $1, false), set_config('dnb.tenant_tag', $2, false), set_config('dnb.system', $3, false)`;
const scopeKey = (s: DbScope) => (s.system ? 'S' : `T:${s.tenantId ?? ''}`);
const hex = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
/** The same as dnb_tag() in the schema. */
export const scopeTag = (key: string, msg: string) => hex(key + hex(key + msg));
function scoper(key: string) {
  const system = scopeTag(key, 'system');
  const tags = new Map<string, string>();
  const tenantTag = (t: string) => {
    let v = tags.get(t);
    if (!v) {
      v = scopeTag(key, `tenant:${t}`);
      if (tags.size > 100_000) tags.clear();
      tags.set(t, v);
    }
    return v;
  };
  return (s: DbScope) => (s.system ? ['', '', system] : [s.tenantId ?? '', tenantTag(s.tenantId ?? ''), '']);
}

/**
 * The scope key, and the login role requests use with its password (owner only; created on first use). Roles belong to
 * the whole PostgreSQL server, so each database has a login role of its own (dnb_login_…), a member of dnb_app, which
 * holds the privileges: two installations on one server never share (or overwrite) a password.
 */
async function internalSecrets(
  q: (sql: string, p?: unknown[]) => Promise<unknown[]>,
  look = false,
): Promise<{ key: string; login: string; password: string }> {
  if (!look)
    await q(
      `INSERT INTO dnb_internal (name, value) VALUES ('app_login', $1), ('app_password', $2) ON CONFLICT (name) DO NOTHING`,
      [`dnb_login_${randomBytes(6).toString('hex')}`, randomBytes(32).toString('base64url')],
    );
  const rows = (await q(
    `SELECT name, value FROM dnb_internal WHERE name IN ('scope_key', 'app_login', 'app_password')`,
  )) as { name: string; value: string }[];
  const get = (n: string) => rows.find((r) => r.name === n)?.value;
  const key = get('scope_key'),
    login = get('app_login'),
    password = get('app_password');
  if (!key || !login || !password || !/^dnb_login_[0-9a-f]{12}$/.test(login) || !/^[\w-]{43}$/.test(password))
    throw new Error('dnb_internal is incomplete (run the migrations as the owner of the database)');
  return { key, login, password };
}

/** A SCRAM-SHA-256 verifier (RFC 5802/7677): the role's password is set without the password itself in any statement log. */
export function scramVerifier(password: string, salt = randomBytes(16), iterations = 4096): string {
  const salted = pbkdf2Sync(password, salt, iterations, 32, 'sha256');
  const clientKey = createHmac('sha256', salted).update('Client Key').digest();
  const serverKey = createHmac('sha256', salted).update('Server Key').digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${createHash('sha256').update(clientKey).digest('base64')}:${serverKey.toString('base64')}`;
}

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
  await pg.exec(`SET TimeZone TO 'UTC'`); // all date computation in UTC, as on PostgreSQL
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
  // Single connection: track the applied scope and switch only when it changes. (Development and tests: the connection
  // is a superuser that runs as dnb_app after enableRls; production logs in as its own login role, a member of dnb_app.)
  let rls = false;
  let applied = '';
  let params: ((s: DbScope) => string[]) | undefined;
  const applyScope = async (s: DbScope) => {
    if (!rls || !params) return;
    const k = scopeKey(s);
    if (k === applied) return;
    await raw.query(APPLY_SCOPE, params(s));
    applied = k;
  };
  const make = (direct: boolean): Db => ({
    driver: 'pglite',
    get rls() {
      return rls;
    },
    enableRls: async (look = false) => {
      if (rls) return true;
      try {
        const { key } = await lock(() => internalSecrets(raw.query as never, look));
        await lock(() => pg.exec('SET ROLE dnb_app'));
        params = scoper(key);
        rls = true;
        applied = '';
        return true;
      } catch {
        return false;
      }
    },
    query: <T>(sql: string, p?: unknown[]) => {
      if (direct) return raw.query<T>(sql, p);
      const scope = currentScope();
      return lock(async () => {
        await applyScope(scope);
        return raw.query<T>(sql, p);
      });
    },
    one: async <T>(sql: string, p?: unknown[]) => (await make(direct).query<T>(sql, p))[0],
    tx: <T>(fn: (db: Db) => Promise<T>): Promise<T> =>
      direct
        ? fn(make(true))
        : lock(async () => {
            // NOTE: inside fn, always use the provided handle; using the outer db would deadlock.
            await applyScope(currentScope());
            await pg.exec('BEGIN');
            try {
              const r = await fn(make(true));
              await pg.exec('COMMIT');
              return r;
            } catch (e) {
              await pg.exec('ROLLBACK');
              throw e;
            }
          }),
    ownerTx: <T>(fn: (db: Db) => Promise<T>): Promise<T> =>
      direct
        ? fn(make(true))
        : lock(async () => {
            await pg.exec('BEGIN');
            try {
              await pg.exec('SET LOCAL ROLE NONE');
              const r = await fn(make(true));
              await pg.exec('COMMIT');
              return r;
            } catch (e) {
              await pg.exec('ROLLBACK');
              throw e;
            }
          }),
    exec: (sql: string) =>
      direct
        ? pg.exec(sql).then(() => undefined)
        : lock(async () => {
            await pg.exec(sql);
          }),
    ping: async () => {
      await raw.query('SELECT 1');
      return true;
    },
    close: () => pg.close(),
    listen: async (channel, cb) => {
      const un = await pg.listen(channel, (p: string) => cb(p));
      return async () => {
        await un();
      };
    },
  });
  return make(false);
}

async function createPgDb(url: string): Promise<Db> {
  const { default: pg } = await import('pg');
  type Client = import('pg').PoolClient & { __dnbScope?: string; __dnbChanged?: Set<string> };
  // The invalidation trigger also RAISEs a NOTICE on the writing connection: collect it per
  // connection, and report it once the statement or transaction has committed, so the next request on this
  // replica never sees the old value (the NOTIFY reaches the listener connection only some time later).
  const NOTICE = 'dnb_invalidate:';
  const changed = new Set<(tenant: string) => void>();
  // Startup options (no extra query on a fresh connection):
  //  - TimeZone=UTC: every date computation in SQL (audit month partitions, hourly charts) is UTC whatever the
  //    server's own setting; people see local time only in the browser, converted from UTC.
  //  - client_min_messages=notice: the invalidation NOTICEs must reach us even where the role or
  //    database raises it to quiet logs.
  // A database host that vanishes (failover, firewall) answers nothing, not even an error: without limits of our own every request
  // would wait for minutes. Only requests have a limit per statement: migrations and archiving may take long.
  const makePool = (
    connectionString: string,
    max = envNumber('DATABASE_POOL_MAX', 10, { min: 1 }),
    statementMs?: number,
  ) => {
    const p = new pg.Pool({
      connectionString,
      max,
      connectionTimeoutMillis: 10_000,
      keepAlive: true,
      keepAliveInitialDelayMillis: 10_000,
      ...(statementMs ? { query_timeout: statementMs } : {}),
      options: '-c TimeZone=UTC -c client_min_messages=notice',
    });
    // An idle pooled connection can be ended by the server (restart, failover, admin terminate). pg then
    // emits 'error' on the pool; unhandled, that would crash the process. The pool replaces the client.
    p.on('error', (err) =>
      console.error(
        JSON.stringify({
          level: 'warn',
          msg: 'idle database connection lost; it will be replaced',
          code: (err as { code?: string }).code,
        }),
      ),
    );
    p.on('connect', (c) => {
      // Lent out for a transaction and between two of its statements, nobody else listens: a server that hangs up at that moment
      // (restart, failover) would end the whole program. The next statement fails with the reason, and the connection is dropped.
      c.on('error', () => undefined);
      c.on('notice', (m) => {
        if (!m.message?.startsWith(NOTICE)) return;
        const x = c as Client;
        (x.__dnbChanged ??= new Set()).add(m.message.slice(NOTICE.length));
      });
    });
    return p;
  };
  /** The owner of the tables (DATABASE_URL): migrations and maintenance only, never requests. */
  const owner = makePool(url, 2);
  /** Requests: this database's login role, a member of dnb_app (after enableRls); until then the owner (startup work: migrate, seed, bootstrap). */
  let pool = owner;
  let runtimeUrl: string | undefined;
  const wrap = (c: {
    query: (s: string, p?: unknown[]) => Promise<{ rows: any[] }>;
  }): Pick<Db, 'query' | 'one' | 'exec' | 'ping'> => ({
    query: async (sql, params = []) => (await c.query(sql, params)).rows,
    one: async (sql, params = []) => (await c.query(sql, params)).rows[0],
    exec: async (sql) => {
      await c.query(sql);
    },
    ping: async () => {
      await c.query('SELECT 1');
      return true;
    },
  });
  let rls = false;
  let params: ((s: DbScope) => string[]) | undefined;
  const listeners = new Set<() => Promise<void>>();
  const committed = (c: Client) => {
    const s = c.__dnbChanged;
    c.__dnbChanged = undefined;
    if (s) for (const t of s) for (const cb of changed) cb(t);
  };
  const rolledBack = (c: Client) => {
    c.__dnbChanged = undefined;
  };
  // A pooled connection keeps its scope; re-apply only when this query's scope differs.
  const applyScope = async (c: Client, s: DbScope) => {
    if (!rls || !params) return;
    const k = scopeKey(s);
    if (c.__dnbScope === k) return;
    await c.query(APPLY_SCOPE, params(s));
    c.__dnbScope = k;
  };
  const scoped = async <T>(fn: (c: Client) => Promise<T>): Promise<T> => {
    const scope = currentScope();
    const c = (await pool.connect()) as Client;
    try {
      await applyScope(c, scope);
      const r = await fn(c);
      committed(c);
      c.release();
      return r;
    } catch (e) {
      rolledBack(c);
      c.release(e instanceof Error && /terminat|connection|timeout/i.test(e.message) ? e : undefined);
      throw e;
    }
  };
  const txOn = async <T>(from: import('pg').Pool, scope: boolean, fn: (db: Db) => Promise<T>): Promise<T> => {
    const client = (await from.connect()) as Client;
    let broken: Error | undefined;
    try {
      if (scope) await applyScope(client, currentScope());
      await client.query('BEGIN');
      const inner: Db = {
        ...wrap(client),
        driver: 'pg',
        tx: (f) => f(inner),
        ownerTx: (f) => f(inner),
        close: async () => {},
        enableRls: async () => rls,
        get rls() {
          return rls;
        },
        listen: db.listen,
      };
      const r = await fn(inner);
      await client.query('COMMIT');
      committed(client);
      return r;
    } catch (e) {
      rolledBack(client);
      // A connection that can't roll back is dead: drop it from the pool, and report the ORIGINAL error.
      // One whose answer didn't come in time is still busy: it would only wait again.
      if (/timeout/i.test((e as Error)?.message ?? '')) broken = e as Error;
      else
        try {
          await client.query('ROLLBACK');
        } catch (r) {
          broken = r as Error;
        }
      throw e;
    } finally {
      client.release(broken);
    }
  };
  const db: Db = {
    driver: 'pg',
    url,
    get rls() {
      return rls;
    },
    /**
     * From here on requests log in as this database's own login role (a member of dnb_app; name and password from
     * dnb_internal, created by the owner when it doesn't work yet). False when that isn't possible: the caller decides
     * (production refuses to start).
     */
    enableRls: async (look = false) => {
      if (rls) return true;
      try {
        const c = await owner.connect();
        let secrets: { key: string; login: string; password: string };
        try {
          secrets = await internalSecrets((sql, p) => c.query(sql, p).then((r) => r.rows), look);
        } finally {
          c.release();
        }
        const u = new URL(url);
        u.username = secrets.login;
        u.password = secrets.password;
        const candidate = makePool(u.toString(), undefined, 60_000);
        const works = async () => {
          try {
            await candidate.query('SELECT 1');
            return true;
          } catch {
            return false;
          }
        };
        if (look && !(await works())) {
          await candidate.end();
          return false;
        }
        if (!(await works())) {
          // Names and passwords were checked above (letters, digits, - and _ only); the password goes in as a verifier.
          try {
            const exists = await owner.query(`SELECT 1 FROM pg_roles WHERE rolname = $1`, [secrets.login]);
            await owner.query(
              exists.rowCount
                ? `ALTER ROLE "${secrets.login}" WITH LOGIN INHERIT NOSUPERUSER NOBYPASSRLS PASSWORD '${scramVerifier(secrets.password)}'`
                : `CREATE ROLE "${secrets.login}" LOGIN INHERIT NOSUPERUSER NOBYPASSRLS PASSWORD '${scramVerifier(secrets.password)}'`,
            );
            await owner.query(`GRANT dnb_app TO "${secrets.login}"`);
          } catch (e) {
            // Two replicas starting together both create it: the other one's may already work.
            if (!(await works())) {
              await candidate.end();
              throw e;
            }
          }
          if (!(await works())) {
            await candidate.end();
            return false;
          }
        }
        // A start that broke off between making the role and this left it without its rights: put right at every start.
        const member = await owner.query(`SELECT pg_has_role($1, 'dnb_app', 'MEMBER') AS ok`, [secrets.login]);
        if (!member.rows[0]?.ok && look) {
          await candidate.end();
          return false;
        }
        if (!member.rows[0]?.ok) await owner.query(`GRANT dnb_app TO "${secrets.login}"`);
        // The app needs no temporary tables; without the right to make them, one can't stand in for a real table either.
        if (!look)
          await owner
            .query(
              `DO $$ BEGIN EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); END $$`,
            )
            .catch(() => undefined);
        pool = candidate;
        runtimeUrl = u.toString();
        params = scoper(secrets.key);
        rls = true;
        return true;
      } catch (e) {
        // The start then says that it refuses; this is why (never the statement: it holds a password's verifier).
        if (!look)
          console.error(
            JSON.stringify({
              level: 'error',
              msg: 'row-level security could not be switched on',
              reason: (e as Error).message,
              code: (e as { code?: string }).code,
            }),
          );
        return false;
      }
    },
    // Always on an explicit connection (scoped() skips the scope without RLS): its notices must be read.
    query: async (sql, params = []) => (await scoped((c) => c.query(sql, params))).rows,
    one: async (sql, params = []) => (await scoped((c) => c.query(sql, params))).rows[0],
    exec: async (sql) => {
      await scoped((c) => c.query(sql));
    },
    sharesConnections: async () => {
      const cs = Array.from(
        { length: 4 },
        () =>
          new pg.Client({
            connectionString: runtimeUrl ?? url,
            connectionTimeoutMillis: 10_000,
            query_timeout: 10_000,
          }),
      );
      for (const c of cs) c.on('error', () => undefined);
      try {
        await Promise.all(cs.map((c) => c.connect()));
        return await handedAround(
          cs.map((c) => async (sql: string, params: unknown[]) => (await c.query(sql, params)).rows[0]),
        );
      } finally {
        await Promise.all(cs.map((c) => c.end().catch(() => undefined)));
      }
    },
    onCommittedChange: (cb) => {
      changed.add(cb);
      return () => {
        changed.delete(cb);
      };
    },
    ping: async () => {
      await pool.query('SELECT 1');
      return true;
    },
    tx: (fn) => txOn(pool, true, fn),
    ownerTx: (fn) => txOn(owner, false, fn),
    close: async () => {
      for (const stop of [...listeners]) await stop();
      if (pool !== owner) await pool.end();
      await owner.end();
    },
    listen: async (channel, cb, onGap, probeMs = 20_000) => {
      if (!/^[a-z_][a-z0-9_]*$/.test(channel)) throw new Error('bad channel');
      let client: InstanceType<typeof pg.Client> | undefined;
      let stopped = false;
      /** Only this listener hears it: what it asks another connection to say, to know that notices still arrive. */
      const ear = `dnb_ear_${randomBytes(8).toString('hex')}`;
      const connect = async (): Promise<void> => {
        if (stopped) return;
        const c = new pg.Client({
          connectionString: runtimeUrl ?? url,
          connectionTimeoutMillis: 10_000,
          keepAlive: true,
          query_timeout: 10_000,
        });
        // Exactly one retry per attempt: a failed connect() both rejects AND emits 'end', and scheduling from
        // each would double the number of reconnect loops every second for as long as the database is down.
        let lost = false;
        const retry = () => {
          if (stopped || lost) return;
          lost = true;
          onGap?.();
          setTimeout(() => void connect().catch(() => undefined), 1000).unref();
        };
        let heard: (() => void) | undefined;
        c.on('notification', (n) => {
          if (n.channel === channel) cb(n.payload ?? '');
          else if (n.channel === ear) heard?.();
        });
        c.on('error', () => undefined);
        // Nothing is sent on this connection, so a database that vanished without a word would never be noticed: ask now and then.
        // And a connection can live while its notices go nowhere (a pooler in between that hands connections around): then a
        // revocation would be missed for as long as something is remembered. So it must hear itself being called.
        const deaf = () => {
          clearInterval(probe);
          retry();
          void c.end().catch(() => undefined);
        };
        const probe = setInterval(() => {
          c.query('SELECT 1').catch(deaf);
          let waiting: NodeJS.Timeout | undefined;
          let arrived = false; // often before the other connection says that it has called
          heard = () => {
            arrived = true;
            clearTimeout(waiting);
          };
          pool.query('SELECT pg_notify($1, $2)', [ear, '']).then(
            () => {
              if (arrived) return;
              waiting = setTimeout(() => {
                if (stopped || lost) return;
                console.error(
                  JSON.stringify({
                    level: 'error',
                    msg: 'notices of the database do not arrive: changes made elsewhere may take effect late. Is there a connection pooler in front of it? DNB needs direct connections (docs/configuration.md)',
                    channel,
                  }),
                );
                deaf();
              }, probeMs / 2).unref();
            },
            () => undefined, // could not be asked just now (the database is busy or gone): the question above tells which
          );
        }, probeMs);
        probe.unref();
        c.on('end', () => {
          clearInterval(probe);
          retry();
        });
        client = c;
        try {
          await c.connect();
          await c.query(`LISTEN ${channel}`);
          await c.query(`LISTEN ${ear}`);
          onGap?.();
        } catch {
          clearInterval(probe);
          retry();
          void c.end().catch(() => undefined);
        }
      };
      await connect();
      const stop = async () => {
        stopped = true;
        listeners.delete(stop);
        try {
          await client?.end();
        } catch {
          /* ignore */
        }
      };
      listeners.add(stop);
      return stop;
    },
  };
  return db;
}

/**
 * The same database, always in system scope. For installation-wide tables (replicas, connector presence, job
 * leases, SAML requests, webhook nonces, rate counters, instance state): row-level security admits system scope
 * only (row-level security in the schema), so a tenant-scoped request reaches them only through code that uses this on purpose.
 */
export function systemDb(db: Db): Db {
  return {
    query: (sql, params) => asSystem(() => db.query(sql, params)),
    one: (sql, params) => asSystem(() => db.one(sql, params)),
    exec: (sql) => asSystem(() => db.exec(sql)),
    tx: (fn) => asSystem(() => db.tx(fn)),
    ownerTx: (fn) => db.ownerTx(fn),
    ping: () => db.ping(),
    close: () => db.close(),
    enableRls: (look) => db.enableRls(look),
    listen: (c, cb, gap) => db.listen(c, cb, gap),
    get driver() {
      return db.driver;
    },
    get rls() {
      return db.rls;
    },
    get url() {
      return db.url;
    },
  };
}

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'migrations');

/**
 * Cluster-wide lock for schema changes and first-run setup: several replicas start at once (a fresh
 * Helm install with 2 replicas, a rolling upgrade with surge). Transaction-scoped, so it is released at
 * commit/rollback even if the process dies.
 */
export const SCHEMA_LOCK = `SELECT pg_advisory_xact_lock(hashtext('dnb:schema'))`;

/**
 * Each connection gets a mark of its own and must still have it, and the same process behind it, whenever it is asked again. One after
 * the other and all at once: a pooler gives whoever asks the server connection that is free.
 */
export async function handedAround(
  ask: ((sql: string, params: unknown[]) => Promise<{ mark: string | null; pid: number }>)[],
): Promise<boolean> {
  const look = `SELECT current_setting('dnb.whose', true) AS mark, pg_backend_pid() AS pid`;
  const first: { mark: string | null; pid: number }[] = [];
  for (const [i, q] of ask.entries())
    first.push(await q(`SELECT set_config('dnb.whose', $1, false) AS mark, pg_backend_pid() AS pid`, [`c${i}`]));
  if (new Set(first.map((f) => f.pid)).size < ask.length) return true;
  const same = (now: { mark: string | null; pid: number }, i: number) =>
    now.mark === `c${i}` && now.pid === first[i]!.pid;
  for (let round = 0; round < 5; round++) {
    // Backwards every second time: one that goes round in turn would otherwise always meet the same connection.
    const turn = [...ask.entries()];
    for (const [i, q] of round % 2 ? turn : turn.reverse()) if (!same(await q(look, []), i)) return true;
    if (!(await Promise.all(ask.map((q) => q(look, [])))).every((now, i) => same(now, i))) return true;
  }
  return false;
}

/** Migrations this version knows, in order. */
export const migrationFiles = () =>
  readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    // eslint-disable-next-line sonarjs/no-alphabetical-sort -- migrations run in code-unit order of their names, the same on every machine; a locale must not change it
    .sort();

/** Is this database user allowed more than DNB needs: a superuser (it holds the whole server), or exempt from row-level security? Asked on the owner's own connection. */
export const tooPowerful = async (t: Pick<Db, 'one'>): Promise<boolean> =>
  !!(await t.one<{ bad: boolean }>(`SELECT rolsuper OR rolbypassrls AS bad FROM pg_roles WHERE rolname = current_user`))
    ?.bad;

export async function migrate(db: Db): Promise<string[]> {
  await db.ownerTx(async (t) => {
    await t.query(SCHEMA_LOCK); // concurrent CREATE TABLE IF NOT EXISTS can otherwise fail on pg_type
    await t.exec(
      `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
    );
  });
  const applied = new Set(
    (await db.ownerTx((t) => t.query<{ name: string }>('SELECT name FROM schema_migrations'))).map((r) => r.name),
  );
  const files = migrationFiles();
  const ran: string[] = [];
  for (const f of files) {
    if (applied.has(f)) continue;
    const sql = readFileSync(join(MIGRATIONS_DIR, f), 'utf8');
    const did = await db.ownerTx(async (t) => {
      // One replica at a time; whoever waited re-checks and skips what the other one already applied.
      await t.query(SCHEMA_LOCK);
      if (await t.one('SELECT 1 FROM schema_migrations WHERE name = $1', [f])) return false;
      // As the owner of the tables: row-level security doesn't apply to it (no FORCE).
      await t.exec(sql);
      await t.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f]);
      return true;
    });
    if (did) ran.push(f);
  }
  return ran;
}
