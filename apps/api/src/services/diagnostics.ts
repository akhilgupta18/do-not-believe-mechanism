import { cpus, freemem, totalmem } from 'node:os';
import { randomBytes } from 'node:crypto';
import { connect } from 'node:tls';
import { ignoredSettings, loadConfig, type Config } from '../config.ts';
import { createDb, migrationFiles, type Db } from '../db/index.ts';
import { createScrubber, isSecretSetting, parseDotEnv, secretsFrom } from '../lib/scrub.ts';
import { backupStatus } from './backups.ts';
import { VERSION } from '../lib/version.ts';
import { STALE_DAYS, updateStatus } from './updates.ts';
import { Keyring, providerFromEnv } from './keys.ts';

/**
 * The diagnostics report (db/diagnose-cli.ts): what support needs to know about an installation, as text.
 * It must be useful when things are broken, so it never depends on the API running, changes nothing (no migrations),
 * and every section stands alone: one that fails says so and the rest still appears.
 */
export interface Report {
  problems: string[];
  warnings: string[];
  sections: { title: string; lines: string[] }[];
}

/** Every setting the API reads. A name outside this list is probably a typo. */
export const SETTINGS = [
  'DNB_APP_HEALTH_SECONDS',
  'DNB_MASS_DOWNLOAD_MB',
  'ACCESS_SESSION_MINUTES',
  'CONNECTOR_OFFLINE_SECONDS',
  'DATABASE_POOL_MAX',
  'DATABASE_URL',
  'DNB_AGENT_DENY_THRESHOLD',
  'DNB_AGENT_RATE_PER_MINUTE',
  'DNB_AGENT_SWARM_THRESHOLD',
  'DNB_AGENT_TOTAL_RATE_PER_MINUTE',
  'DNB_ALLOW_PRIVATE_IDP_URLS',
  'DNB_AWS_KMS_KEY',
  'DNB_APPS_DOMAIN',
  'DNB_APP_SESSION_RATE_PER_MINUTE',
  'DNB_AUDIT_ANCHOR_MINUTES',
  'DNB_AUDIT_EXPORT_BATCH',
  'DNB_AUTH_CACHE_SECONDS',
  'DNB_BACKUP_MAX_AGE_HOURS',
  'DNB_BOOTSTRAP_ADMIN_EMAIL',
  'DNB_BOOTSTRAP_ORG_NAME',
  'DNB_CLIENT_CERT_HEADER',
  'DNB_CONNECTOR_CERT_REQUIRED',
  'DNB_CONNECTOR_IMAGE',
  'DNB_DATA_DIR',
  'DNB_DEMO_MODE',
  'DNB_DEMO_TOKEN_FILE',
  'DNB_DEV_KEY_FILE',
  'DNB_ENCRYPTION_KEY',
  'DNB_ENCRYPTION_KEYS_PREVIOUS',
  'DNB_GEO_DB',
  'DNB_GEO_HEADER',
  'DNB_IMPACT_MAX_EVALUATIONS',
  'DNB_INTERNAL_URL',
  'DNB_KMS_PROVIDER',
  'DNB_MAX_STREAMS',
  'DNB_MAX_UPLOAD_MB',
  'DNB_METRICS_TOKEN',
  'DNB_OPERATOR_TENANT',
  'DNB_PART',
  'DNB_STRICT_APP_ORIGIN',
  'DNB_PLATFORM_APPROVER_TOKEN',
  'DNB_PLATFORM_TOKEN',
  'DNB_PERSON_MBIT',
  'DNB_RATE_LIMIT_PER_MINUTE',
  'DNB_RECORDING_DAYS',
  'DNB_REVERIFY_SECONDS',
  'DNB_SEED',
  'DNB_SESSION_RATE_PER_MINUTE',
  'DNB_SIGNIN_ACCOUNT_PER_MINUTE',
  'DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE',
  'DNB_SIGNIN_IP_PER_MINUTE',
  'DNB_SMTP_ALLOWED_HOSTS',
  'DNB_UPDATE_URL',
  'DNB_UPSTREAM_IDLE_SECONDS',
  'DNB_VAULT_ADDR',
  'DNB_VAULT_NAMESPACE',
  'DNB_VAULT_TOKEN',
  'DNB_VAULT_TRANSIT_KEY',
  'DNB_VAULT_TRANSIT_MOUNT',
  'DNB_WEB_DIST',
  'HOST',
  'LOG_LEVEL',
  'NODE_ENV',
  'PORT',
  'PUBLIC_URL',
  'SESSION_IDLE_MINUTES',
  'SESSION_TTL_MINUTES',
  'TRUST_PROXY',
  'WEB_ORIGIN',
];
/** Only used by this tool. */
const OWN = ['DNB_DIAGNOSTICS_SALT'];

const msg = (e: unknown) => {
  const x = e as Error & { code?: string; errors?: Error[] };
  return x.message || x.errors?.[0]?.message || x.code || String(e);
};
async function within<T>(seconds: number, p: Promise<T>): Promise<T> {
  let t: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, x) => {
        t = setTimeout(() => x(new Error(`no answer within ${seconds} seconds`)), seconds * 1000);
      }),
    ]);
  } finally {
    clearTimeout(t);
  }
}
const time = (d: Date | string | null | undefined) => (d ? new Date(d).toISOString().slice(0, 19) + 'Z' : 'never');
const gib = (bytes: number) => `${(bytes / 2 ** 30).toFixed(1)} GiB`;

export interface DiagnoseOptions {
  env?: NodeJS.ProcessEnv;
  /** false: the API container is not running, don't ask it. */ askApi?: boolean;
  /** Tests pass their own. */ db?: Db;
  config?: Config;
  checkPublicUrl?: boolean;
}

export async function diagnose(o: DiagnoseOptions = {}): Promise<Report> {
  const env = o.env ?? process.env;
  const r: Report = { problems: [], warnings: [], sections: [] };
  const section = async (title: string, f: (line: (s: string) => void) => unknown) => {
    const lines: string[] = [];
    r.sections.push({ title, lines });
    try {
      await within(
        30,
        Promise.resolve().then(() => f((s) => lines.push(s))),
      );
    } catch (e) {
      lines.push(`could not check: ${msg(e)}`);
      r.warnings.push(`${title}: could not check (${msg(e)})`);
    }
  };

  await section('Version', (line) => {
    line(`DNB API ${VERSION}, Node ${process.version}, ${process.platform}/${process.arch}`);
    line(`${cpus().length} CPUs, memory ${gib(freemem())} free of ${gib(totalmem())}`);
  });

  let config = o.config;
  await section('Settings', (line) => {
    if (!config) {
      try {
        config = loadConfig();
      } catch (e) {
        r.problems.push(`The API cannot start with these settings: ${msg(e)}`);
      }
    }
    for (const n of ignoredSettings)
      r.warnings.push(`${n} is ignored, because its value in .env is a comment. Write comments on lines of their own`);
    for (const n of SETTINGS) {
      const v = env[n];
      if (v === undefined || v === '') continue;
      line(isSecretSetting(n) ? `${n} is set (${v.length} characters)` : `${n}: ${v}`);
    }
    for (const n of Object.keys(env)
      .filter((x) => x.startsWith('DNB_') && !SETTINGS.includes(x) && !OWN.includes(x))
      .sort((a, b) => a.localeCompare(b))) {
      line(`${n} is not a setting of this version (value not shown)`);
      r.warnings.push(`Unknown setting ${n}: a typo, or from another version`);
    }
  });

  if (o.askApi !== false)
    await section('API', async (line) => {
      for (const path of ['/healthz', '/readyz']) {
        try {
          // nosemgrep: dnb-server-request -- this server itself
          const a = await fetch(`http://127.0.0.1:${config?.port ?? env.PORT ?? 8080}${path}`, {
            signal: AbortSignal.timeout(5000),
          });
          line(`${path}: ${a.status} ${(await a.text()).slice(0, 200)}`);
          if (!a.ok) r.problems.push(`The API answers ${a.status} on ${path}`);
        } catch (e) {
          line(`${path}: no answer (${msg(e)})`);
          r.problems.push(`The API does not answer on ${path}`);
        }
      }
    });

  if (o.checkPublicUrl !== false && config?.publicUrl.startsWith('https://'))
    await section('Public address', (line) => publicAddress(config!.publicUrl, r, line));

  let db = o.db;
  await section('Database', async (line) => {
    const url = config?.databaseUrl ?? env.DATABASE_URL;
    if (!db && !url) {
      line('DATABASE_URL is not set');
      return;
    }
    try {
      db ??= await createDb({ url });
      await within(10, db.ping());
    } catch (e) {
      line(`not reachable: ${msg(e)}`);
      r.problems.push(`The database is not reachable: ${msg(e)}`);
      if (!o.db) void db?.close().catch(() => undefined);
      db = undefined;
      return;
    }
    await databaseState(db, r, line);
  });
  if (db) {
    const open = db;
    await section('Encryption keys', async (line) => {
      if (!config) {
        line('not checked: the settings are invalid');
        return;
      }
      const k = new Keyring(open, providerFromEnv(config.encryptionKey));
      const v = await k.verify();
      line(`provider ${k.provider.name}, ${v.total} data keys, ${v.unreadable} unreadable`);
      if (v.unreadable)
        r.problems.push(
          v.away
            ? `${v.unreadable} of ${v.total} data keys could not be checked: the key service (${k.provider.name}) does not answer (${v.error})`
            : `${v.unreadable} of ${v.total} data keys cannot be read: ${k.provider.name.startsWith('local') ? 'DNB_ENCRYPTION_KEY is not the key this database was encrypted with' : `the key service (${k.provider.name}) refuses them, or they belong to another key`} (${v.error})`,
        );
    });
    await section('Contents', async (line) => {
      for (const [label, sql] of Object.entries(COUNTS))
        line(`${label}: ${(await open.one<{ n: string }>(sql))?.n ?? '?'}`);
    });
    await section('Connectors', (line) => connectors(open, r, line));
    await section('Backups', async (line) => {
      const b = await backupStatus(open, config?.backupMaxAgeHours ?? 0);
      if (!b) {
        line('not monitored (DNB_BACKUP_MAX_AGE_HOURS is 0 or not set)');
        r.warnings.push('Backups are not monitored');
        return;
      }
      line(
        `last good backup: ${time(b.lastSuccessAt)}; last run: ${b.lastRun ? `${time(b.lastRun.finishedAt)} ${b.lastRun.ok ? 'OK' : `FAILED: ${b.lastRun.error}`}` : 'never'}`,
      );
      if (b.stale) r.problems.push(`No good database backup in the last ${b.maxAgeHours} hours`);
      else if (b.lastRun && !b.lastRun.ok) r.warnings.push(`The last backup failed: ${b.lastRun.error}`);
    });
    await section('Countries of visitors', async (line) => {
      if (!config) {
        line('not checked: the settings are invalid');
        return;
      }
      if (config.geoHeader) {
        line('from the proxy (DNB_GEO_HEADER)');
        return;
      }
      if (!config.geoDb) {
        line('not known: rules about countries block nobody, or refuse everyone');
        return;
      }
      const f = await open.one<{ built_at: Date | null; error: string | null }>(
        `SELECT built_at, error FROM country_file`,
      );
      line(
        `from a file (DNB_GEO_DB)${f?.built_at ? `, made on ${new Date(f.built_at).toISOString().slice(0, 10)}` : ''}${f?.error ? `, last check: ${f.error}` : ''}`,
      );
      if (f?.error) r.warnings.push(`The file with the countries can't be fetched: ${f.error}`);
    });
    await section('Updates', async (line) => {
      if (!config) {
        line('not checked: the settings are invalid');
        return;
      }
      const u = await updateStatus(open, config);
      if (!u.information) {
        line(
          `no release information (${u.automatic ? `last check: ${u.lastCheck?.error ?? 'none yet'}` : 'import it in Settings'})`,
        );
        r.warnings.push('Known vulnerabilities cannot be checked: no release information');
        return;
      }
      line(
        `running ${u.version}, newest known ${u.latest}, release information from ${time(u.information.generatedAt)}`,
      );
      for (const a of u.advisories)
        r.problems.push(
          `Known vulnerability ${a.id} (${a.severity}): ${a.summary}. ${a.fixed ? `Fixed in ${a.fixed}` : (a.action ?? 'No fixed version yet')}`,
        );
      if (!u.supported) r.warnings.push(`Version ${u.version} is no longer supported`);
      if (u.information.stale) r.warnings.push(`The release information is more than ${STALE_DAYS} days old`);
    });
    await section('Outgoing connections', (line) => outgoing(open, r, line));
    if (!o.db) await open.close().catch(() => undefined);
  }
  return r;
}

const COUNTS: Record<string, string> = {
  organizations: `SELECT count(*) AS n FROM tenants WHERE status = 'active'`,
  users: `SELECT count(*) AS n FROM users WHERE deleted_at IS NULL AND kind = 'person'`,
  devices: `SELECT count(*) AS n FROM devices`,
  'published apps': `SELECT count(*) AS n FROM applications WHERE deleted_at IS NULL AND status = 'published'`,
  'console sessions now': `SELECT count(*) AS n FROM user_sessions WHERE revoked_at IS NULL AND expires_at > now()`,
  'audit events': `SELECT count(*) AS n FROM audit_events`,
};

async function publicAddress(publicUrl: string, r: Report, line: (s: string) => void) {
  const u = new URL(publicUrl);
  line(`${u.origin}, as seen from inside the API container (some networks do not allow that; check from outside too)`);
  const cert = await within(
    8,
    new Promise<{ to?: string; trusted: boolean; why?: string }>((done, fail) => {
      let to: string | undefined;
      const s = connect({ host: u.hostname, port: Number(u.port || 443), servername: u.hostname }, () => {
        done({ to, trusted: true });
        s.end();
      });
      // Before Node judges the certificate: afterwards the connection is gone, and with it how long a refused one is valid.
      s.prependListener('secure', () => {
        to = s.getPeerCertificate().valid_to;
      });
      s.on('error', (e: NodeJS.ErrnoException) => {
        if (to) done({ to, trusted: false, why: e.code ?? e.message });
        else fail(e);
      });
    }),
  ).catch((e) => {
    line(`no TLS connection: ${msg(e)}`);
    r.warnings.push(`${u.origin} cannot be reached from inside the API container: ${msg(e)}`);
    return undefined;
  });
  if (!cert) return;
  const days = cert.to ? Math.floor((Date.parse(cert.to) - Date.now()) / 86_400_000) : Number.NaN;
  line(
    `certificate: ${cert.trusted ? 'trusted' : `NOT trusted (${cert.why})`}${Number.isNaN(days) ? '' : `, valid for ${days} more days`}`,
  );
  if (!cert.trusted) r.warnings.push(`The certificate of ${u.origin} is not trusted: ${cert.why}`);
  if (days < 14) r.warnings.push(`The certificate of ${u.origin} expires in ${days} days`);
}

async function databaseState(db: Db, r: Report, line: (s: string) => void) {
  const i = (await db.one<{
    v: string;
    size: string;
    now: string;
    used: number;
    max: string;
    oldest: number | null;
    waiting: number;
  }>(
    `SELECT current_setting('server_version') AS v, pg_size_pretty(pg_database_size(current_database())) AS size, extract(epoch FROM clock_timestamp())::float8 AS now,
            (SELECT count(*)::int FROM pg_stat_activity) AS used, current_setting('max_connections') AS max,
            (SELECT extract(epoch FROM max(now() - xact_start))::int FROM pg_stat_activity WHERE xact_start IS NOT NULL) AS oldest,
            (SELECT count(*)::int FROM pg_stat_activity WHERE wait_event_type = 'Lock') AS waiting`,
  ))!;
  const drift = Math.round(Number(i.now) - Date.now() / 1000);
  line(
    `PostgreSQL ${i.v} (${db.driver}), size ${i.size}, ${i.used} of ${i.max} connections, longest transaction ${i.oldest ?? 0} s, ${i.waiting} waiting for a lock, clock difference ${drift} s`,
  );
  if (i.used > Number(i.max) * 0.9) r.warnings.push(`The database has ${i.used} of ${i.max} connections in use`);
  if (Math.abs(drift) > 30)
    r.problems.push(
      `The clocks of the API and the database differ by ${drift} seconds: sign-in codes and sessions fail`,
    );
  const have = await db.one<{ t: string | null }>(`SELECT to_regclass('schema_migrations')::text AS t`);
  if (!have?.t) {
    line('no tables yet: the API has never started on this database');
    r.warnings.push('The database is empty: the API has never started on it');
    return;
  }
  const applied = await db.query<{ name: string; applied_at: Date }>(
    'SELECT name, applied_at FROM schema_migrations ORDER BY name',
  );
  const files = migrationFiles();
  const names = applied.map((a) => a.name);
  const pending = files.filter((f) => !names.includes(f));
  const newer = names.filter((n) => !files.includes(n));
  const last = applied.at(-1);
  line(`migrations: ${names.length} applied, last ${last?.name ?? 'none'} (${time(last?.applied_at)})`);
  if (pending.length) {
    line(`not applied yet: ${pending.join(', ')}`);
    r.warnings.push(`${pending.length} migrations are not applied yet (the API applies them when it starts)`);
  }
  if (newer.length) {
    line(`from a newer version: ${newer.join(', ')}`);
    r.warnings.push(`The database was used by a newer version (${newer.length} migrations this version does not know)`);
  }
  const role = await db.one<{ bad: boolean }>(
    `SELECT rolsuper OR rolbypassrls AS bad FROM pg_roles WHERE rolname = 'dnb_app'`,
  );
  if (!(await db.enableRls(true)) || !role || role.bad) {
    line('tenant isolation: NOT enforced');
    r.problems.push(
      'Row-level security is not enforced: the database user cannot use the dnb_app role, or that role may bypass it',
    );
  } else line('tenant isolation: enforced');
}

async function connectors(db: Db, r: Report, line: (s: string) => void) {
  const rows = await db.query<{
    id: string;
    name: string;
    status: string;
    version: string | null;
    last_heartbeat_at: Date | null;
  }>(
    `SELECT id, name, status, version, last_heartbeat_at FROM connectors WHERE deleted_at IS NULL ORDER BY last_heartbeat_at DESC NULLS LAST LIMIT 200`,
  );
  if (!rows.length) line('none');
  for (const c of rows)
    line(`${c.name} (${c.id}): ${c.status}, version ${c.version ?? '?'}, last seen ${time(c.last_heartbeat_at)}`);
  const down = rows.filter((c) => c.status === 'offline').length;
  if (down) r.warnings.push(`${down} of ${rows.length} connectors are offline`);
  const other = [...new Set(rows.map((c) => c.version).filter((v) => v && v !== VERSION))];
  if (other.length) r.warnings.push(`Connectors run another version than the API (${VERSION}): ${other.join(', ')}`);
}

async function outgoing(db: Db, r: Report, line: (s: string) => void) {
  const rows = await db.query<{ what: string; failures: number; ok_at: Date | null; error: string | null }>(
    `SELECT 'mail server ' || host || ':' || port AS what, (last_error IS NOT NULL)::int AS failures, last_success_at AS ok_at, last_error AS error FROM email_settings
     UNION ALL SELECT 'alerts (' || kind || ')', failures, last_delivery_at, last_error FROM alert_channels WHERE enabled
     UNION ALL SELECT 'audit stream (' || format || ')', failures, last_delivery_at, last_error FROM audit_sinks WHERE enabled AND deleted_at IS NULL
     UNION ALL SELECT 'identity provider (' || kind || ', ' || CASE WHEN enabled THEN 'on' ELSE 'off' END || ')', (last_test_result->>'ok' = 'false')::int, last_test_at, last_test_result->>'error' FROM identity_providers WHERE deleted_at IS NULL AND kind <> 'local'`,
  );
  if (!rows.length) line('none set up');
  for (const x of rows) {
    line(
      `${x.what}: last success or test ${time(x.ok_at)}${x.failures ? `, failing: ${x.error ?? 'unknown error'}` : ''}`,
    );
    if (x.failures) r.warnings.push(`${x.what} is failing: ${x.error ?? 'unknown error'}`);
  }
}

export function renderReport(r: Report, at = new Date()): string {
  const list = (title: string, items: string[]) =>
    items.length ? `${title}\n${items.map((i) => `  - ${i}`).join('\n')}\n\n` : '';
  return (
    `DNB diagnostics, ${time(at)}\n\n${list('PROBLEMS', r.problems)}${list('WARNINGS', r.warnings)}${r.problems.length + r.warnings.length ? '' : 'No problems found.\n\n'}` +
    r.sections.map((s) => `${s.title}\n${s.lines.map((l) => `  ${l}`).join('\n')}\n`).join('\n')
  );
}

const LOG_STARTS = '\n---- log ----\n';
/** What db/diagnose-cli.ts does, as text in and text out. null: not a command we know. */
export async function diagnosticsCommand(
  args: string[],
  input: () => Promise<string>,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string | null> {
  const salt = env.DNB_DIAGNOSTICS_SALT || randomBytes(16).toString('hex');
  const own = secretsFrom(env);
  if (args[0] === 'report')
    return createScrubber({ salt, secrets: own })(
      renderReport(await diagnose({ env, askApi: args[1] !== '--api-stopped' })),
    );
  if (args[0] !== 'scrub') return null;
  const text = await input();
  const i = text.indexOf(LOG_STARTS);
  const dotEnv = i < 0 ? {} : parseDotEnv(text.slice(0, i));
  return createScrubber({ salt, secrets: { ...own, ...secretsFrom(dotEnv) } })(
    i < 0 ? text : text.slice(i + LOG_STARTS.length),
  );
}
