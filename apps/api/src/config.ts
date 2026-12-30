import { PARTS, type Part } from './services/parts.ts';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname } from 'node:path';
import { RELEASE_KEYS } from './lib/releases.ts';

/**
 * Configuration is read from the environment only (12-factor). In production every secret
 * MUST be provided explicitly; the service refuses to start otherwise. In development,
 * ephemeral random secrets are generated per process — never hardcoded defaults.
 */
export interface Config {
  env: 'development' | 'test' | 'production';
  port: number;
  host: string;
  databaseUrl?: string;
  dataDir?: string;
  publicUrl: string; // externally reachable URL of the API/broker
  webOrigin: string; // allowed CORS origin for the console
  /** 32-byte key for AES-256-GCM encryption of secrets at rest (IdP client secrets, TOTP seeds). */
  encryptionKey: Buffer;
  sessionTtlMinutes: number; // absolute lifetime
  sessionIdleMinutes: number; // idle timeout
  appHealthSeconds: number; // how often each published app is probed (0: never)
  massDownloadMb: number; // taken out of one app in about two hours before it can count as unusual (0: never)
  recordingDays: number; // how long session recordings are kept (0: until deleted by hand)
  accessSessionMinutes: number;
  connectorOfflineSeconds: number;
  demoMode: boolean; // enables demo helpers (/api/dev/*). Forbidden in production.
  allowPrivateIdpUrls: boolean; // SSRF guard override for local IdPs (dev only)
  /** Fastify trustProxy: number of trusted proxy hops, or a comma-separated list of trusted proxy IPs/CIDRs. */
  trustProxy: boolean | number | string;
  logLevel: string;
  webDist?: string; // serve the built console from the API (single-binary mode)
  /** Each published web app is served from its own origin: <alias>.<appsDomain>. Isolates app
   *  scripts from the console origin (session + CSRF cookies are host-only on the console host). */
  appsDomain: string;
  /** Trusted header carrying the client country, set (and overwritten) by your edge. Unset = ignore. */
  geoHeader?: string;
  /** A file with countries of addresses (.mmdb, also gzip): a path, or an address with `{YYYY-MM}` for the month. */
  geoDb?: string;
  /** How long a continuous-verification decision may be reused per session and action. */
  reverifySeconds: number;
  /** Global per-client request budget per minute (rate limiting). */
  rateLimitPerMinute: number;
  /** Per authenticated console session / per app session (cluster-wide). */
  sessionRatePerMinute: number;
  /** Mbit/s that one person or AI agent may take through one copy of DNB, both directions together (0 = no limit). */
  personMbit: number;
  /** Connections to apps that may be open at once through this copy. */
  maxStreams: number;
  appSessionRatePerMinute: number;
  /** Unauthenticated sign-in endpoints, per source IP (an office or VPN shares one address). */
  signInIpPerMinute: number;
  /** Warn (console, /metrics) when the last successful backup is older than this; 0 = backups not monitored. */
  backupMaxAgeHours: number;
  /** The organization that runs this installation (its slug): only its super admins see installation-wide state
   *  (backups, the running version). Unset: the first organization created (the one the install made). */
  operatorTenant: string | null;
  /** Password sign-in attempts per (source IP, account): the brute-force budget. Lockout still applies. */
  signInAccountPerMinute: number;
  /** Sign-in discovery lookups that find NO organization, per source IP (anti-enumeration). */
  signInDiscoveryMissesPerMinute: number;
  /** Default per-agent budget when its policy sets none (cluster-wide). */
  agentRatePerMinute: number;
  /** All agents of one organization together (cluster-wide). 0 = no limit. */
  agentTotalRatePerMinute: number;
  /** Hash-chain anchor interval (minutes); anchors stream to SIEM sinks. */
  anchorMinutes: number;
  /** Header in which the ingress forwards the verified mTLS client certificate (URL-encoded PEM). Unset = mTLS not enforced. */
  clientCertHeader?: string;
  /** Connectors that have a certificate must present it (through the ingress). Off: a presented certificate is still checked, but the secret alone is enough. */
  connectorCertRequired: boolean;
  /** Changes in apps only from a browser that says they come from the app's own pages (threat model A114). */
  strictAppOrigin: boolean;
  /** Mail relays on internal addresses that organizations may use: "host" (standard mail ports) or "host:port". */
  smtpAllowedHosts: string[];
  /** This replica's address as seen by OTHER replicas (e.g. http://<pod-ip>:8080). Set = multi-replica mode. */
  internalUrl?: string;
  /** Which job this copy does (services/parts.ts). */
  part: Part;
  /** Where to fetch the signed release file (update check). Unset = nothing is contacted; it can be imported by hand. */
  updateUrl?: string;
  /** Public keys that release files may be signed with. */
  releaseKeys: string[];
}

/** Public origin for an app alias, e.g. https://wiki.apps.example.com */
/** The public addresses of one of our own endpoints, as an agent may write them in a proof (API and console origin). */
export const endpointUrls = (cfg: Pick<Config, 'publicUrl' | 'webOrigin'>, path: string): string[] =>
  [cfg.publicUrl, cfg.webOrigin].map((base) => new URL(path, base).href);
export function appOrigin(cfg: Pick<Config, 'publicUrl' | 'appsDomain'>, alias: string): string {
  const u = new URL(cfg.publicUrl);
  return `${u.protocol}//${alias}.${cfg.appsDomain}${u.port ? `:${u.port}` : ''}`;
}

/**
 * One-time invitation link. The token travels in the URL FRAGMENT: browsers never send it to the server,
 * so it never lands in request logs, ingress access logs or Referer headers (it sets the account password).
 */
/** The help desk's one-time link to choose a new password (the token in the fragment never reaches a server log). */
export const passwordResetUrl = (cfg: Pick<Config, 'webOrigin'>, token: string) =>
  `${cfg.webOrigin.replace(/\/$/, '')}/reset-password#token=${encodeURIComponent(token)}`;
export function inviteUrl(cfg: Pick<Config, 'webOrigin'>, token: string): string {
  return `${cfg.webOrigin.replace(/\/$/, '')}/accept-invite#token=${encodeURIComponent(token)}`;
}

/** If `host` (Host header) is an app host, return its alias. */
export function aliasFromHost(cfg: Pick<Config, 'appsDomain'>, host: string | undefined): string | null {
  if (!host) return null;
  const h = host.toLowerCase().replace(/:\d+$/, '');
  const suffix = `.${cfg.appsDomain.toLowerCase()}`;
  if (!h.endsWith(suffix)) return null;
  const alias = h.slice(0, -suffix.length);
  return /^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$/.test(alias) ? alias : null;
}

/**
 * `NAME=   # a comment` in a .env file: Docker Compose passes the comment as the value. Our template was once
 * written like that, so installations had an operator token that anyone could read in the template. No setting starts
 * with "#": treat such values as not set. Runs when this module is loaded, before anything reads a setting.
 */
export function dropCommentValues(env: NodeJS.ProcessEnv): string[] {
  const names = Object.keys(env).filter((n) => env[n]!.trimStart().startsWith('#'));
  for (const n of names) delete env[n];
  return names;
}
/** What was ignored in this process (also in the diagnostics report). */
export const ignoredSettings = dropCommentValues(process.env);
if (ignoredSettings.length)
  console.error(
    JSON.stringify({
      level: 'warn',
      msg: 'settings whose value is a comment are ignored; in .env, write comments on lines of their own',
      settings: ignoredSettings,
    }),
  );

function key(name: string, env: Config['env']): Buffer {
  const v = process.env[name];
  if (v) {
    const b = Buffer.from(v, 'base64');
    if (b.length !== 32) throw new Error(`${name} must be 32 bytes, base64-encoded`);
    return b;
  }
  if (env === 'production') throw new Error(`${name} is required in production`);
  if (env === 'test') return randomBytes(32);
  // Development: generate once and persist locally (0600) so encrypted demo data survives restarts.
  const file = process.env.DNB_DEV_KEY_FILE ?? '.data/dev-encryption.key';
  if (existsSync(file)) return Buffer.from(readFileSync(file, 'utf8').trim(), 'base64');
  const k = randomBytes(32);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, k.toString('base64'), { mode: 0o600 });
  return k;
}

/** http(s)://localhost, 127.0.0.1, [::1] or *.localhost: a developer's own computer. */
export function isLocalAddress(url: string): boolean {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '[::1]';
  } catch {
    return false;
  }
}

/** The embedded database, or a server on this computer (also by its socket). */
const isLocalDatabase = (url: string | undefined): boolean => {
  if (!url) return true;
  try {
    const u = new URL(url);
    const host = u.searchParams.get('host') ?? u.hostname;
    return !host || host.startsWith('/') || ['localhost', '127.0.0.1', '[::1]', '::1'].includes(host.toLowerCase());
  } catch {
    return false;
  }
};

/** An address from the settings, without a slash or a path at its end (browsers send it that way), or a start that stops and says which setting is wrong. */
function origin(name: string, url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`${name} must be an address such as https://access.example.com (it is "${url.slice(0, 80)}")`);
  }
  if (!/^https?:$/.test(u.protocol) || !u.hostname)
    throw new Error(`${name} must start with https:// (it is "${url.slice(0, 80)}")`);
  return u.origin;
}
const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'];
/** Names, addresses and forms a wrong value of which would start DNB and then fail in a way that points elsewhere. */
function checkSettings(c: Config): void {
  origin('PUBLIC_URL', c.publicUrl);
  if (c.internalUrl && c.internalUrl !== 'pending') origin('DNB_INTERNAL_URL', c.internalUrl);
  if (c.appsDomain && !/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(c.appsDomain))
    throw new Error(
      `DNB_APPS_DOMAIN must be a name such as apps.example.com, without https:// or a dot at the start (it is "${c.appsDomain.slice(0, 80)}")`,
    );
  if (!LOG_LEVELS.includes(c.logLevel))
    throw new Error(`LOG_LEVEL must be one of ${LOG_LEVELS.join(', ')} (it is "${c.logLevel.slice(0, 40)}")`);
  if (
    typeof c.trustProxy === 'string' &&
    !c.trustProxy.split(',').every((x) => {
      const [ip, bits] = x.trim().split('/');
      return (
        (isIP(ip!) > 0 &&
          (bits === undefined || (/^\d+$/.test(bits) && Number(bits) <= (isIP(ip!) === 4 ? 32 : 128)))) ||
        ['loopback', 'linklocal', 'uniquelocal'].includes(ip!)
      );
    })
  )
    throw new Error(
      `TRUST_PROXY must be true, false, a number of proxies, or their addresses such as 10.0.0.0/8 (it is "${c.trustProxy.slice(0, 80)}")`,
    );
}
function safeOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

/** A numeric setting from the environment: a typo must stop startup, not silently become NaN (e.g. a NaN rate limit means "unlimited"). */
export function envNumber(name: string, fallback: number, opts: { min?: number; integer?: boolean } = {}): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || (opts.integer !== false && !Number.isInteger(n)) || n < (opts.min ?? 0)) {
    throw new Error(
      `${name} must be a ${opts.integer !== false ? 'whole ' : ''}number ≥ ${opts.min ?? 0} (got "${raw}")`,
    );
  }
  return n;
}

/**
 * NEVER map TRUST_PROXY=true to "trust every hop": then a client-supplied X-Forwarded-For becomes the
 * client IP (spoofed audit IPs, per-IP rate-limit bypass). "true" means exactly ONE proxy (the ingress).
 */
export function parseTrustProxy(v: string | undefined): boolean | number | string {
  if (!v || v === 'false') return false;
  if (v === 'true') return 1;
  if (/^\d+$/.test(v)) return Number(v);
  return v; // e.g. "10.0.0.0/8,192.168.0.10"
}

/** An on/off setting: anything but `true` or `false` stops the start, or a safety switch set to `1` would look on and be off. */
export function envFlag(name: string): boolean | undefined {
  const v = process.env[name]?.trim();
  if (!v) return undefined;
  if (v !== 'true' && v !== 'false') throw new Error(`${name} must be "true" or "false" (it is "${v.slice(0, 40)}")`);
  return v === 'true';
}

export function loadConfig(overrides: Partial<Config> = {}): Config {
  // A misspelt "production" must not start without its safety checks.
  const said = process.env.NODE_ENV || 'development';
  if (!['production', 'development', 'test'].includes(said))
    throw new Error(`NODE_ENV must be production, development or test (it is "${said.slice(0, 40)}")`);
  const env = said as Config['env'];
  const port = envNumber('PORT', 8080); // 0 = any free port
  const publicUrl = process.env.PUBLIC_URL ?? `http://localhost:${port}`;
  // The browser origin of the console. Production default: the API serves the console itself, so it is
  // PUBLIC_URL's origin (never a localhost dev server: that broke invite links, passkeys' RP ID and CORS).
  const webOrigin = process.env.WEB_ORIGIN
    ? origin('WEB_ORIGIN', process.env.WEB_ORIGIN)
    : env === 'production'
      ? safeOrigin(publicUrl)
      : 'http://localhost:5173';
  const cfg: Config = {
    env,
    port,
    host: process.env.HOST ?? '127.0.0.1',
    databaseUrl: process.env.DATABASE_URL || undefined,
    dataDir: process.env.DNB_DATA_DIR || undefined,
    publicUrl,
    webOrigin,
    encryptionKey: key('DNB_ENCRYPTION_KEY', env),
    sessionTtlMinutes: envNumber('SESSION_TTL_MINUTES', 12 * 60, { min: 1 }),
    sessionIdleMinutes: envNumber('SESSION_IDLE_MINUTES', 60, { min: 1 }),
    appHealthSeconds: envNumber('DNB_APP_HEALTH_SECONDS', 60),
    massDownloadMb: envNumber('DNB_MASS_DOWNLOAD_MB', 1000),
    recordingDays: envNumber('DNB_RECORDING_DAYS', 90),
    accessSessionMinutes: envNumber('ACCESS_SESSION_MINUTES', 60),
    connectorOfflineSeconds: envNumber('CONNECTOR_OFFLINE_SECONDS', 45),
    // On by default only for a developer's own computer: run from source without NODE_ENV=production behind a real
    // address, demo helpers (simulated security key, demo devices, demo MFA codes) would open the installation.
    // Demo accounts have public passwords: without being asked for, only on this computer and in a database on it.
    demoMode:
      envFlag('DNB_DEMO_MODE') ??
      (env !== 'production' && isLocalAddress(publicUrl) && isLocalDatabase(process.env.DATABASE_URL)),
    allowPrivateIdpUrls: (envFlag('DNB_ALLOW_PRIVATE_IDP_URLS') ?? false) && env !== 'production',
    trustProxy: parseTrustProxy(process.env.TRUST_PROXY?.trim()),
    logLevel: process.env.LOG_LEVEL ?? (env === 'test' ? 'silent' : 'info'),
    webDist: process.env.DNB_WEB_DIST || undefined,
    appsDomain: (process.env.DNB_APPS_DOMAIN ?? (env === 'production' ? '' : 'apps.localhost')).toLowerCase(),
    geoHeader: process.env.DNB_GEO_HEADER?.toLowerCase() || undefined,
    geoDb: process.env.DNB_GEO_DB?.trim() || undefined,
    reverifySeconds: envNumber('DNB_REVERIFY_SECONDS', 30),
    // Per source IP: generous, because a whole office can sit behind one NAT address; authenticated
    // traffic is budgeted per session instead (below), sensitive unauthenticated routes have their own limits.
    rateLimitPerMinute: envNumber('DNB_RATE_LIMIT_PER_MINUTE', env === 'test' ? 10_000 : 6000, { min: 1 }),
    sessionRatePerMinute: envNumber('DNB_SESSION_RATE_PER_MINUTE', 1200, { min: 1 }),
    personMbit: envNumber('DNB_PERSON_MBIT', 500, { min: 0 }),
    maxStreams: envNumber('DNB_MAX_STREAMS', 20_000, { min: 100, integer: true }),
    appSessionRatePerMinute: envNumber('DNB_APP_SESSION_RATE_PER_MINUTE', 6000, { min: 1 }),
    backupMaxAgeHours: envNumber('DNB_BACKUP_MAX_AGE_HOURS', 0, { min: 0 }),
    operatorTenant: process.env.DNB_OPERATOR_TENANT?.trim().toLowerCase() || null,
    signInIpPerMinute: envNumber('DNB_SIGNIN_IP_PER_MINUTE', env === 'test' ? 10_000 : 300, { min: 1 }),
    signInAccountPerMinute: envNumber('DNB_SIGNIN_ACCOUNT_PER_MINUTE', env === 'test' ? 1000 : 10, { min: 1 }),
    signInDiscoveryMissesPerMinute: envNumber('DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE', env === 'test' ? 1000 : 30, {
      min: 1,
    }),
    agentRatePerMinute: envNumber('DNB_AGENT_RATE_PER_MINUTE', 600, { min: 1 }),
    agentTotalRatePerMinute: envNumber('DNB_AGENT_TOTAL_RATE_PER_MINUTE', 12_000, { min: 0 }),
    anchorMinutes: envNumber('DNB_AUDIT_ANCHOR_MINUTES', 60),
    strictAppOrigin: envFlag('DNB_STRICT_APP_ORIGIN') ?? true,
    clientCertHeader: process.env.DNB_CLIENT_CERT_HEADER?.toLowerCase() || undefined,
    connectorCertRequired: envFlag('DNB_CONNECTOR_CERT_REQUIRED') ?? false,
    smtpAllowedHosts: (process.env.DNB_SMTP_ALLOWED_HOSTS ?? '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
    internalUrl: process.env.DNB_INTERNAL_URL || undefined,
    part: (process.env.DNB_PART?.trim() || 'all') as Part,
    updateUrl: process.env.DNB_UPDATE_URL || undefined,
    releaseKeys: RELEASE_KEYS,
    ...overrides,
  };
  checkSettings(cfg);
  if (!PARTS.includes(cfg.part)) throw new Error(`DNB_PART must be one of: ${PARTS.join(', ')}`);
  if (cfg.part !== 'all' && !cfg.internalUrl)
    throw new Error('DNB_PART needs DNB_INTERNAL_URL: the two parts have to reach each other');
  if (cfg.connectorCertRequired && !cfg.clientCertHeader)
    throw new Error(
      'DNB_CONNECTOR_CERT_REQUIRED needs DNB_CLIENT_CERT_HEADER: without it no certificate reaches DNB, and nothing would be checked.',
    );
  if (cfg.env === 'production') {
    if (cfg.demoMode) throw new Error('DNB_DEMO_MODE must not be enabled in production');
    if (!cfg.databaseUrl) throw new Error('DATABASE_URL is required in production');
    if (!cfg.publicUrl.startsWith('https://')) throw new Error('PUBLIC_URL must be https in production');
    if (cfg.updateUrl && !cfg.updateUrl.startsWith('https://'))
      throw new Error('DNB_UPDATE_URL must be https in production');
    if (cfg.geoDb?.startsWith('http://')) throw new Error('DNB_GEO_DB must be https in production');
    if (!cfg.appsDomain)
      throw new Error(
        'DNB_APPS_DOMAIN is required in production (e.g. apps.example.com with a wildcard DNS record and certificate)',
      );
  }
  const inside = (u: string) => {
    const host = new URL(u).hostname.toLowerCase();
    return host === cfg.appsDomain || host.endsWith(`.${cfg.appsDomain}`);
  };
  if (cfg.appsDomain && (inside(cfg.publicUrl) || inside(cfg.webOrigin))) {
    throw new Error(
      'The console host must not be inside DNB_APPS_DOMAIN; apps must never share an origin with the console.',
    );
  }
  return cfg;
}
