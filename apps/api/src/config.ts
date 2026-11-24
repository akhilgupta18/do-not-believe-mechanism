import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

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
  publicUrl: string;           // externally reachable URL of the API/broker
  webOrigin: string;           // allowed CORS origin for the console
  /** 32-byte key for AES-256-GCM encryption of secrets at rest (IdP client secrets, TOTP seeds). */
  encryptionKey: Buffer;
  sessionTtlMinutes: number;   // absolute lifetime
  sessionIdleMinutes: number;  // idle timeout
  accessSessionMinutes: number;
  connectorOfflineSeconds: number;
  demoMode: boolean;           // enables demo helpers (/api/dev/*). Forbidden in production.
  allowPrivateIdpUrls: boolean;// SSRF guard override for local IdPs (dev only)
  trustProxy: boolean;
  logLevel: string;
  webDist?: string;            // serve the built console from the API (single-binary mode)
}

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
  const file = process.env.ZT_DEV_KEY_FILE ?? '.data/dev-encryption.key';
  if (existsSync(file)) return Buffer.from(readFileSync(file, 'utf8').trim(), 'base64');
  const k = randomBytes(32);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, k.toString('base64'), { mode: 0o600 });
  return k;
}

export function loadConfig(overrides: Partial<Config> = {}): Config {
  const env = (process.env.NODE_ENV === 'production' ? 'production' : process.env.NODE_ENV === 'test' ? 'test' : 'development') as Config['env'];
  const port = Number(process.env.PORT ?? 8080);
  const cfg: Config = {
    env,
    port,
    host: process.env.HOST ?? '127.0.0.1',
    databaseUrl: process.env.DATABASE_URL || undefined,
    dataDir: process.env.ZT_DATA_DIR || undefined,
    publicUrl: process.env.PUBLIC_URL ?? `http://localhost:${port}`,
    webOrigin: process.env.WEB_ORIGIN ?? 'http://localhost:5173',
    encryptionKey: key('ZT_ENCRYPTION_KEY', env),
    sessionTtlMinutes: Number(process.env.SESSION_TTL_MINUTES ?? 12 * 60),
    sessionIdleMinutes: Number(process.env.SESSION_IDLE_MINUTES ?? 60),
    accessSessionMinutes: Number(process.env.ACCESS_SESSION_MINUTES ?? 60),
    connectorOfflineSeconds: Number(process.env.CONNECTOR_OFFLINE_SECONDS ?? 45),
    demoMode: process.env.ZT_DEMO_MODE === 'true' || (env !== 'production' && process.env.ZT_DEMO_MODE !== 'false'),
    allowPrivateIdpUrls: process.env.ZT_ALLOW_PRIVATE_IDP_URLS === 'true' && env !== 'production',
    trustProxy: process.env.TRUST_PROXY === 'true',
    logLevel: process.env.LOG_LEVEL ?? (env === 'test' ? 'silent' : 'info'),
    webDist: process.env.ZT_WEB_DIST || undefined,
    ...overrides,
  };
  if (cfg.env === 'production') {
    if (cfg.demoMode) throw new Error('ZT_DEMO_MODE must not be enabled in production');
    if (!cfg.databaseUrl) throw new Error('DATABASE_URL is required in production');
    if (!cfg.publicUrl.startsWith('https://')) throw new Error('PUBLIC_URL must be https in production');
  }
  return cfg;
}
