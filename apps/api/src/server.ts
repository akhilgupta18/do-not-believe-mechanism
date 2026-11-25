import { loadConfig } from './config.ts';
import { createDb, migrate } from './db/index.ts';
import { buildApp } from './app.ts';
import { ensureRoles, seedDemo } from './db/seed.ts';
import { bootstrapTenant } from './db/bootstrap.ts';

const config = loadConfig();
const db = await createDb({ url: config.databaseUrl, dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite') });
const ran = await migrate(db);
if (ran.length) console.log(JSON.stringify({ level: 'info', msg: 'migrations applied', migrations: ran }));
// Row-level security: enable right after migrations (seed/bootstrap below run in system mode).
const roleSwitch = await db.enableRls();
console.log(JSON.stringify({ level: roleSwitch ? 'info' : 'warn', msg: roleSwitch ? 'row-level security enforced (tenant-scoped queries run as dnb_app)' : 'row-level security policies active, but the dnb_app role is not usable: if the database user is a superuser, RLS is bypassed. Grant dnb_app to the application user.' }));
// Production must never run with tenant isolation silently off (a superuser / BYPASSRLS app user).
if (config.env === 'production') {
  const r = roleSwitch ? await db.one<{ bad: boolean }>(`SELECT rolsuper OR rolbypassrls AS bad FROM pg_roles WHERE rolname = 'dnb_app'`) : undefined;
  if (!roleSwitch || !r || r.bad) {
    console.error(JSON.stringify({ level: 'fatal', msg: 'refusing to start: row-level security would not be enforced. Grant the dnb_app role (non-superuser, no BYPASSRLS) to the application database user.' }));
    process.exit(1);
  }
}
await ensureRoles(db);
if (config.demoMode && process.env.DNB_SEED !== 'false') {
  const r = await seedDemo(db, config);
  if (r.created) console.log(JSON.stringify({ level: 'info', msg: 'demo data seeded', ...r.summary }));
}
await bootstrapTenant(db, config);
// Upgrade secrets still encrypted with the legacy v1 scheme (idempotent; a no-op once done).
{
  const { Keyring, providerFromEnv } = await import('./services/keys.ts');
  const upgraded = await new Keyring(db, providerFromEnv(config.encryptionKey), config.encryptionKey).migrateLegacy();
  if (upgraded) console.log(JSON.stringify({ level: 'info', msg: 'legacy secrets re-encrypted under tenant data keys', upgraded }));
}
const app = await buildApp(config, db);
// One failed background promise (a database blip in a timer) must not take down every session and
// tunnel on this replica: log it loudly instead of exiting.
process.on('unhandledRejection', (err) => app.log.error({ err }, 'unhandled promise rejection'));
const shutdown = async (sig: string) => {
  app.log.info({ sig }, 'shutting down');
  await app.close();
  await db.close();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
await app.listen({ port: config.port, host: config.host });
app.log.info({ publicUrl: config.publicUrl, db: db.driver, demoMode: config.demoMode }, 'do-not-believe control plane ready');
