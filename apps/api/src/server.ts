import { loadConfig } from './config.ts';
import { createDb, migrate } from './db/index.ts';
import { buildApp } from './app.ts';
import { ensureRoles, seedDemo } from './db/seed.ts';
import { bootstrapTenant } from './db/bootstrap.ts';

const config = loadConfig();
const db = await createDb({ url: config.databaseUrl, dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite') });
const ran = await migrate(db);
if (ran.length) console.log(JSON.stringify({ level: 'info', msg: 'migrations applied', migrations: ran }));
await ensureRoles(db);
if (config.demoMode && process.env.ZT_SEED !== 'false') {
  const r = await seedDemo(db, config);
  if (r.created) console.log(JSON.stringify({ level: 'info', msg: 'demo data seeded', ...r.summary }));
}
await bootstrapTenant(db, config);
const app = await buildApp(config, db);
const shutdown = async (sig: string) => {
  app.log.info({ sig }, 'shutting down');
  await app.close();
  await db.close();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
await app.listen({ port: config.port, host: config.host });
app.log.info({ publicUrl: config.publicUrl, db: db.driver, demoMode: config.demoMode }, 'zero trust control plane ready');
