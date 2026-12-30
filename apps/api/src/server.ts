import { loadConfig } from './config.ts';
import { createDb, migrate, tooPowerful } from './db/index.ts';
import { buildApp } from './app.ts';
import { ensureRoles, seedDemo } from './db/seed.ts';
import { bootstrapTenant } from './db/bootstrap.ts';

const config = loadConfig();
const db = await createDb({
  url: config.databaseUrl,
  dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite'),
});
const ran = await migrate(db);
if (ran.length) console.log(JSON.stringify({ level: 'info', msg: 'migrations applied', migrations: ran }));
// Row-level security: from here on requests log in as their own role, a member of dnb_app (never the owner with SET ROLE, which any
// statement could undo). Seed and bootstrap below run in system mode.
const roleSwitch = await db.enableRls();
console.log(
  JSON.stringify({
    level: roleSwitch ? 'info' : 'warn',
    msg: roleSwitch
      ? 'row-level security enforced (requests log in as a member of dnb_app, never as the owner)'
      : 'row-level security policies active, but requests could not log in as dnb_app: tenant isolation relies on application code alone',
  }),
);
// Requests never use this user, but the program holds its password: a superuser's would be the key to the whole database server.
if (config.env === 'production' && (await db.ownerTx(tooPowerful))) {
  console.error(
    JSON.stringify({
      level: 'fatal',
      msg: 'refusing to start: the database user in DATABASE_URL is a superuser or exempt from row-level security (BYPASSRLS). Give DNB a user of its own that owns its database and may create roles. See docs/install-kubernetes.md, step 2.',
    }),
  );
  process.exit(1);
}
// Production must never run with tenant isolation silently off: a superuser or BYPASSRLS role, or one that owns the tables.
if (config.env === 'production') {
  const r = roleSwitch
    ? await db.one<{
        bad: boolean;
      }>(`SELECT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
       OR NOT pg_has_role(current_user, 'dnb_app', 'MEMBER') OR EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND pg_has_role(current_user, tableowner, 'MEMBER')) AS bad`)
    : undefined;
  if (!roleSwitch || !r || r.bad) {
    console.error(
      JSON.stringify({
        level: 'fatal',
        msg: 'refusing to start: row-level security would not be enforced. The database user in DATABASE_URL must be able to create login roles and grant them dnb_app (CREATEROLE), and the login role dnb_login_… must be allowed to log in (pg_hba.conf); it must not be a superuser, exempt from row-level security, or able to act as the owner of the tables. See docs/install.md.',
      }),
    );
    process.exit(1);
  }
}
// Which organization a request may see is set on its connection. Something that hands connections around would give it to somebody else.
if (await db.sharesConnections?.()) {
  console.error(
    JSON.stringify({
      level: 'fatal',
      msg: 'refusing to start: a connection pooler between DNB and PostgreSQL hands connections around (PgBouncer in transaction or statement mode, or similar). The organizations would not be kept apart, and changes would not be noticed. Let DATABASE_URL lead directly to PostgreSQL, or use session mode. See docs/configuration.md.',
    }),
  );
  process.exit(1);
}
await ensureRoles(db);
// The first organization and its invitation are the api part's business: two copies must not greet the same person.
const first = config.part !== 'traffic';
if (first && config.demoMode && process.env.DNB_SEED !== 'false') {
  const r = await seedDemo(db, config);
  if (r.created) console.log(JSON.stringify({ level: 'info', msg: 'demo data seeded', ...r.summary }));
}
if (first) await bootstrapTenant(db, config);
const app = await buildApp(config, db);
// One failed background promise (a database blip in a timer) must not take down every session and
// tunnel on this replica: log it loudly instead of exiting.
process.on('unhandledRejection', (err) => app.log.error({ err }, 'unhandled promise rejection'));
const shutdown = async (sig: string) => {
  app.log.info({ sig }, 'shutting down');
  // A database that doesn't answer must not keep the process alive until it is killed.
  setTimeout(() => {
    app.log.error('shutdown took too long; leaving now');
    process.exit(1);
  }, 25_000).unref();
  await app.close();
  await db.close();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
await app.listen({ port: config.port, host: config.host });
app.log.info(
  { publicUrl: config.publicUrl, db: db.driver, demoMode: config.demoMode, part: config.part },
  'do-not-believe control plane ready',
);
