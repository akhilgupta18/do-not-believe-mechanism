/**
 * Load-test child #1: the control plane (real HTTP, real DB when DATABASE_URL is set).
 * Seeds the demo tenant, points the test apps at the load upstreams, mints N portal sessions
 * (bypassing interactive MFA) and prints one JSON line with what the driver needs.
 */
import { loadConfig } from '../../apps/api/src/config.ts';
import { createDb, migrate } from '../../apps/api/src/db/index.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { seedDemo } from '../../apps/api/src/db/seed.ts';
import { createUserSession } from '../../apps/api/src/routes/auth.ts';
import { newToken, sha256 } from '../../apps/api/src/lib/crypto.ts';

const port = Number(process.env.LT_API_PORT);
const sessions = Number(process.env.LT_SESSIONS ?? 20);
const config = loadConfig({
  demoMode: true,
  logLevel: 'warn',
  publicUrl: `http://localhost:${port}`,
  webOrigin: `http://localhost:${port}`,
  port,
  host: '127.0.0.1',
});
const db = await createDb({ url: process.env.DATABASE_URL });
await migrate(db);
if (!(await db.enableRls())) throw new Error('row-level security unavailable'); // as in production (server.ts)
const seed = (await seedDemo(db, config, { writeFiles: false })) as { enrollmentToken: string };
await db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_grafana'`, [
  Number(process.env.LT_HTTP_PORT),
]);
await db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_echo'`, [
  Number(process.env.LT_TCP_PORT),
]);
const tenant = (await db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_alice'`))!.tenant_id;
const device = newToken('dnbdev');
await db.query(`UPDATE devices SET browser_token_hashes = ARRAY[$1::text] WHERE id = 'dev_alice_mbp'`, [
  sha256(device),
]);
const out: string[] = [];
for (let i = 0; i < sessions; i++) {
  const s = await createUserSession(db, {
    tenantId: tenant,
    userId: 'usr_alice',
    authStrength: 'mfa',
    state: 'active',
    ip: '127.0.0.1',
    ttlMinutes: 600,
  });
  out.push(s.token);
}
const app = await buildApp(config, db, { jobs: true });
await app.listen({ port, host: '127.0.0.1' });
console.log(
  JSON.stringify({ ready: true, enrollmentToken: seed.enrollmentToken, sessions: out, device, db: db.driver }),
);
process.on('SIGTERM', async () => {
  await app.close();
  await db.close();
  process.exit(0);
});
