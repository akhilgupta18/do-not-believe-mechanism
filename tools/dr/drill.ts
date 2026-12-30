/**
 * Disaster-recovery drill: back up a populated deployment with pg_dump, restore it into a fresh
 * database, start the platform on the restore and prove it works. Measures backup/restore time.
 *
 *   DNB_DR_PG_URL=postgres://user@host:port/postgres [PG_BIN=/usr/lib/postgresql/18/bin] npm run dr-drill
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { loadConfig } from '../../apps/api/src/config.ts';
import { createDb, migrate, type Db } from '../../apps/api/src/db/index.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { seedDemo } from '../../apps/api/src/db/seed.ts';
import { AuditLog } from '../../apps/api/src/lib/audit.ts';
import { Keyring, LocalKeyProvider, providerFromEnv } from '../../apps/api/src/services/keys.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { Client } from '../../tests/helpers/harness.ts';
import { dropDatabase } from '../dropDatabase.ts';

const admin = process.env.DNB_DR_PG_URL;
if (!admin) {
  console.error('Set DNB_DR_PG_URL=postgres://user@host:port/postgres');
  process.exit(2);
}
const dir = mkdtempSync(join(tmpdir(), 'dnb-dr-'));
const bin = (t: string) => (process.env.PG_BIN ? join(process.env.PG_BIN, t) : t);
const dbUrl = (name: string) => {
  const u = new URL(admin);
  u.pathname = `/${name}`;
  return u.toString();
};
const sql = async (q: string) => {
  const c = new pg.Client({ connectionString: admin });
  await c.connect();
  try {
    await c.query(q);
  } finally {
    await c.end();
  }
};
const src = `dnb_dr_src_${Date.now().toString(36)}`,
  dst = `dnb_dr_restore_${Date.now().toString(36)}`;
process.env.NODE_ENV = 'test';
process.env.DNB_ENCRYPTION_KEY ??= randomBytes(32).toString('base64');
const config = loadConfig({
  demoMode: true,
  logLevel: 'silent',
  publicUrl: 'http://localhost:8080',
  webOrigin: 'http://localhost:5173',
});
const TABLES = [
  'tenants',
  'users',
  'groups',
  'applications',
  'policies',
  'devices',
  'access_sessions',
  'audit_events',
  'data_keys',
  'agents',
];
// One statement: a transaction holds a single connection, so queries on it must not overlap.
const counts = async (db: Db) =>
  asOwner(
    db,
    async (t) =>
      (await t.one<Record<string, number>>(
        `SELECT ${TABLES.map((x) => `(SELECT count(*)::int FROM ${x}) AS ${x}`).join(', ')}`,
      ))!,
  );
const step = async <T>(name: string, fn: () => Promise<T>) => {
  const t0 = performance.now();
  const r = await fn();
  const s = +((performance.now() - t0) / 1000).toFixed(2);
  console.log(`✓ ${name} (${s}s)`);
  return { r, s };
};
const report: Record<string, unknown> = {};

try {
  await sql(`CREATE DATABASE ${src}`);
  // 1. A populated deployment with activity.
  const db = await createDb({ url: dbUrl(src) });
  await migrate(db);
  await db.enableRls();
  await seedDemo(db, config, { writeFiles: false });
  await createTenant(db, { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test', actor: 'dr-drill' });
  const app = await buildApp(config, db, { jobs: false });
  await app.ready();
  for (const u of ['admin', 'alice', 'carol', 'dave']) {
    const c = new Client(app);
    await c.login(u);
    await c.get('/api/portal/apps');
  }
  const a = new Client(app);
  await a.login('admin');
  await a.post('/api/agents', { name: 'DR agent' });
  const before = await counts(db);
  report.before = before;
  await app.close();
  await db.close();

  // 2. Backup.
  const file = join(dir, 'backup.dump');
  const backup = await step('pg_dump (custom format, compressed)', async () =>
    execFileSync(bin('pg_dump'), ['-Fc', '-f', file, dbUrl(src)]),
  );
  report.backup = { seconds: backup.s, bytes: statSync(file).size };

  // 3. Restore into a fresh database.
  await sql(`CREATE DATABASE ${dst}`);
  const restore = await step('pg_restore into a fresh database', async () =>
    execFileSync(bin('pg_restore'), ['--exit-on-error', '-d', dbUrl(dst), file]),
  );
  report.restore = { seconds: restore.s };

  // 4. Start the platform on the restore and prove it works.
  const rdb = await createDb({ url: dbUrl(dst) });
  await migrate(rdb);
  if (!(await rdb.enableRls())) throw new Error('row-level security role unusable after restore');
  const after = await counts(rdb);
  if (JSON.stringify(after) !== JSON.stringify(before))
    throw new Error(`row counts differ: ${JSON.stringify({ before, after })}`);
  console.log('✓ row counts identical', after);
  const tenants = await asOwner(rdb, (t) => t.query<{ id: string }>(`SELECT id FROM tenants`));
  for (const tn of tenants) {
    const v = await asOwner(rdb, (t) => new AuditLog(t).verify(tn.id));
    if (!v.ok) throw new Error(`audit chain broken for ${tn.id}`);
  }
  console.log(`✓ audit hash chains verify for ${tenants.length} tenants`);
  const rapp = await buildApp(config, rdb, { jobs: false });
  await rapp.ready();
  const alice = new Client(rapp);
  await alice.login('alice'); // password + TOTP (encrypted MFA seed decrypts)
  if ((await alice.get('/api/portal/apps')).status !== 200) throw new Error('portal not working after restore');
  console.log('✓ sign-in with MFA and portal work on the restored database');
  const sec = await asOwner(rdb, (t) =>
    t.one<{ v: string; tenant_id: string }>(`SELECT signing_secret_enc AS v, tenant_id FROM applications LIMIT 1`),
  );
  await rapp.deps.keys.decrypt(sec!.tenant_id, 'app.signing_secret', sec!.v);
  console.log('✓ secrets decrypt with the KEK (envelope encryption intact)');
  // 5. Without the KEK, a stolen backup reveals no secrets.
  const thief = new Keyring(rdb, new LocalKeyProvider(randomBytes(32)));
  const stolen = await thief.decrypt(sec!.tenant_id, 'app.signing_secret', sec!.v).then(
    () => 'DECRYPTED',
    () => 'refused',
  );
  if (stolen !== 'refused') throw new Error('backup decrypted without the KEK');
  console.log('✓ the same backup WITHOUT the KEK cannot decrypt secrets (keep the KEK out of backups)');
  report.verified = {
    rowCounts: true,
    auditChains: tenants.length,
    signInWithMfa: true,
    secretsDecrypt: true,
    backupAloneUseless: true,
  };
  report.kekProvider = providerFromEnv(config.encryptionKey).name;
  await rapp.close();
  await rdb.close();

  mkdirSync('docs/perf', { recursive: true });
  writeFileSync('docs/perf/dr-drill-latest.json', JSON.stringify(report, null, 2) + '\n');
  console.log(
    `\nbackup ${backup.s}s (${(statSync(file).size / 1024).toFixed(0)} KiB), restore ${restore.s}s; wrote docs/perf/dr-drill-latest.json`,
  );
} finally {
  for (const name of [src, dst]) await dropDatabase(admin, name).catch(() => undefined);
  rmSync(dir, { recursive: true, force: true }); // the backup in it has everything of the database
}
process.exit(0);
