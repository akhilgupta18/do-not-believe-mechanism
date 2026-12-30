import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import pg from 'pg';
import { createDb, migrate } from '../../apps/api/src/db/index.ts';

/**
 * Prepares one migrated database per run, which every createHarness() copies instead of creating and migrating its own
 * (about 2 seconds of computing each, more than 50 times). In memory: a data directory in a file. PostgreSQL: a template.
 */
export default async function setup() {
  const admin = process.env.DNB_TEST_PG_URL;
  if (admin) {
    const name = `dnb_template_${process.pid}_${Date.now().toString(36)}`;
    const url = new URL(admin);
    url.pathname = `/${name}`;
    const run = async (sql: string) => {
      const c = new pg.Client({ connectionString: admin });
      await c.connect();
      try {
        await c.query(sql);
      } finally {
        await c.end();
      }
    };
    await run(`CREATE DATABASE ${name}`);
    const db = await createDb({ url: url.toString() });
    await migrate(db);
    await db.close(); // nobody may be connected while it is copied
    process.env.DNB_TEST_PG_TEMPLATE = name;
    return () => run(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  }
  const dir = mkdtempSync(join(tmpdir(), 'dnb-test-db-'));
  const db = await createDb({ dataDir: join(dir, 'data') });
  await migrate(db);
  await db.close();
  const source = new PGlite(join(dir, 'data'));
  await source.waitReady;
  const file = join(dir, 'migrated.tar');
  writeFileSync(file, Buffer.from(await (await source.dumpDataDir('none')).arrayBuffer()));
  await source.close();
  process.env.DNB_TEST_SNAPSHOT = file;
  return () => rmSync(dir, { recursive: true, force: true });
}
