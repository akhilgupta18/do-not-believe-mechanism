import { loadConfig } from '../config.ts';
import { createDb, migrate } from './index.ts';
import { seedDemo } from './seed.ts';

const cmd = process.argv[2];
const config = loadConfig();
const db = await createDb({ url: config.databaseUrl, dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite') });
const ran = await migrate(db);
console.log(`migrations applied: ${ran.length ? ran.join(', ') : 'none (up to date)'}`);
if (cmd === 'seed') {
  const r = await seedDemo(db, config);
  console.log(r.created ? 'demo data seeded' : 'demo data already present');
}
await db.close();
