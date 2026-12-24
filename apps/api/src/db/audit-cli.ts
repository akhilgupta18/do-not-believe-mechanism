/**
 * Audit-log operations (run as the database owner):  npm run audit -- <command>
 *   partitions                                  create the current + next 3 monthly partitions
 *   verify <tenantId>                           verify a tenant's chain (from its latest checkpoint)
 *   retain --months <n> --archive-dir <dir> [--force]
 *                                               archive + drop months older than n (checkpoints keep the chain verifiable)
 *   verify-archive <file>                       re-prove an archive against its checkpoint
 */
import { parseArgs } from 'node:util';
import { loadConfig } from '../config.ts';
import { createDb, migrate } from './index.ts';
import { AuditLog } from '../lib/audit.ts';
import { asOwner, ensureAuditPartitions, retainAudit, verifyArchive } from './auditRetention.ts';

const { positionals, values } = parseArgs({ allowPositionals: true, options: { months: { type: 'string' }, 'archive-dir': { type: 'string' }, force: { type: 'boolean', default: false } } });
const config = loadConfig();
const db = await createDb({ url: config.databaseUrl, dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite') });
await migrate(db);
const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
/** A broken chain is a failure for scripts too. */
const checked = (r: { ok: boolean }) => { out(r); if (!r.ok) process.exitCode = 1; };
try {
  const [cmd, arg] = positionals;
  if (cmd === 'partitions') out(await asOwner(db, (t) => ensureAuditPartitions(t)));
  else if (cmd === 'verify' && arg) checked(await asOwner(db, (t) => new AuditLog(t).verify(arg)));
  else if (cmd === 'retain' && values.months && values['archive-dir']) {
    // Never the current month (still being written): at least 1 whole month must be kept.
    if (!/^\d+$/.test(values.months) || Number(values.months) < 1) { console.error('--months must be a whole number ≥ 1'); process.exit(2); }
    const before = new Date(); before.setUTCDate(1); before.setUTCHours(0, 0, 0, 0); before.setUTCMonth(before.getUTCMonth() - Number(values.months));
    out(await retainAudit(db, { before, archiveDir: values['archive-dir'], force: values.force }));
  } else if (cmd === 'verify-archive' && arg) checked(await verifyArchive(db, arg));
  else { console.error('usage: npm run audit -- partitions | verify <tenantId> | retain --months <n> --archive-dir <dir> [--force] | verify-archive <file>'); process.exitCode = 2; }
} catch (e) { console.error(`audit: ${(e as Error).message}`); process.exitCode = 1; }
finally { await db.close(); }
