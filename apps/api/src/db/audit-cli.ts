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
import { AuditLog, INSTALLATION } from '../lib/audit.ts';
import { recordCommand } from '../services/installationLog.ts';
import { asOwner, ensureAuditPartitions, retainAudit, verifyArchive } from './auditRetention.ts';

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    months: { type: 'string' },
    'archive-dir': { type: 'string' },
    force: { type: 'boolean', default: false },
  },
});
const config = loadConfig();
const db = await createDb({
  url: config.databaseUrl,
  dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite'),
});
await migrate(db);
const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
/** A broken chain is a failure for scripts too. */
const checked = (r: { ok: boolean }) => {
  out(r);
  if (!r.ok) process.exitCode = 1;
  return r;
};
/** Owner rights are needed to write here as well as to archive. */
const said = (action: string, o: Parameters<typeof recordCommand>[2]) =>
  asOwner(db, (t) => recordCommand(t as typeof db, action, o));
try {
  const [cmd, arg] = positionals;
  if (cmd === 'partitions') {
    const r = await asOwner(db, (t) => ensureAuditPartitions(t));
    out(r);
    await said('audit.partitions_created', {});
  } else if (cmd === 'verify' && arg) {
    // A log without events is whole, too: a typo must not look like that.
    const log =
      arg === INSTALLATION
        ? arg
        : (await asOwner(db, (t) => t.one<{ id: string }>(`SELECT id FROM tenants WHERE id = $1 OR slug = $1`, [arg])))
            ?.id;
    if (!log) {
      console.error(
        `There is no organization "${arg}" (its id tnt_…, or its short name). The installation's own log: ${INSTALLATION}`,
      );
      process.exitCode = 2;
    } else {
      const r = checked(await asOwner(db, (t) => new AuditLog(t).verify(log)));
      await said('audit.verified', { result: r.ok ? 'success' : 'failure', details: { log, ...r } });
    }
  } else if (cmd === 'retain' && values.months && values['archive-dir']) {
    // Never the current month (still being written): at least 1 whole month must be kept.
    if (!/^\d+$/.test(values.months) || Number(values.months) < 1) {
      console.error('--months must be a whole number ≥ 1');
      process.exit(2);
    }
    const before = new Date();
    before.setUTCDate(1);
    before.setUTCHours(0, 0, 0, 0);
    before.setUTCMonth(before.getUTCMonth() - Number(values.months));
    const r = await retainAudit(db, { before, archiveDir: values['archive-dir'], force: values.force });
    out(r);
    await said('audit.archived', { details: { before: before.toISOString(), force: values.force, archived: r } });
  } else if (cmd === 'verify-archive' && arg) {
    const r = checked(await verifyArchive(db, arg));
    await said('audit.archive_verified', { result: r.ok ? 'success' : 'failure', details: { file: arg, ok: r.ok } });
  } else {
    console.error(
      'usage: npm run audit -- partitions | verify <tenantId> | retain --months <n> --archive-dir <dir> [--force] | verify-archive <file>',
    );
    process.exitCode = 2;
  }
} catch (e) {
  console.error(`audit: ${(e as Error).message}`);
  process.exitCode = 1;
  await said('audit.command_failed', {
    result: 'failure',
    reason: (e as Error).message.slice(0, 300),
    details: { command: positionals[0] },
  });
} finally {
  await db.close();
}
