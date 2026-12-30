/**
 * Key management CLI:  npm run keys -- <command>
 *   status                     provider, current KEK, data keys per scope
 *   rotate-kek                 re-wrap every data key with the provider's current KEK
 *                              (local: set the new DNB_ENCRYPTION_KEY and keep the old one in
 *                               DNB_ENCRYPTION_KEYS_PREVIOUS until this has run)
 *   rotate-tenant <tenantId>   new data key version for a tenant + re-encrypt its secrets
 */
import { loadConfig } from '../config.ts';
import { createDb, migrate } from './index.ts';
import { Keyring, providerFromEnv } from '../services/keys.ts';
import { recordCommand } from '../services/installationLog.ts';

const [cmd, arg] = process.argv.slice(2);
const config = loadConfig();
const db = await createDb({
  url: config.databaseUrl,
  dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite'),
});
await migrate(db);
await db.enableRls();
const keys = new Keyring(db, providerFromEnv(config.encryptionKey));
const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
try {
  if (cmd === 'status') {
    out(await keys.status());
    await recordCommand(db, 'keys.status_read', {});
  } else if (cmd === 'rotate-kek') {
    const r = await keys.rotateKek();
    out(r);
    if (r.unreadable.length) process.exitCode = 1; // a failure for scripts too
    await recordCommand(db, 'platform.kek_rotated', {
      details: r,
      result: r.unreadable.length ? 'failure' : 'success',
      tenants: (await db.query<{ id: string }>('SELECT id FROM tenants ORDER BY id')).map((t) => t.id),
    });
  } else if (cmd === 'rotate-tenant' && arg) {
    const r = await keys.rotateTenant(arg);
    out(r);
    if (r.unreadable) process.exitCode = 1;
    await recordCommand(db, 'tenant.key_rotated', {
      details: { ...r, tenant: arg },
      result: r.unreadable ? 'failure' : 'success',
      tenants: [arg],
    });
  } else {
    console.error('usage: npm run keys -- status | rotate-kek | rotate-tenant <tenantId>');
    process.exitCode = 2;
  }
} catch (e) {
  await recordCommand(db, 'keys.command_failed', {
    result: 'failure',
    reason: (e as Error).message.slice(0, 300),
    details: { command: cmd },
  });
  throw e;
} finally {
  await db.close();
}
