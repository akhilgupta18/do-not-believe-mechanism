/**
 * Key management CLI:  npm run keys -- <command>
 *   status                     provider, current KEK, data keys per scope, legacy v1 secrets left
 *   migrate-legacy             upgrade every v1 secret to v2 under its tenant's data key
 *   rotate-kek                 re-wrap every data key with the provider's current KEK
 *                              (local: set the new DNB_ENCRYPTION_KEY and keep the old one in
 *                               DNB_ENCRYPTION_KEYS_PREVIOUS until this has run)
 *   rotate-tenant <tenantId>   new data key version for a tenant + re-encrypt its secrets
 */
import { loadConfig } from '../config.ts';
import { createDb, migrate } from './index.ts';
import { Keyring, providerFromEnv } from '../services/keys.ts';

const [cmd, arg] = process.argv.slice(2);
const config = loadConfig();
const db = await createDb({ url: config.databaseUrl, dataDir: config.dataDir ?? (config.databaseUrl ? undefined : '.data/pglite') });
await migrate(db);
await db.enableRls();
const keys = new Keyring(db, providerFromEnv(config.encryptionKey), config.encryptionKey);
const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
try {
  if (cmd === 'status') out(await keys.status());
  else if (cmd === 'migrate-legacy') out({ upgraded: await keys.migrateLegacy() });
  else if (cmd === 'rotate-kek') out(await keys.rotateKek());
  else if (cmd === 'rotate-tenant' && arg) out(await keys.rotateTenant(arg));
  else { console.error('usage: npm run keys -- status | migrate-legacy | rotate-kek | rotate-tenant <tenantId>'); process.exitCode = 2; }
} finally { await db.close(); }
