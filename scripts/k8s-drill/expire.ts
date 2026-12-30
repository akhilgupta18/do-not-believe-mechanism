/**
 * For scripts/k8s-drill.sh: replaces a device's or connector's certificate by one that ended two days ago (same key, signed
 * by the organization's own authority), in the database and in its state file. What a computer has that was off too long.
 *   DATABASE_URL=… DNB_ENCRYPTION_KEY=… node --import tsx scripts/k8s-drill/expire.ts device|connector <state.json> <certificate.pem>
 */
import * as x509 from '@peculiar/x509';
import { readFileSync, writeFileSync } from 'node:fs';
import pg from 'pg';
import type { Db } from '../../apps/api/src/db/index.ts';
import { fingerprintOf, getCa } from '../../apps/api/src/services/deviceCa.ts';
import { Keyring, providerFromEnv } from '../../apps/api/src/services/keys.ts';

const [kind, stateFile, certFile] = process.argv.slice(2);
if ((kind !== 'device' && kind !== 'connector') || !stateFile || !certFile)
  throw new Error('usage: expire.ts device|connector <state.json> <certificate.pem>');
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
const query = async (q: string, p: unknown[] = []) => (await pool.query(q, p)).rows as Record<string, unknown>[];
const db = { query, one: async (q: string, p?: unknown[]) => (await query(q, p))[0] } as unknown as Db;
const keys = new Keyring(db, providerFromEnv(Buffer.from(process.env.DNB_ENCRYPTION_KEY!, 'base64')));

const state = JSON.parse(readFileSync(stateFile, 'utf8')) as {
  deviceId?: string;
  connectorId?: string;
  certPem: string;
  certNotAfter: string;
};
const table = kind === 'device' ? 'devices' : 'connectors';
const id = kind === 'device' ? state.deviceId : state.connectorId;
const row = (await query(`SELECT tenant_id FROM ${table} WHERE id = $1`, [id]))[0];
if (!row) throw new Error(`no ${kind} ${id}`);
const ca = await getCa(db, keys, String(row.tenant_id));
const now = new x509.X509Certificate(state.certPem);
const ended = new Date(Date.now() - 2 * 86_400_000);
const old = await x509.X509CertificateGenerator.create({
  serialNumber: '0e',
  subject: now.subject,
  issuer: ca.cert.subject,
  publicKey: now.publicKey,
  signingKey: ca.key,
  extensions: now.extensions,
  signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
  notBefore: new Date(ended.getTime() - 7 * 86_400_000),
  notAfter: ended,
});
await query(`UPDATE ${table} SET cert_fingerprint = $2, cert_not_after = $3 WHERE id = $1`, [
  id,
  fingerprintOf(old),
  ended.toISOString(),
]);
writeFileSync(
  stateFile,
  JSON.stringify({ ...state, certPem: old.toString('pem'), certNotAfter: ended.toISOString() }),
  { mode: 0o600 },
);
writeFileSync(certFile, old.toString('pem'));
await pool.end();
console.log(`ok   the ${kind}'s certificate ended ${ended.toISOString()}`);
process.exit(0);
