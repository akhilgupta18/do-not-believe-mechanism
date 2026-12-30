import * as x509 from '@peculiar/x509';
import { createHash, randomBytes, verify as verifySignature, webcrypto, X509Certificate } from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import type { Db } from '../db/index.ts';
import type { Keyring } from './keys.ts';
import { AppError } from '../lib/errors.ts';

/**
 * Per-tenant client certificate authority (device agents, browsers bound to devices, connectors).
 *
 *  - ECDSA P-256 CA, created on first use; the private key is stored encrypted (AES-256-GCM with
 *    DNB_ENCRYPTION_KEY) and never leaves the control plane.
 *  - Devices generate their own key pair and send a PKCS#10 CSR (proof of possession: the CSR
 *    signature is verified). We issue a short-lived (30 day) client certificate bound to the device
 *    ID: CN=<deviceId>, SAN URI urn:dnb:device:<deviceId>, EKU clientAuth.
 *  - The certificate's SHA-256 fingerprint is pinned on the device row; revocation = clearing it.
 *  - mTLS terminates at the ingress, which forwards the client certificate in a trusted header
 *    (DNB_CLIENT_CERT_HEADER); `verifyPresented` checks chain, validity and the pinned binding.
 */

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2';
export const DEVICE_CERT_DAYS = 30;
/** Connectors run unattended and are always online: a short life limits how long a stolen key works. */
export const CONNECTOR_CERT_DAYS = 7;

const subtle = webcrypto.subtle;
const randomSerial = () => '01' + randomBytes(15).toString('hex'); // positive, 128 bits
export const fingerprintOf = (c: x509.X509Certificate) =>
  createHash('sha256').update(Buffer.from(c.rawData)).digest('hex');

interface Ca {
  cert: x509.X509Certificate;
  key: CryptoKey;
}
/**
 * The decrypted CA key is kept for a minute only: a crypto-shredded organization's key must stop being usable on
 * every replica (the replica that shreds clears it at once; the others within this minute).
 */
const CA_CACHE_MS = 60_000;
const cache = new Map<string, Ca & { at: number }>();
/** Keyed by database as well as tenant: one process may hold several databases (tests, tools) with the same ids. */
const dbIds = new WeakMap<Db, number>();
let nextDbId = 0;
const keyOf = (db: Db, tenantId: string) => {
  let n = dbIds.get(db);
  if (n === undefined) {
    n = ++nextDbId;
    dbIds.set(db, n);
  }
  return `${n}:${tenantId}`;
};

export async function getCa(db: Db, keyring: Keyring, tenantId: string): Promise<Ca> {
  const hit = cache.get(keyOf(db, tenantId));
  if (hit && Date.now() - hit.at < CA_CACHE_MS) return hit;
  let row = await db.one<{ cert_pem: string; key_enc: string }>(
    `SELECT cert_pem, key_enc FROM tenant_device_cas WHERE tenant_id = $1`,
    [tenantId],
  );
  if (!row) {
    const keys = (await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const now = new Date();
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: randomSerial(),
      name: `CN=Do Not Believe Device CA, O=${tenantId}`,
      notBefore: new Date(now.getTime() - 60_000),
      notAfter: new Date(now.getTime() + 10 * 365 * 86_400_000),
      signingAlgorithm: ALG,
      keys,
      extensions: [
        new x509.BasicConstraintsExtension(true, 0, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
        await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
      ],
    });
    const pkcs8 = Buffer.from(await subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
    await db.query(
      `INSERT INTO tenant_device_cas (tenant_id, cert_pem, key_enc) VALUES ($1,$2,$3) ON CONFLICT (tenant_id) DO NOTHING`,
      [tenantId, cert.toString('pem'), await keyring.encrypt(tenantId, 'device_ca.key', pkcs8)],
    );
    row = (await db.one<{ cert_pem: string; key_enc: string }>(
      `SELECT cert_pem, key_enc FROM tenant_device_cas WHERE tenant_id = $1`,
      [tenantId],
    ))!;
  }
  const key = await subtle.importKey(
    'pkcs8',
    Buffer.from(await keyring.decrypt(tenantId, 'device_ca.key', row.key_enc), 'base64'),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const ca = { cert: new x509.X509Certificate(row.cert_pem), key };
  cache.set(keyOf(db, tenantId), { ...ca, at: Date.now() });
  return ca;
}

export interface IssuedCert {
  pem: string;
  caPem: string;
  fingerprint: string;
  serial: string;
  notAfter: Date;
}

/** Parse and check a CSR (proof of possession, strong key). Throws VALIDATION_FAILED. */
export async function validateCsr(csrPem: string): Promise<x509.Pkcs10CertificateRequest> {
  let csr: x509.Pkcs10CertificateRequest;
  try {
    csr = new x509.Pkcs10CertificateRequest(csrPem);
  } catch {
    throw new AppError('VALIDATION_FAILED', 'The certificate request is not a valid PKCS#10 CSR.');
  }
  if (!(await csr.verify()))
    throw new AppError(
      'VALIDATION_FAILED',
      'The certificate request signature is invalid (proof of possession failed).',
    );
  // The one kind that our agents, browsers and connectors use. No choice: nobody can pick a weaker one.
  const alg = csr.publicKey.algorithm as { name: string; namedCurve?: string };
  const { hash } = csr.signatureAlgorithm as { hash?: { name: string } };
  if (alg.name !== 'ECDSA' || alg.namedCurve !== 'P-256' || hash?.name !== 'SHA-256')
    throw new AppError('VALIDATION_FAILED', 'The key must be ECDSA P-256, and its request signed with SHA-256.');
  return csr;
}

export async function issueDeviceCert(
  db: Db,
  keyring: Keyring,
  tenantId: string,
  deviceId: string,
  csrPem: string,
): Promise<IssuedCert> {
  return issueClientCert(db, keyring, tenantId, 'device', deviceId, csrPem, DEVICE_CERT_DAYS);
}

/** For the person's browsers, with a key of their own. `kind` is in its name: no use for the agent's calls. */
export async function issueBrowserCert(
  db: Db,
  keyring: Keyring,
  tenantId: string,
  deviceId: string,
  csrPem: string,
): Promise<IssuedCert> {
  return issueClientCert(db, keyring, tenantId, 'browser', deviceId, csrPem, DEVICE_CERT_DAYS);
}
/** devices.browser_certs */
export interface BrowserCert {
  fp: string;
  until: string;
  /** Which browser of the computer, where each has its own (Linux). */ store?: string;
}

/** Connector certificates come from the same tenant CA (the ingress trusts one bundle); the SAN says what they are. */
export async function issueConnectorCert(
  db: Db,
  keyring: Keyring,
  tenantId: string,
  connectorId: string,
  csrPem: string,
): Promise<IssuedCert> {
  return issueClientCert(db, keyring, tenantId, 'connector', connectorId, csrPem, CONNECTOR_CERT_DAYS);
}

async function issueClientCert(
  db: Db,
  keyring: Keyring,
  tenantId: string,
  kind: 'device' | 'browser' | 'connector',
  id: string,
  csrPem: string,
  days: number,
): Promise<IssuedCert> {
  const csr = await validateCsr(csrPem);
  const ca = await getCa(db, keyring, tenantId);
  const now = Date.now();
  const serial = randomSerial();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial,
    subject: `CN=${id}`,
    issuer: ca.cert.subject,
    notBefore: new Date(now - 5 * 60_000),
    notAfter: new Date(now + days * 86_400_000),
    signingAlgorithm: ALG,
    publicKey: await csr.publicKey.export(),
    signingKey: ca.key,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([CLIENT_AUTH], false),
      new x509.SubjectAlternativeNameExtension([{ type: 'url', value: `urn:dnb:${kind}:${id}` }], false),
      await x509.AuthorityKeyIdentifierExtension.create(ca.cert, false),
    ],
  });
  return {
    pem: cert.toString('pem'),
    caPem: ca.cert.toString('pem'),
    fingerprint: fingerprintOf(cert),
    serial,
    notAfter: cert.notAfter,
  };
}

/**
 * Parse a client certificate forwarded by the proxy: raw PEM, URL-encoded PEM (nginx), or Envoy's X-Forwarded-Client-Cert
 * (`Hash=…;Cert="<URL-encoded PEM>"`). More than one certificate there means that a second proxy added its own: then nobody
 * can say whose it is, and it counts as none.
 */
export function parseForwardedCert(header: string): x509.X509Certificate | null {
  try {
    const envoy = [...header.matchAll(/(?:^|[;,])Cert="([^"]*)"/g)];
    if (envoy.length > 1) return null;
    const value = envoy[0]?.[1] ?? header.trim();
    if (!value.startsWith('-----BEGIN')) return null; // not one hidden in another field, such as a subject
    const pem = value.includes('%') ? decodeURIComponent(value) : value;
    return new x509.X509Certificate(pem.replace(/\\n/g, '\n'));
  } catch {
    return null;
  }
}

/**
 * Verify chain (issued by this tenant's CA) and validity window; returns the fingerprint.
 * `allowExpiredDays` (certificate renewal only): accept a certificate that expired at most that many
 * days ago, so a laptop that was offline for longer than the certificate lifetime can still renew.
 */
export async function verifyPresented(
  db: Db,
  keyring: Keyring,
  tenantId: string,
  cert: x509.X509Certificate,
  opts: { allowExpiredDays?: number } = {},
): Promise<string | null> {
  const ca = await getCa(db, keyring, tenantId);
  if (cert.issuer !== ca.cert.subject) return null;
  // As we make them, and nothing else, even if it should ever carry our signature: SHA-256, and for clients.
  const { hash } = cert.signatureAlgorithm as { hash?: { name: string } };
  const usages = cert.getExtension(x509.ExtendedKeyUsageExtension)?.usages ?? [];
  if (hash?.name !== 'SHA-256' || !usages.includes(CLIENT_AUTH)) return null;
  const now = Date.now();
  const expiredFor = now - cert.notAfter.getTime();
  const date =
    opts.allowExpiredDays && expiredFor > 0 && expiredFor <= opts.allowExpiredDays * 86_400_000
      ? new Date(cert.notAfter.getTime() - 1000)
      : new Date(now);
  const ok = await cert.verify({ publicKey: ca.cert.publicKey, date }).catch(() => false);
  return ok ? fingerprintOf(cert) : null;
}

/**
 * An ingress refuses an expired certificate before we see it, so a device or connector that was off for longer than its
 * certificate's life sends it in a header, with its key's signature over the hash of the new request, made just now.
 */
export async function provenRenewal(
  db: Db,
  keyring: Keyring,
  req: FastifyRequest,
  tenantId: string,
  allowExpiredDays: number,
): Promise<{ fp: string; csrHash: string } | null> {
  const m = /^(\d{9,11})\.([0-9a-f]{64})\.([\w-]{60,200})$/.exec(String(req.headers['x-dnb-renewal-proof']));
  const cert = parseForwardedCert(String(req.headers['x-dnb-renewal-cert'] ?? ''));
  if (!m || !cert || Math.abs(Date.now() / 1000 - Number(m[1])) > 300) return null;
  const fp = await verifyPresented(db, keyring, tenantId, cert, { allowExpiredDays });
  if (!fp) return null;
  const ok = verifySignature(
    'sha256',
    Buffer.from(`dnb-renewal\n${m[1]}\n${m[2]}`),
    new X509Certificate(Buffer.from(cert.rawData)).publicKey,
    Buffer.from(m[3]!, 'base64url'),
  );
  return ok ? { fp, csrHash: m[2]! } : null;
}

export function clearCaCache(tenantId?: string) {
  if (!tenantId) {
    cache.clear();
    return;
  }
  for (const k of [...cache.keys()]) if (k.endsWith(`:${tenantId}`)) cache.delete(k);
}
