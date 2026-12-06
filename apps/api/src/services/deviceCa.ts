import * as x509 from '@peculiar/x509';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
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
export const fingerprintOf = (c: x509.X509Certificate) => createHash('sha256').update(Buffer.from(c.rawData)).digest('hex');

interface Ca { cert: x509.X509Certificate; key: CryptoKey }
const cache = new Map<string, Ca>();

export async function getCa(db: Db, keyring: Keyring, tenantId: string): Promise<Ca> {
  const hit = cache.get(tenantId);
  if (hit) return hit;
  let row = await db.one<{ cert_pem: string; key_enc: string }>(`SELECT cert_pem, key_enc FROM tenant_device_cas WHERE tenant_id = $1`, [tenantId]);
  if (!row) {
    const keys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const now = new Date();
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: randomSerial(), name: `CN=Do Not Believe Device CA, O=${tenantId}`, notBefore: new Date(now.getTime() - 60_000),
      notAfter: new Date(now.getTime() + 10 * 365 * 86_400_000), signingAlgorithm: ALG, keys,
      extensions: [
        new x509.BasicConstraintsExtension(true, 0, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
        await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
      ],
    });
    const pkcs8 = Buffer.from(await subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
    await db.query(`INSERT INTO tenant_device_cas (tenant_id, cert_pem, key_enc) VALUES ($1,$2,$3) ON CONFLICT (tenant_id) DO NOTHING`, [tenantId, cert.toString('pem'), await keyring.encrypt(tenantId, 'device_ca.key', pkcs8)]);
    row = (await db.one<{ cert_pem: string; key_enc: string }>(`SELECT cert_pem, key_enc FROM tenant_device_cas WHERE tenant_id = $1`, [tenantId]))!;
  }
  const key = await subtle.importKey('pkcs8', Buffer.from(await keyring.decrypt(tenantId, 'device_ca.key', row.key_enc), 'base64'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const ca = { cert: new x509.X509Certificate(row.cert_pem), key };
  cache.set(tenantId, ca);
  return ca;
}

export interface IssuedCert { pem: string; caPem: string; fingerprint: string; serial: string; notAfter: Date }

/** Parse and check a CSR (proof of possession, strong key). Throws VALIDATION_FAILED. */
export async function validateCsr(csrPem: string): Promise<x509.Pkcs10CertificateRequest> {
  let csr: x509.Pkcs10CertificateRequest;
  try { csr = new x509.Pkcs10CertificateRequest(csrPem); } catch { throw new AppError('VALIDATION_FAILED', 'The certificate request is not a valid PKCS#10 CSR.'); }
  if (!(await csr.verify())) throw new AppError('VALIDATION_FAILED', 'The certificate request signature is invalid (proof of possession failed).');
  const alg = csr.publicKey.algorithm as { name: string; namedCurve?: string; modulusLength?: number };
  const strong = (alg.name === 'ECDSA' && ['P-256', 'P-384'].includes(alg.namedCurve ?? '')) || (alg.name === 'RSASSA-PKCS1-v1_5' && (alg.modulusLength ?? 0) >= 2048);
  if (!strong) throw new AppError('VALIDATION_FAILED', 'Device keys must be ECDSA P-256/P-384 or RSA ≥ 2048 bits.');
  return csr;
}

export async function issueDeviceCert(db: Db, keyring: Keyring, tenantId: string, deviceId: string, csrPem: string): Promise<IssuedCert> {
  return issueClientCert(db, keyring, tenantId, 'device', deviceId, csrPem, DEVICE_CERT_DAYS);
}

/** Connector certificates come from the same tenant CA (the ingress trusts one bundle); the SAN says what they are. */
export async function issueConnectorCert(db: Db, keyring: Keyring, tenantId: string, connectorId: string, csrPem: string): Promise<IssuedCert> {
  return issueClientCert(db, keyring, tenantId, 'connector', connectorId, csrPem, CONNECTOR_CERT_DAYS);
}

async function issueClientCert(db: Db, keyring: Keyring, tenantId: string, kind: 'device' | 'connector', id: string, csrPem: string, days: number): Promise<IssuedCert> {
  const csr = await validateCsr(csrPem);
  const ca = await getCa(db, keyring, tenantId);
  const now = Date.now();
  const serial = randomSerial();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial, subject: `CN=${id}`, issuer: ca.cert.subject,
    notBefore: new Date(now - 5 * 60_000), notAfter: new Date(now + days * 86_400_000),
    signingAlgorithm: ALG, publicKey: await csr.publicKey.export(), signingKey: ca.key,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension([CLIENT_AUTH], false),
      new x509.SubjectAlternativeNameExtension([{ type: 'url', value: `urn:dnb:${kind}:${id}` }], false),
      await x509.AuthorityKeyIdentifierExtension.create(ca.cert, false),
    ],
  });
  return { pem: cert.toString('pem'), caPem: ca.cert.toString('pem'), fingerprint: fingerprintOf(cert), serial, notAfter: cert.notAfter };
}

/** Parse a client certificate forwarded by the ingress (raw PEM or URL-encoded PEM, as nginx sends it). */
export function parseForwardedCert(header: string): x509.X509Certificate | null {
  try {
    const pem = header.includes('%') ? decodeURIComponent(header) : header;
    return new x509.X509Certificate(pem.replace(/\\n/g, '\n'));
  } catch { return null; }
}

/**
 * Verify chain (issued by this tenant's CA) and validity window; returns the fingerprint.
 * `allowExpiredDays` (certificate renewal only): accept a certificate that expired at most that many
 * days ago, so a laptop that was offline for longer than the certificate lifetime can still renew.
 */
export async function verifyPresented(db: Db, keyring: Keyring, tenantId: string, cert: x509.X509Certificate, opts: { allowExpiredDays?: number } = {}): Promise<string | null> {
  const ca = await getCa(db, keyring, tenantId);
  if (cert.issuer !== ca.cert.subject) return null;
  const now = Date.now();
  const expiredFor = now - cert.notAfter.getTime();
  const date = opts.allowExpiredDays && expiredFor > 0 && expiredFor <= opts.allowExpiredDays * 86_400_000 ? new Date(cert.notAfter.getTime() - 1000) : new Date(now);
  const ok = await cert.verify({ publicKey: ca.cert.publicKey, date }).catch(() => false);
  return ok ? fingerprintOf(cert) : null;
}

export function clearCaCache() { cache.clear(); }
