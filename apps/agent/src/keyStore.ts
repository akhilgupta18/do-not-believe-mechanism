import { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

/**
 * Where the device's private key lives. Today: a file (the agent's 0600 state). The design for keys that
 * cannot leave the hardware (TPM 2.0, Secure Enclave, Windows CNG with the Platform Crypto Provider) is in
 * docs/development/hardware-device-keys.md; each would be another implementation of this interface.
 *
 *  - newKey: create a key pair in the store and return a CSR signed by it (proof of possession) plus a
 *    reference the agent saves in its state (the PEM itself for files; a handle or label for hardware).
 *  - tls: what Node's TLS needs to present the certificate with that key.
 *  - exportPem: the private key as PEM, for the browser store's PKCS#12 import. Hardware stores return
 *    undefined: there the browser must use the platform key directly, and the agent cannot copy it.
 */
export interface KeyStore {
  readonly kind: 'file' | 'tpm' | 'secure-enclave' | 'windows-cng';
  newKey(commonName: string): Promise<{ csr: string; ref: string }>;
  tls(ref: string, certPem: string): { key: string; cert: string };
  exportPem(ref: string): string | undefined;
}

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;

/** Software key (ECDSA P-256), kept as PEM in the agent's private state file. */
export const fileKeyStore: KeyStore = {
  kind: 'file',
  async newKey(commonName) {
    const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const csr = await x509.Pkcs10CertificateRequestGenerator.create({ name: `CN=${commonName.replace(/[,=+<>#;\\"]/g, '_')}`, keys, signingAlgorithm: ALG });
    const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
    return { csr: csr.toString('pem'), ref: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n` };
  },
  tls: (ref, certPem) => ({ key: ref, cert: certPem }),
  exportPem: (ref) => ref,
};
