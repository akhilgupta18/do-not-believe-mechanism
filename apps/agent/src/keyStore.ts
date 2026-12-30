import { sign, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

/**
 * Where the device's private key lives: in the security chip (Linux: tpmKeyStore.ts, macOS: enclaveKeyStore.ts, Windows:
 * windowsKeyStore.ts), with Windows itself where a computer has no chip (the same file), or in a file, the agent's 0600 state.
 *
 *  - newKey: create a key pair in the store and return a CSR signed by it (proof of possession) plus a
 *    reference the agent saves in its state (the PEM itself for files; a handle or label for hardware).
 *  - tls: what Node's TLS needs to present the certificate with that key; undefined if the key can't be handed to it.
 *  - sign: an ECDSA signature (SHA-256, DER) of these bytes. Every store can do this.
 *  - owns: is this reference one of its own? Without it: whatever no other store owns.
 *  - drop: the key is no longer needed. Only for stores that keep something themselves.
 * There is no way to take a key out: browsers get one of their own (browserCert.ts).
 */
export interface KeyStore {
  readonly kind: 'file' | 'tpm' | 'secure-enclave' | 'windows';
  owns?(ref: string): boolean;
  newKey(commonName: string): Promise<{ csr: string; ref: string }>;
  tls(ref: string, certPem: string): { key: string; cert: string } | undefined;
  sign(ref: string, data: Buffer): Buffer;
  drop?(ref: string): void;
}

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;

/** Software key (ECDSA P-256), kept as PEM in the agent's private state file. */
export const fileKeyStore: KeyStore = {
  kind: 'file',
  async newKey(commonName) {
    const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const csr = await x509.Pkcs10CertificateRequestGenerator.create({
      name: `CN=${commonName.replace(/[,=+<>#;\\"]/g, '_')}`,
      keys,
      signingAlgorithm: ALG,
    });
    const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64');
    return {
      csr: csr.toString('pem'),
      ref: `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`,
    };
  },
  tls: (ref, certPem) => ({ key: ref, cert: certPem }),
  sign: (ref, data) => sign('sha256', data, ref),
};
