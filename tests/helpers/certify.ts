import { KeyUsageFlags, KeyUsagesExtension, Pkcs10CertificateRequest, X509CertificateGenerator } from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { fileKeyStore } from '../../apps/agent/src/keyStore.ts';

let ca: Promise<CryptoKeyPair> | undefined;
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
/** A certificate for the key in a request, as the control plane issues it. Without extensions macOS doesn't take it for one. */
export async function certify(csr: string, cn = 'dnb-test'): Promise<string> {
  const r = new Pkcs10CertificateRequest(csr);
  if (!(await r.verify())) throw new Error('the request is not signed by its own key');
  ca ??= webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
  const c = await X509CertificateGenerator.create({
    serialNumber: '0a' + Buffer.from(webcrypto.getRandomValues(new Uint8Array(8))).toString('hex'),
    subject: `CN=${cn}`,
    issuer: 'CN=dnb-test-ca',
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 86_400_000),
    publicKey: r.publicKey,
    signingKey: (await ca).privateKey,
    signingAlgorithm: ALG,
    extensions: [new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true)],
  });
  return c.toString('pem');
}
/** A browser store that makes its keys in the memory of the test: `keys` has each by its name. */
export function memoryKeys() {
  const keys = new Map<string, string>();
  return {
    keys,
    makeKey: async () => {
      const k = await fileKeyStore.newKey('browser');
      const keyName = `key-${keys.size + 1}`;
      keys.set(keyName, k.ref);
      return { csr: k.csr, keyName };
    },
  };
}
