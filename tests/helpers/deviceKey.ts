import { createHash, createPublicKey, randomBytes, sign, webcrypto, X509Certificate } from 'node:crypto';
import type { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { fileKeyStore } from '../../apps/agent/src/keyStore.ts';

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const sha = (s: string, as: 'hex' | 'base64url') => createHash('sha256').update(s).digest(as);
/** Private keys of the requests made here, by the thumbprint-like form of their public key. */
const keys = new Map<string, string>();
const nameOf = (pub: { export(o: { format: 'jwk' }): object }) => {
  const { x, y } = pub.export({ format: 'jwk' }) as { x: string; y: string };
  return `${x}.${y}`;
};

/** A certificate request, as a device agent makes it; the key is remembered for `signed`. */
export async function newCsr(name = 'device'): Promise<string> {
  const k = await fileKeyStore.newKey(name);
  keys.set(nameOf(createPublicKey(k.ref)), k.ref);
  return k.csr;
}
/** A key pair made some other way. */
export async function remember(pair: CryptoKeyPair): Promise<void> {
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', pair.privateKey)).toString('base64');
  const pem = `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----\n`;
  if ((pair.publicKey.algorithm as { namedCurve?: string }).namedCurve === 'P-256')
    keys.set(nameOf(createPublicKey(pem)), pem);
}
export interface Signing {
  token: string;
  certPem: string;
  path: string;
  payload?: unknown;
  method?: string;
  /** Else the one made with newCsr. */ keyPem?: string;
  /** Changes to what is said in the proof. */ say?: Record<string, unknown>;
}
/** The headers of one request of a device agent: its credential, its certificate, and a signature for this request alone. */
export function signed(o: Signing): Record<string, string> {
  const pub = new X509Certificate(o.certPem).publicKey;
  const keyPem = o.keyPem ?? keys.get(nameOf(pub));
  if (!keyPem) throw new Error('no key for this certificate');
  const csr = (o.payload as { csr?: string } | undefined)?.csr;
  const said = `${b64({ typ: 'dpop+jwt', alg: 'ES256', jwk: pub.export({ format: 'jwk' }) })}.${b64({ jti: randomBytes(12).toString('base64url'), htm: o.method ?? 'POST', htu: `https://any.name${o.path}`, iat: Math.floor(Date.now() / 1000), ath: sha(o.token, 'base64url'), ...(csr ? { csr: sha(csr, 'hex') } : {}), ...o.say })}`;
  return {
    authorization: `Bearer ${o.token}`,
    'x-dnb-device-cert': encodeURIComponent(o.certPem),
    dpop: `${said}.${sign('sha256', Buffer.from(said), { key: keyPem, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`,
  };
}
/** The same for a real agent's own state. */
export const signedBy = (agent: DeviceAgent, path: string, payload?: unknown, say?: Signing['say']) =>
  signed({
    token: agent.state!.token,
    certPem: agent.state!.certPem!,
    keyPem: agent.state!.keyPem,
    path,
    payload,
    say,
  });
