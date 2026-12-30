import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';

/**
 * DPoP proofs (RFC 9449): a small signed statement, made for one request, that its sender holds a private key. Here only
 * the proof itself is checked; that it is used once, and that its key is the token's, is checked in services/agents.ts.
 */
export class DpopError extends Error {}
export interface Proof {
  jkt: string;
  jti: string;
  /** Device agents: the hash of the certificate request this proof is for. */ csr?: string;
}

/** Signature algorithms agents may use. No symmetric ones and no "none": the key in the proof has to be a public one. */
export const DPOP_ALGS = ['ES256', 'EdDSA', 'RS256', 'PS256'] as const;
/** A proof is accepted this long after it was made, and this much before (clocks differ). */
export const PROOF_MAX_AGE_S = 120;
export const PROOF_MAX_AHEAD_S = 60;
const MAX_LENGTH = 8192;

const b64 = (b: Buffer) => b.toString('base64url');
const hash = (s: string) => b64(createHash('sha256').update(s).digest());
const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
function part(s: string, what: string): Record<string, unknown> {
  try {
    const v: unknown = JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
    if (isObject(v)) return v;
  } catch {
    /* below */
  }
  throw new DpopError(`The ${what} of the DPoP proof can't be read.`);
}

/** Which members make up a public key, in the order of its thumbprint (RFC 7638), and the algorithms it fits. */
const KEYS: Record<string, { members: string[]; algs: string[] }> = {
  EC: { members: ['crv', 'kty', 'x', 'y'], algs: ['ES256'] },
  OKP: { members: ['crv', 'kty', 'x'], algs: ['EdDSA'] },
  RSA: { members: ['e', 'kty', 'n'], algs: ['RS256', 'PS256'] },
};
const PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
function keyOf(jwk: unknown, alg: string): { key: KeyObject; jkt: string } {
  if (!isObject(jwk)) throw new DpopError('The DPoP proof has no public key (jwk).');
  if (PRIVATE.some((m) => m in jwk))
    throw new DpopError(
      'The DPoP proof contains a private key. Send only the public one, and make a new key: this one is no longer secret.',
    );
  const k = typeof jwk.kty === 'string' && Object.hasOwn(KEYS, jwk.kty) ? KEYS[jwk.kty]! : undefined;
  if (!k?.algs.includes(alg)) throw new DpopError(`The key in the DPoP proof doesn't fit ${alg}.`);
  const pub = Object.fromEntries(k.members.map((m) => [m, jwk[m]]));
  if (Object.values(pub).some((v) => typeof v !== 'string'))
    throw new DpopError('The public key in the DPoP proof is incomplete.');
  if ((alg === 'ES256' && pub.crv !== 'P-256') || (alg === 'EdDSA' && pub.crv !== 'Ed25519'))
    throw new DpopError(`${alg} needs a ${alg === 'ES256' ? 'P-256' : 'Ed25519'} key.`);
  // Exactly this one: a huge exponent would make every check of a signature slow, and with a tiny one forging is easier.
  if (alg !== 'ES256' && alg !== 'EdDSA' && pub.e !== 'AQAB')
    throw new DpopError('RSA keys need the usual exponent (65537).');
  let key: KeyObject;
  try {
    key = createPublicKey({ key: pub as never, format: 'jwk' });
  } catch {
    throw new DpopError('The public key in the DPoP proof is not valid.');
  }
  const bits = key.asymmetricKeyDetails?.modulusLength;
  if (bits !== undefined && (bits < 2048 || bits > 4096)) throw new DpopError('RSA keys need 2048 to 4096 bits.');
  // From what was parsed, not from what was sent: the same key written another way must not become another key.
  const clean = key.export({ format: 'jwk' }) as Record<string, string>;
  return { key, jkt: hash(JSON.stringify(Object.fromEntries(k.members.map((m) => [m, clean[m]])))) };
}
/** The thumbprint of a P-256 public key, as a proof signed with it has. */
export function thumbprint(key: KeyObject): string | null {
  const jwk = key.export({ format: 'jwk' }) as Record<string, string>;
  return jwk.kty === 'EC' && jwk.crv === 'P-256'
    ? hash(JSON.stringify(Object.fromEntries(KEYS.EC!.members.map((m) => [m, jwk[m]]))))
    : null;
}
function signed(alg: string, key: KeyObject, data: Buffer, sig: Buffer): boolean {
  try {
    if (alg === 'ES256') return verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
    if (alg === 'EdDSA') return verify(null, data, key, sig);
    return verify(
      'sha256',
      data,
      alg === 'PS256' ? { key, padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: 32 } : key,
      sig,
    );
  } catch {
    return false;
  }
}

/** Scheme, host and path, written one way. Query and fragment don't count (RFC 9449 §4.3); wss:// is https:// underneath. */
export function targetOf(url: string): string | null {
  try {
    const u = new URL(url.replace(/^ws(s?):/i, 'http$1:'));
    return /^https?:$/.test(u.protocol) && !u.username && !u.password ? `${u.origin}${sameSpelling(u.pathname)}` : null;
  } catch {
    return null;
  }
}
/** RFC 3986 §6.2.2: "%7e" is "~", "%2f" is "%2F" (but not "/"), and what may not stand in an address is written as %XX. */
const sameSpelling = (path: string) =>
  path
    .replace(/%([0-9a-f]{2})/gi, (_m, hex: string) => {
      const c = String.fromCharCode(Number.parseInt(hex, 16));
      return /[\w.~-]/.test(c) ? c : `%${hex.toUpperCase()}`;
    })
    .replace(/[^\w.~!$&'()*+,;=:@/%-]/g, (c) => encodeURIComponent(c));

/** Throws DpopError with a reason the agent's developer can act on. */
export function verifyProof(
  proof: string,
  o: {
    method: string;
    urls: string[];
    /** Instead of `urls`: any server name, this path (a device agent may know DNB by another name than people do). */ path?: string;
    token?: string;
    jkt?: string | null;
    now?: number;
  },
): Proof {
  if (proof.length > MAX_LENGTH || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(proof))
    throw new DpopError('Send exactly one DPoP header with a signed proof (a JWT).');
  const [h, p, s] = proof.split('.') as [string, string, string];
  const head = part(h, 'header');
  const body = part(p, 'content');
  if (head.typ !== 'dpop+jwt') throw new DpopError('The DPoP proof needs "typ": "dpop+jwt".');
  if (typeof head.alg !== 'string' || !(DPOP_ALGS as readonly string[]).includes(head.alg))
    throw new DpopError(`Sign the DPoP proof with one of: ${DPOP_ALGS.join(', ')}.`);
  if ('crit' in head) throw new DpopError('The DPoP proof asks for extensions (crit) that are not supported.');
  const { key, jkt } = keyOf(head.jwk, head.alg);
  // Before the signature: whoever only has a copied token must not be able to choose a key that is slow to check.
  if (o.jkt && jkt !== o.jkt)
    throw new DpopError('The DPoP proof was signed with another key than the one this token is bound to.');
  if (!signed(head.alg, key, Buffer.from(`${h}.${p}`), Buffer.from(s, 'base64url')))
    throw new DpopError('The signature of the DPoP proof is wrong.');
  const { jti, htm, htu, iat, ath } = body;
  if (typeof jti !== 'string' || jti.length < 8 || jti.length > 200)
    throw new DpopError('The DPoP proof needs a random "jti" of 8 to 200 characters.');
  if (htm !== o.method) throw new DpopError(`The DPoP proof is for another method (htm): this is ${o.method}.`);
  const target = typeof htu === 'string' ? targetOf(htu) : null;
  const here = (o.path !== undefined && target ? [new URL(o.path, target).href] : o.urls).map(targetOf);
  if (!target || !here.includes(target))
    throw new DpopError(`The DPoP proof is for another address (htu): this is ${here[0]}.`);
  const now = (o.now ?? Date.now()) / 1000;
  if (typeof iat !== 'number' || !Number.isFinite(iat) || iat < now - PROOF_MAX_AGE_S || iat > now + PROOF_MAX_AHEAD_S)
    throw new DpopError(
      `The DPoP proof is too old or from the future (iat): make a new one for every request, and check this computer's clock. It is ${new Date(now * 1000).toISOString()}.`,
    );
  if (o.token !== undefined && ath !== hash(o.token))
    throw new DpopError('The DPoP proof is not for this token (ath).');
  return { jkt, jti, ...(typeof body.csr === 'string' ? { csr: body.csr } : {}) };
}
