import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

/**
 * Minimal software WebAuthn authenticator for tests: produces real "none"-attestation
 * registration responses and ES256 assertions that @simplewebauthn/server verifies.
 */

// ---- tiny CBOR encoder (ints, byte strings, text, arrays, maps) ---------------------------------
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n, 1);
  return b;
}
type Cbor = number | string | Buffer | Cbor[] | Map<Cbor, Cbor>;
export function cbor(v: Cbor): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)]);
  return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

const b64u = (b: Buffer) => b.toString('base64url');
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();

export class SoftAuthenticator {
  private creds = new Map<string, { key: KeyObject; userHandle: string; counter: number; rpId: string }>();
  private origin: string;
  private opts: { userVerified?: boolean; frozenCounter?: boolean };
  constructor(origin: string, opts: { userVerified?: boolean; frozenCounter?: boolean } = {}) {
    this.origin = origin;
    this.opts = opts;
  }

  private flags(extra: number) {
    return 0x01 | (this.opts.userVerified === false ? 0 : 0x04) | extra;
  }

  /** navigator.credentials.create() equivalent: takes the JSON options from the server. */
  create(options: { challenge: string; rp: { id: string }; user: { id: string } }) {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const credId = randomBytes(32);
    const cose = cbor(
      new Map<Cbor, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(jwk.x, 'base64url')],
        [-3, Buffer.from(jwk.y, 'base64url')],
      ]),
    );
    const len = Buffer.alloc(2);
    len.writeUInt16BE(credId.length);
    const authData = Buffer.concat([
      sha256(options.rp.id),
      Buffer.from([this.flags(0x40)]),
      Buffer.alloc(4),
      Buffer.alloc(16),
      len,
      credId,
      cose,
    ]);
    const clientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: options.challenge,
        origin: this.origin,
        crossOrigin: false,
      }),
    );
    this.creds.set(b64u(credId), { key: privateKey, userHandle: options.user.id, counter: 0, rpId: options.rp.id });
    return {
      id: b64u(credId),
      rawId: b64u(credId),
      type: 'public-key' as const,
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64u(clientData),
        attestationObject: b64u(
          cbor(
            new Map<Cbor, Cbor>([
              ['fmt', 'none'],
              ['attStmt', new Map()],
              ['authData', authData],
            ]),
          ),
        ),
        transports: ['internal'],
      },
    };
  }

  /** navigator.credentials.get() equivalent (discoverable credential: picks the first one). */
  get(options: { challenge: string; rpId: string }, credentialId?: string) {
    const id = credentialId ?? [...this.creds.keys()][0];
    const c = id ? this.creds.get(id) : undefined;
    if (!c) throw new Error('no credential');
    if (!this.opts.frozenCounter) c.counter += 1;
    const cnt = Buffer.alloc(4);
    cnt.writeUInt32BE(c.counter);
    const authData = Buffer.concat([sha256(options.rpId), Buffer.from([this.flags(0)]), cnt]);
    const clientData = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin: this.origin, crossOrigin: false }),
    );
    const signature = sign('sha256', Buffer.concat([authData, sha256(clientData)]), c.key); // DER, as WebAuthn requires
    return {
      id: id!,
      rawId: id!,
      type: 'public-key' as const,
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64u(clientData),
        authenticatorData: b64u(authData),
        signature: b64u(signature),
        userHandle: c.userHandle,
      },
    };
  }
}
