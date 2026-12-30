import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto';

/**
 * OpenSSH user certificates (PROTOCOL.certkeys in OpenSSH), Ed25519 only. Each app has its own certificate authority: a
 * server trusts the authority of the app it is published as, so nobody can turn the right to edit one app into a way
 * into the servers of another.
 */
const ALGO = 'ssh-ed25519';
export const CERT_ALGO = 'ssh-ed25519-cert-v01@openssh.com';
/** Only the sign-in itself has to happen in this time; a session that is open stays open. */
export const CERT_SECONDS = 300;
/** Clocks of servers may be a little behind. */
const CLOCK_SKEW_SECONDS = 60;
const USER_CERT = 1;

export function sshString(v: Buffer | string): Buffer {
  const b = typeof v === 'string' ? Buffer.from(v) : v;
  const n = Buffer.alloc(4);
  n.writeUInt32BE(b.length);
  return Buffer.concat([n, b]);
}
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const u64 = (n: bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n);
  return b;
};

const rawPublic = (k: KeyObject) => Buffer.from(createPublicKey(k).export({ format: 'jwk' }).x!, 'base64url');
const publicBlob = (k: KeyObject) => Buffer.concat([sshString(ALGO), sshString(rawPublic(k))]);

export const newSshKey = (): KeyObject => generateKeyPairSync('ed25519').privateKey;
export const keyToPem = (k: KeyObject) => String(k.export({ format: 'pem', type: 'pkcs8' }));
export const keyFromPem = (pem: string) => createPrivateKey(pem);

/** `ssh-ed25519 AAAA… comment`, as in authorized_keys and TrustedUserCAKeys. */
export const publicKeyLine = (k: KeyObject, comment: string) =>
  `${ALGO} ${publicBlob(k).toString('base64')} ${comment}`;
/** As `ssh-keygen -l` shows it. */
export const fingerprint = (blob: Buffer) =>
  `SHA256:${createHash('sha256').update(blob).digest('base64').replaceAll('=', '')}`;

/** The private key in OpenSSH's own format: ssh2 reads no other one for Ed25519. */
export function opensshPrivateKey(k: KeyObject): string {
  const pub = rawPublic(k);
  const seed = Buffer.from(k.export({ format: 'jwk' }).d!, 'base64url');
  const check = randomBytes(4);
  let secret = Buffer.concat([
    check,
    check,
    sshString(ALGO),
    sshString(pub),
    sshString(Buffer.concat([seed, pub])),
    sshString(''),
  ]);
  const pad = (8 - (secret.length % 8)) % 8;
  secret = Buffer.concat([secret, Buffer.from(Array.from({ length: pad }, (_, i) => i + 1))]);
  const all = Buffer.concat([
    Buffer.from('openssh-key-v1\0'),
    sshString('none'),
    sshString('none'),
    sshString(''),
    u32(1),
    sshString(publicBlob(k)),
    sshString(secret),
  ]);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${all
    .toString('base64')
    .replace(/(.{70})/g, '$1\n')
    .trimEnd()}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

/**
 * A certificate for one login on the servers that trust `ca`. It allows a terminal and nothing else: no port, agent or X11
 * forwarding, whatever the server's own settings say.
 */
export function signUserCertificate(
  ca: KeyObject,
  key: KeyObject,
  o: { keyId: string; login: string; now?: number },
): Buffer {
  const now = Math.floor((o.now ?? Date.now()) / 1000);
  const body = Buffer.concat([
    sshString(CERT_ALGO),
    sshString(randomBytes(32)),
    sshString(rawPublic(key)),
    u64(randomBytes(8).readBigUInt64BE()),
    u32(USER_CERT),
    sshString(o.keyId),
    sshString(sshString(o.login)),
    u64(BigInt(now - CLOCK_SKEW_SECONDS)),
    u64(BigInt(now + CERT_SECONDS)),
    sshString(''), // critical options
    sshString(Buffer.concat([sshString('permit-pty'), sshString('')])), // extensions
    sshString(''),
    sshString(publicBlob(ca)),
  ]);
  return Buffer.concat([body, sshString(signatureBlob(ca, body))]);
}
export const signatureBlob = (k: KeyObject, data: Buffer) =>
  Buffer.concat([sshString(ALGO), sshString(sign(null, data, k))]);
