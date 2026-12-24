import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt) as (pw: string, salt: Buffer, len: number, opts: object) => Promise<Buffer>;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

/** Random identifier with a type prefix, e.g. usr_3f9a... (128 bits). */
export const newId = (prefix: string) => `${prefix}_${randomBytes(16).toString('hex')}`;
/** Opaque bearer token (256 bits), URL safe. */
export const newToken = (prefix = 'dnb') => `${prefix}_${randomBytes(32).toString('base64url')}`;
export const sha256 = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');

// ---- dnb connect: a code only the client that asked for it can redeem (as PKCE, RFC 7636) --------------------
/** The hash of the client's secret: base64url SHA-256, 43 characters. */
export const CONNECT_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
/** The client's secret, as it sends it with the code: base64url, 43 to 128 characters. */
export const CONNECT_VERIFIER = /^[A-Za-z0-9_-]{43,128}$/;
export const connectChallenge = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');
/** Ten letters and digits to type, in two groups (`K7QMD-2XWFA`); no 0/1/8/9 to confuse with O/I/B/G. */
export const connectCode = () => base32Encode(randomBytes(7)).slice(0, 10).replace(/^(.{5})/, '$1-');
/** As typed: case and separators don't matter. */
export const normalizeConnectCode = (code: string) => code.toUpperCase().replace(/[^A-Z2-7]/g, '');

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a), bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export async function hashPassword(pw: string): Promise<string> {
  const salt = randomBytes(16);
  const dk = await scryptAsync(pw, salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${dk.toString('base64')}`;
}

export async function verifyPassword(pw: string, stored: string | null | undefined): Promise<boolean> {
  if (!stored) {
    // Burn comparable CPU so missing users are not distinguishable by timing.
    await scryptAsync(pw, randomBytes(16), 64, SCRYPT);
    return false;
  }
  const [alg, N, r, p, salt, hash] = stored.split('$');
  if (alg !== 'scrypt' || !salt || !hash) return false;
  const dk = await scryptAsync(pw, Buffer.from(salt, 'base64'), 64, { N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem });
  // An imported, truncated or edited hash of another length is a wrong password, not a crash (timingSafeEqual throws).
  const expected = Buffer.from(hash, 'base64');
  return expected.length === dk.length && timingSafeEqual(dk, expected);
}

// ---- TOTP (RFC 6238) for the local identity provider -------------------------------------------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) { value = (value << 8) | byte; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(s: string): Buffer {
  let bits = 0, value = 0; const out: number[] = [];
  // eslint-disable-next-line sonarjs/super-linear-regex -- applied to a TOTP secret the server generated itself, not to user input
  for (const ch of s.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(ch); if (i < 0) continue;
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
export const newTotpSecret = () => base32Encode(randomBytes(20));
export function totp(secret: string, at = Date.now(), step = 30): string {
  const counter = Math.floor(at / 1000 / step);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const off = h[h.length - 1]! & 0xf;
  const code = ((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0');
  return code;
}
/** Returns the matched 30s time step (for replay protection), or null. Accepts ±1 step of drift. */
export function verifyTotp(secret: string, code: string, at = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  for (const w of [-1, 0, 1]) {
    const t = at + w * 30_000;
    if (safeEqual(totp(secret, t), code)) return Math.floor(t / 30_000);
  }
  return null;
}
