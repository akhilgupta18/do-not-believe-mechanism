/** Minimal DER encoder: only what certificate requests need. */
const len = (n: number) => {
  if (n < 0x80) return Buffer.from([n]);
  const b: number[] = [];
  for (let x = n; x; x >>= 8) b.unshift(x & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
};
const tlv = (tag: number, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
export const seq = (...p: Buffer[]) => tlv(0x30, ...p);
export const set = (...p: Buffer[]) => tlv(0x31, ...p);
export const ctx0 = (...p: Buffer[]) => tlv(0xa0, ...p);
export const int = (n: number) => {
  const b: number[] = [];
  for (let x = n; x; x = Math.floor(x / 256)) b.unshift(x & 0xff);
  if (!b.length || b[0]! & 0x80) b.unshift(0);
  return tlv(0x02, Buffer.from(b));
};
/** A positive number of any length, as in a signature. */
export const uint = (b: Buffer) => {
  let at = 0;
  while (at < b.length - 1 && !b[at]) at++;
  const n = b.subarray(at);
  return tlv(0x02, n[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), n]) : n);
};
export const oid = (s: string) => {
  const [a, b, ...rest] = s.split('.').map(Number);
  const out = [a! * 40 + b!];
  for (const n of rest) {
    const bytes = [n & 0x7f];
    for (let x = n >> 7; x; x >>= 7) bytes.unshift((x & 0x7f) | 0x80);
    out.push(...bytes);
  }
  return tlv(0x06, Buffer.from(out));
};
export const utf8 = (s: string) => tlv(0x0c, Buffer.from(s, 'utf8'));
/** A bit string of whole bytes. */
export const bits = (b: Buffer) => tlv(0x03, Buffer.from([0]), b);
