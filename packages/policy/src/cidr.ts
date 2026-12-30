/** Dependency-free IPv4/IPv6 CIDR matching (this package also runs in the browser). */
function v4(ip: string): bigint | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m || m.slice(1).some((x) => x.length > 1 && x.startsWith('0'))) return null; // 010 is 8 to some programs
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return BigInt(((o[0]! << 24) >>> 0) + (o[1]! << 16) + (o[2]! << 8) + o[3]!);
}
function v6(ip: string): bigint | null {
  let s = ip.toLowerCase().replace(/^\[|\]$/g, '');
  const tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (tail) {
    const n = v4(tail[1]!);
    if (n === null) return null;
    s = s.slice(0, -tail[1]!.length) + ((n >> 16n) & 0xffffn).toString(16) + ':' + (n & 0xffffn).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  const groups = [...head, ...Array(Math.max(fill, 0)).fill('0'), ...rest];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(Number.parseInt(g, 16)), 0n);
}
function parse(ip: string): { n: bigint; bits: number } | null {
  if (ip.length > 47) return null; // longest valid form: [xxxx:…:255.255.255.255]; also bounds the regexes on header-derived input
  const a = v4(ip);
  if (a !== null) return { n: a, bits: 32 };
  const b = v6(ip);
  if (b === null) return null;
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) compares as IPv4.
  if (b >> 32n === 0xffffn) return { n: b & 0xffffffffn, bits: 32 };
  return { n: b, bits: 128 };
}
export function isValidCidr(cidr: string): boolean {
  return range(cidr) !== null;
}
/** The first address and how many bits count. Anything half-written is no range: `10.0.0.0/` must not come to mean everybody. */
function range(cidr: string): { n: bigint; bits: number; len: number } | null {
  const [ip, len, more] = cidr.split('/');
  const p = parse(ip ?? '');
  if (!p || more !== undefined) return null;
  if (len === undefined) return { ...p, len: p.bits };
  return /^\d{1,3}$/.test(len) && Number(len) <= p.bits ? { ...p, len: Number(len) } : null;
}
export function ipInCidr(ip: string, cidr: string): boolean {
  const a = parse(ip);
  const b = range(cidr);
  if (!a || !b || a.bits !== b.bits) return false;
  const shift = BigInt(b.bits - b.len);
  return a.n >> shift === b.n >> shift;
}
