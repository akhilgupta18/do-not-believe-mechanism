import { BlockList, isIP, type LookupFunction } from 'node:net';
import { lookup as dnsLookup } from 'node:dns';
import { lookup } from 'node:dns/promises';

/**
 * Defence in depth on the connector host: even if the control plane were compromised (or an app
 * record mis-set), the connector refuses to dial cloud-metadata and other non-routable targets:
 * link-local (169.254/16 incl. 169.254.169.254, fe80::/10), "this network" 0/8, multicast/reserved, the AWS
 * IPv6 metadata address, Google Cloud's, Oracle Cloud's and Scaleway's, Alibaba Cloud's metadata service (100.100.100.200) and Azure's WireServer
 * (168.63.129.16). IPv4 addresses inside IPv6 (mapped ::ffff:a.b.c.d, NAT64 64:ff9b::/96, written dotted or in
 * hex) are checked as the IPv4 address they reach. Set DNB_ALLOW_LINK_LOCAL=true to opt out (rare appliance setups).
 * Private RFC 1918 and loopback targets are the connector's purpose and stay allowed.
 */
const DENY = new BlockList();
/* eslint-disable sonarjs/no-hardcoded-ip -- the link-local, metadata and multicast addresses a connector must never reach */
DENY.addSubnet('169.254.0.0', 16, 'ipv4'); DENY.addSubnet('0.0.0.0', 8, 'ipv4'); DENY.addSubnet('224.0.0.0', 3, 'ipv4');
DENY.addAddress('100.100.100.200', 'ipv4'); DENY.addAddress('168.63.129.16', 'ipv4');
DENY.addSubnet('fe80::', 10, 'ipv6'); DENY.addSubnet('ff00::', 8, 'ipv6'); DENY.addAddress('fd00:ec2::254', 'ipv6'); DENY.addAddress('fd20:ce::254', 'ipv6'); DENY.addAddress('fd00:c1::a9fe:a9fe', 'ipv6'); DENY.addAddress('fd00:42::42', 'ipv6'); DENY.addAddress('::', 'ipv6');
/* eslint-enable sonarjs/no-hardcoded-ip */

const allowAll = () => process.env.DNB_ALLOW_LINK_LOCAL === 'true';
/**
 * Loopback (this host's own services) is reached only when the target is written as loopback: 127.x, ::1 or localhost,
 * which only security admins may publish. Any other name that resolves there (nip.io, a 127.0.1.1 hosts entry) was
 * possibly chosen by an app owner to reach the connector host: refused. DNB_ALLOW_LOOPBACK_NAMES=true allows it.
 */
const LOOPBACK_NAMES = /^(localhost|localhost\.localdomain|ip6-localhost|ip6-loopback|[\w.-]+\.localhost)\.?$/i;
const isLoopback = (ip: string) => { const v4 = isIP(ip) === 4 ? ip : embeddedIPv4(ip); return v4 ? v4.startsWith('127.') : ip.replace(/^\[|\]$/g, '') === '::1'; };
/** A name that is not a loopback name but resolves to loopback. */
export const loopbackByName = (hostname: string, addresses: string[]) =>
  process.env.DNB_ALLOW_LOOPBACK_NAMES !== 'true' && !isIP(hostname.replace(/^\[|\]$/g, '')) && !LOOPBACK_NAMES.test(hostname) && addresses.some(isLoopback);
const METADATA_NAMES = /^(metadata|metadata\.google\.internal|metadata\.azure\.internal|instance-data(\.ec2\.internal)?)\.?$/i;

export function forbiddenAddress(ip: string): boolean {
  if (allowAll()) return false;
  const v = isIP(ip);
  if (v === 4) return DENY.check(ip, 'ipv4');
  if (v === 6) {
    const v4 = embeddedIPv4(ip);
    return v4 ? DENY.check(v4, 'ipv4') : DENY.check(ip, 'ipv6');
  }
  return true;
}

/** The IPv4 address an IPv6 address carries: IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96) or NAT64 (64:ff9b::/96). */
export function embeddedIPv4(ip: string): string | null {
  let s = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]!;
  // A trailing dotted IPv4 part (::ffff:1.2.3.4): rewrite it as two hex groups (no regex: no backtracking).
  const last = s.slice(s.lastIndexOf(':') + 1);
  if (last.includes('.')) {
    const p = last.split('.').map((x) => (/^\d{1,3}$/.test(x) ? Number(x) : Number.NaN));
    if (p.length !== 4 || p.some((x) => !(x >= 0 && x <= 255))) return null;
    s = s.slice(0, s.length - last.length) + `${((p[0]! << 8) | p[1]!).toString(16)}:${((p[2]! << 8) | p[3]!).toString(16)}`;
  }
  const [head, tail] = s.includes('::') ? s.split('::') as [string, string] : [s, null];
  const a = head ? head.split(':') : []; const b = tail === null ? [] : tail ? tail.split(':') : [];
  const groups = tail === null ? a : [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  if (groups.length !== 8) return null;
  const g = groups.map((x) => Number.parseInt(x || '0', 16));
  const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  const compat = g.slice(0, 6).every((x) => x === 0) && (g[6]! !== 0 || g[7]! > 1);
  const nat64 = g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0);
  // More ways to write an IPv4 address that some networks route: local NAT64 (64:ff9b:1::/48, usually with the address last),
  // stateless translation (::ffff:0:a.b.c.d) and 6to4 (2002:a.b.c.d::).
  const localNat64 = g[0] === 0x64 && g[1] === 0xff9b && g[2] === 1;
  const translated = g.slice(0, 4).every((x) => x === 0) && g[4] === 0xffff && g[5] === 0;
  if (g[0] === 0x2002) return `${g[1]! >> 8}.${g[1]! & 255}.${g[2]! >> 8}.${g[2]! & 255}`;
  if (!mapped && !compat && !nat64 && !localNat64 && !translated) return null;
  return `${g[6]! >> 8}.${g[6]! & 255}.${g[7]! >> 8}.${g[7]! & 255}`;
}

/** Resolve and check every address; returns a reason string when the target must not be dialled. */
export async function targetDenied(host: string): Promise<string | null> {
  if (allowAll()) return null;
  const bare = host.replace(/^\[|\]$/g, '');
  if (METADATA_NAMES.test(bare)) return 'cloud metadata endpoints are never reachable through a connector';
  const addrs = isIP(bare) ? [bare] : (await lookup(bare, { all: true }).catch(() => [])).map((a) => a.address);
  if (addrs.some(forbiddenAddress)) return 'target resolves to a link-local/metadata or reserved address';
  if (loopbackByName(bare, addrs)) return 'the name resolves to this host itself (loopback); publish it as 127.0.0.1 or localhost if that is meant';
  return null;
}

/** net.connect lookup hook: re-checks the address actually dialled (defeats DNS rebinding). */
export const guardedLookup: LookupFunction = (hostname, options, cb) => {
  dnsLookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return (cb as (e: Error) => void)(err);
    const list = addrs as unknown as { address: string; family: number }[];
    const bad = list.find((a) => forbiddenAddress(a.address));
    if (bad) return (cb as (e: Error) => void)(Object.assign(new Error(`refusing to connect to ${bad.address} (link-local/metadata)`), { code: 'EDNBFORBIDDEN' }));
    if (loopbackByName(hostname, list.map((a) => a.address))) return (cb as (e: Error) => void)(Object.assign(new Error(`refusing to connect: ${hostname} resolves to this host itself (loopback)`), { code: 'EDNBFORBIDDEN' }));
    if ((options as { all?: boolean }).all) return (cb as (e: null, a: unknown) => void)(null, list);
    (cb as (e: null, a: string, f: number) => void)(null, list[0]!.address, list[0]!.family);
  });
};
