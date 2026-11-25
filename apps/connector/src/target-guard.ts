import { BlockList, isIP, type LookupFunction } from 'node:net';
import { lookup as dnsLookup } from 'node:dns';
import { lookup } from 'node:dns/promises';

/**
 * Defence in depth on the connector host: even if the control plane were compromised (or an app
 * record mis-set), the connector refuses to dial cloud-metadata and other non-routable targets:
 * link-local (169.254/16 incl. 169.254.169.254, fe80::/10), "this network" 0/8, multicast/reserved,
 * and the AWS IPv6 metadata address. Set DNB_ALLOW_LINK_LOCAL=true to opt out (rare appliance setups).
 * Private RFC 1918 and loopback targets are the connector's purpose and stay allowed.
 */
const DENY = new BlockList();
DENY.addSubnet('169.254.0.0', 16, 'ipv4'); DENY.addSubnet('0.0.0.0', 8, 'ipv4'); DENY.addSubnet('224.0.0.0', 3, 'ipv4');
DENY.addSubnet('fe80::', 10, 'ipv6'); DENY.addSubnet('ff00::', 8, 'ipv6'); DENY.addAddress('fd00:ec2::254', 'ipv6'); DENY.addAddress('::', 'ipv6');

const allowAll = () => process.env.DNB_ALLOW_LINK_LOCAL === 'true';
const METADATA_NAMES = /^(metadata|metadata\.google\.internal|metadata\.azure\.internal|instance-data(\.ec2\.internal)?)\.?$/i;

export function forbiddenAddress(ip: string): boolean {
  if (allowAll()) return false;
  const v = isIP(ip);
  if (v === 4) return DENY.check(ip, 'ipv4');
  if (v === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
    return mapped ? DENY.check(mapped[1]!, 'ipv4') : DENY.check(ip, 'ipv6');
  }
  return true;
}

/** Resolve and check every address; returns a reason string when the target must not be dialled. */
export async function targetDenied(host: string): Promise<string | null> {
  if (allowAll()) return null;
  const bare = host.replace(/^\[|\]$/g, '');
  if (METADATA_NAMES.test(bare)) return 'cloud metadata endpoints are never reachable through a connector';
  const addrs = isIP(bare) ? [bare] : (await lookup(bare, { all: true }).catch(() => [])).map((a) => a.address);
  if (addrs.some(forbiddenAddress)) return 'target resolves to a link-local/metadata or reserved address';
  return null;
}

/** net.connect lookup hook: re-checks the address actually dialled (defeats DNS rebinding). */
export const guardedLookup: LookupFunction = (hostname, options, cb) => {
  dnsLookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return (cb as (e: Error) => void)(err);
    const list = addrs as unknown as { address: string; family: number }[];
    const bad = list.find((a) => forbiddenAddress(a.address));
    if (bad) return (cb as (e: Error) => void)(Object.assign(new Error(`refusing to connect to ${bad.address} (link-local/metadata)`), { code: 'EDNBFORBIDDEN' }));
    if ((options as { all?: boolean }).all) return (cb as (e: null, a: unknown) => void)(null, list);
    (cb as (e: null, a: string, f: number) => void)(null, list[0]!.address, list[0]!.family);
  });
};
