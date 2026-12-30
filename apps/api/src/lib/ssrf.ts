import { lookup as dnsLookup } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import { AppError } from './errors.ts';

/**
 * SSRF guard for every outbound request the control plane makes on behalf of an admin
 * (OIDC discovery, JWKS, token endpoint). Internal applications are NEVER fetched by the
 * control plane — only by connectors — so this guard can be strict.
 *
 * Two layers: (1) validate the URL and its resolved addresses up front for a friendly error;
 * (2) pin the check into the socket connect via a custom DNS lookup, so DNS rebinding between
 * the check and the request cannot reach a private address.
 */
const BLOCKED = new BlockList();
/* eslint-disable sonarjs/no-hardcoded-ip -- the private and reserved ranges that SSRF protection blocks: they must be written out */
for (const [net, bits] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
  ['192.88.99.0', 24], // the last: the old 6to4 relay anycast
] as const)
  BLOCKED.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['::', 128],
  ['::1', 128],
  ['fc00::', 7],
  ['fe80::', 10],
  ['ff00::', 8],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['2001:db8::', 32],
  ['100::', 64],
  ['fec0::', 10],
  ['2001::', 32],
  ['2002::', 16], // site-local; Teredo and 6to4 embed an IPv4 address
  ['::ffff:0:0:0', 96], // IPv4-translated (RFC 2765): ::ffff:0:127.0.0.1 is loopback too
] as const)
  BLOCKED.addSubnet(net, bits, 'ipv6');

/** Normalise IPv4-mapped / IPv4-compatible IPv6 (::ffff:a9fe:a9fe, ::ffff:1.2.3.4, ::1.2.3.4) to IPv4. */
export function embeddedIPv4(ip: string): string | null {
  const v = ip.toLowerCase().replace(/^\[|\]$/g, '');
  let m = /^(?:0{0,4}:){0,5}(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v.replace(/^::/, '0::'));
  if (m && (v.startsWith('::') || v.includes('ffff:'))) return m[1]!;
  m = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v);
  if (m) {
    const hi = Number.parseInt(m[1]!, 16),
      lo = Number.parseInt(m[2]!, 16);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return null;
}

export function isPrivateAddress(ip: string): boolean {
  const bare = ip.replace(/^\[|\]$/g, '');
  if (!isIP(bare)) return true; // not an IP at all: refuse
  const v4 = isIP(bare) === 4 ? bare : embeddedIPv4(bare);
  if (v4) return BLOCKED.check(v4, 'ipv4');
  return BLOCKED.check(bare, 'ipv6');
}

/**
 * Narrow INBOUND allowlist (who may scrape /metrics without a token): loopback, RFC 1918, CGNAT
 * (k8s pod ranges) and IPv6 ULA. Unlike isPrivateAddress, reserved/documentation ranges do NOT count.
 */
const INTERNAL = new BlockList();
INTERNAL.addSubnet('127.0.0.0', 8, 'ipv4');
INTERNAL.addSubnet('10.0.0.0', 8, 'ipv4');
INTERNAL.addSubnet('172.16.0.0', 12, 'ipv4');
INTERNAL.addSubnet('192.168.0.0', 16, 'ipv4');
INTERNAL.addSubnet('100.64.0.0', 10, 'ipv4');
INTERNAL.addAddress('::1', 'ipv6');
INTERNAL.addSubnet('fc00::', 7, 'ipv6');
/* eslint-enable sonarjs/no-hardcoded-ip */
export function isInternalSource(ip: string): boolean {
  const bare = ip.replace(/^\[|\]$/g, '');
  const v4 = isIP(bare) === 4 ? bare : embeddedIPv4(bare);
  if (v4) return INTERNAL.check(v4, 'ipv4');
  return isIP(bare) === 6 && INTERNAL.check(bare, 'ipv6');
}

/**
 * Who a per-address limit counts. One IPv6 customer has at least a /64 (2^64 addresses) and could use a new address for
 * every request, so the whole /64 counts as one; IPv4 addresses written as IPv6 count as the IPv4 address.
 */
export function rateKey(ip: string): string {
  const bare = ip.replace(/^\[|\]$/g, '').split('%')[0]!;
  if (isIP(bare) !== 6) return bare;
  const v4 = embeddedIPv4(bare);
  if (v4) return v4;
  const [head = '', tail] = bare.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups =
    tail === undefined
      ? left
      : [...left, ...Array<string>(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return `${groups
    .slice(0, 4)
    .map((g) => Number.parseInt(g, 16).toString(16))
    .join(':')}::/64`;
}

export async function assertSafeOutboundUrl(raw: string, allowPrivate: boolean): Promise<URL> {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new AppError('VALIDATION_FAILED', 'Enter a valid URL, e.g. https://login.example.com');
  }
  if (u.username || u.password) throw new AppError('VALIDATION_FAILED', 'URLs must not contain credentials.');
  if (u.protocol !== 'https:' && !(allowPrivate && u.protocol === 'http:'))
    throw new AppError('VALIDATION_FAILED', 'URLs must use https://');
  if (allowPrivate) return u;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [host] : (await lookup(host, { all: true }).catch(() => [])).map((a) => a.address);
  if (addrs.length === 0) throw new AppError('VALIDATION_FAILED', `Could not resolve ${host}. Check the URL.`);
  if (addrs.some(isPrivateAddress))
    throw new AppError(
      'VALIDATION_FAILED',
      'Outbound URLs (identity providers, SIEM destinations, webhooks) must resolve to public addresses.',
    );
  return u;
}

/** Undici dispatcher whose DNS lookup refuses private addresses at connect time (anti-rebinding). */
const pinnedAgent = new Agent({
  connect: {
    lookup: (
      hostname: string,
      options: { all?: boolean },
      cb: (err: Error | null, address?: unknown, family?: number) => void,
    ) => {
      dnsLookup(hostname, { all: true }, (err, addrs) => {
        if (err) return cb(err);
        const bad = addrs.find((a) => isPrivateAddress(a.address));
        if (bad || addrs.length === 0)
          return cb(
            Object.assign(new Error(`refusing to connect to non-public address for ${hostname}`), { code: 'ESSRF' }),
          );
        if (options?.all) return cb(null, addrs);
        cb(null, addrs[0]!.address, addrs[0]!.family);
      });
    },
  } as never,
});

/** Read at most `max` bytes of a response body, aborting the transfer beyond that (null = too large). */
async function readCapped(res: Awaited<ReturnType<typeof undiciFetch>>, max: number): Promise<string | null> {
  if (!res.body) return '';
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of res.body as AsyncIterable<Uint8Array>) {
    n += c.length;
    if (n > max) {
      await res.body.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function safeFetchJson(
  url: string,
  allowPrivate: boolean,
  init: { method?: string; headers?: Record<string, string>; body?: string | URLSearchParams } = {},
): Promise<any> {
  const u = await assertSafeOutboundUrl(url, allowPrivate);
  let res: Awaited<ReturnType<typeof undiciFetch>>;
  try {
    res = await undiciFetch(u, {
      ...init,
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      dispatcher: allowPrivate ? undefined : pinnedAgent,
    });
  } catch (e) {
    throw new AppError(
      'UPSTREAM_ERROR',
      `Could not reach the identity provider (${(e as Error & { cause?: Error }).cause?.message ?? (e as Error).message}).`,
    );
  }
  const text = await readCapped(res, 512 * 1024);
  if (text === null) throw new AppError('UPSTREAM_ERROR', 'Response from identity provider was too large.');
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    throw new AppError('UPSTREAM_ERROR', `Identity provider returned non-JSON (HTTP ${res.status}).`);
  }
  if (!res.ok)
    throw new AppError('UPSTREAM_ERROR', `Identity provider returned HTTP ${res.status}.`, {
      body: typeof json === 'object' ? { error: json.error, error_description: json.error_description } : undefined,
    });
  return json;
}

/** JSON from a service DNB asks regularly, with the same SSRF protections. `json` is undefined if the answer wasn't any; never throws for a status. */
export async function safeGetJson(
  url: string,
  allowPrivate: boolean,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  max = 32 * 1024 * 1024,
  timeoutMs = 30_000,
): Promise<{ status: number; json?: unknown }> {
  const u = await assertSafeOutboundUrl(url, allowPrivate);
  const res = await undiciFetch(u, {
    ...init,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
    dispatcher: allowPrivate ? undefined : pinnedAgent,
  });
  const body = await readCapped(res, max);
  if (body === null) throw new Error('the answer is too large');
  try {
    return { status: res.status, json: JSON.parse(body) };
  } catch {
    return { status: res.status };
  }
}

/** POST to an admin-configured external endpoint (SIEM etc.) with the same SSRF protections. */
export async function safePost(
  url: string,
  allowPrivate: boolean,
  body: string,
  headers: Record<string, string>,
  timeoutMs = 10_000,
): Promise<{ status: number; text: string }> {
  const u = await assertSafeOutboundUrl(url, allowPrivate);
  const res = await undiciFetch(u, {
    method: 'POST',
    body,
    headers,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
    dispatcher: allowPrivate ? undefined : pinnedAgent,
  });
  const text = ((await readCapped(res, 64 * 1024)) ?? '').slice(0, 2000);
  return { status: res.status, text };
}
