import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { AppError } from './errors.ts';

/**
 * SSRF guard for every outbound request the control plane makes on behalf of an admin
 * (OIDC discovery, JWKS, token endpoint). Internal applications are NEVER fetched by the
 * control plane — only by connectors — so this guard can be strict.
 */
function isPrivate(ip: string): boolean {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number) as [number, number];
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80') || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') || v.startsWith('::ffff:192.168.');
}

export async function assertSafeOutboundUrl(raw: string, allowPrivate: boolean): Promise<URL> {
  let u: URL;
  try { u = new URL(raw); } catch { throw new AppError('VALIDATION_FAILED', 'Enter a valid URL, e.g. https://login.example.com'); }
  if (u.username || u.password) throw new AppError('VALIDATION_FAILED', 'URLs must not contain credentials.');
  if (u.protocol !== 'https:' && !(allowPrivate && u.protocol === 'http:')) throw new AppError('VALIDATION_FAILED', 'Identity provider URLs must use https://');
  if (allowPrivate) return u;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [host] : (await lookup(host, { all: true }).catch(() => [])).map((a) => a.address);
  if (addrs.length === 0) throw new AppError('VALIDATION_FAILED', `Could not resolve ${host}. Check the issuer URL.`);
  if (addrs.some(isPrivate)) throw new AppError('VALIDATION_FAILED', 'Identity provider URLs must resolve to public addresses.');
  return u;
}

export async function safeFetchJson(url: string, allowPrivate: boolean, init: RequestInit = {}): Promise<any> {
  const u = await assertSafeOutboundUrl(url, allowPrivate);
  const res = await fetch(u, { ...init, redirect: 'error', signal: AbortSignal.timeout(8000) });
  const text = await res.text();
  if (text.length > 512 * 1024) throw new AppError('UPSTREAM_ERROR', 'Response from identity provider was too large.');
  let json: any;
  try { json = JSON.parse(text); } catch { throw new AppError('UPSTREAM_ERROR', `Identity provider returned non-JSON (HTTP ${res.status}).`); }
  if (!res.ok) throw new AppError('UPSTREAM_ERROR', `Identity provider returned HTTP ${res.status}.`, { body: typeof json === 'object' ? { error: json.error, error_description: json.error_description } : undefined });
  return json;
}
