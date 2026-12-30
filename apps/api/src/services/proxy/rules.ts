/** Small rules of the way to an app and back: addresses, headers, what a page may do, and the pages that say no. */
import type { FastifyRequest } from 'fastify';
import type { Decision } from '@dnb/policy';
import type { AppFacts } from '../context.ts';

/** Keep the path and parameter NAMES of a request target; drop query VALUES (tokens, personal data). */
export function redactQuery(target: string): string {
  const i = target.indexOf('?');
  if (i < 0) return target;
  // `?3f9a…` has no name: all of it is a value.
  const names = target
    .slice(i + 1)
    .split('&')
    .filter(Boolean)
    .map((kv) => (kv.includes('=') ? `${kv.split('=')[0]}=…` : '…'));
  return `${target.slice(0, i)}?${names.join('&')}`;
}

/** Types a page needs to work. Everything else (zip, PDF, Office, CSV, octet-stream, no type at all) is a file. */
export const PAGE_TYPES =
  /^(?:text\/(?:html|css|javascript|ecmascript|xml|plain|event-stream|vtt|x-component)|image\/(?:png|jpe?g|pjpeg|gif|webp|avif|apng|bmp|svg\+xml|x-icon|vnd\.microsoft\.icon)|(?:font|audio|video)\/[\w.+-]+|application\/(?:json|[\w.+-]*\+json|javascript|ecmascript|x-javascript|xml|[\w.+-]*\+xml|wasm|x-www-form-urlencoded|manifest\+json|font-woff2?|x-font-[\w-]+|vnd\.ms-fontobject|x-mpegurl|vnd\.apple\.mpegurl))$/;

export const validStatus = (s: number | undefined) => s !== undefined && s >= 100 && s <= 599;

/** A real handshake (the plugin marks it), not only a header that says so. */
export const isWebSocket = (req: FastifyRequest) =>
  (req as { ws?: unknown }).ws === true && String(req.headers.upgrade ?? '').toLowerCase() === 'websocket';

/** In isolated mode: is this response a file download, not part of a page? */
export function isolatedFile(h: Record<string, unknown>): boolean {
  if (/attachment/i.test(String(h['content-disposition'] ?? ''))) return true;
  const type = String(h['content-type'] ?? '')
    .split(';')[0]!
    .trim()
    .toLowerCase();
  // No type: browsers guess, and save what they don't know. Answers without a body (redirects, 304) have none either.
  if (!type) return Number(h['content-length'] ?? 0) > 0 || h['transfer-encoding'] !== undefined;
  return !PAGE_TYPES.test(type);
}

/**
 * Writes must come from the app's own pages. All apps share the apps domain, so a page of another app (or the console)
 * is "same-site": the browser sends this app's Lax cookie with its form posts and fetches (cross-site request forgery
 * between apps). Sec-Fetch-Site says where a request comes from; browsers without it send Origin. If neither says it (no
 * Origin, or "null"), the write is refused, unless DNB_STRICT_APP_ORIGIN=false (`strict`) lets such old browsers in.
 */
export function sameOriginWrite(
  h: Record<string, string | string[] | undefined>,
  self: string,
  strict: boolean,
): boolean {
  const site = String(h['sec-fetch-site'] ?? '').toLowerCase();
  if (site) return site === 'same-origin' || site === 'none';
  const origin = String(h.origin ?? '');
  if (!origin || origin === 'null') return !strict;
  return origin.toLowerCase() === self.toLowerCase();
}

export const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

export function denyPage(
  title: string,
  d: Pick<Decision, 'reasons' | 'remediation'>,
  requestId: string,
  portalOrigin = '',
  contact = '',
) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
.c{max-width:520px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;box-shadow:0 1px 3px #0001}h1{font-size:20px;margin:0 0 12px}
ul{padding-left:20px;line-height:1.6}a{color:#4f46e5}small{color:#64748b}@media(prefers-color-scheme:dark){body{background:#0b1120;color:#e2e8f0}.c{background:#111827;border-color:#1f2937}}</style></head>
<body><main class="c"><h1>${esc(title)}</h1><p><strong>Why:</strong></p><ul>${d.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
${d.remediation.length ? `<p><strong>What you can do:</strong></p><ul>${d.remediation.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
${contact ? `<p>Need help? Contact ${esc(contact)}.</p>` : ''}
<p><a href="${esc(portalOrigin)}/portal">Back to my apps</a></p><small>Request ID: ${esc(requestId)}</small></main></body></html>`;
}

/** Same-origin relative path only ("/x?y"), never "//host", "\\", control characters or schemes. */
export function safeRelativePath(p: string | undefined | null): string | null {
  if (!p || !p.startsWith('/') || /[\u0000-\u001f\u007f\s\\]/.test(p) || p.startsWith('//')) return null;
  try {
    // eslint-disable-next-line sonarjs/no-clear-text-protocols -- only a base for parsing a relative path; no request is made
    const u = new URL(p, 'http://x.invalid');
    if (u.host !== 'x.invalid') return null;
    const out = u.pathname + u.search + u.hash;
    // Normalisation can CREATE a protocol-relative path ("/.//evil.com" → "//evil.com"): re-check it.
    return out.startsWith('//') || out.startsWith('/\\') ? null : out;
  } catch {
    return null;
  }
}

export const asciiHeader = (s: string) => (/[^\x20-\x7e]/.test(s) ? encodeURIComponent(s) : s);

/** Redirects to the app's own internal address become relative (the app's public origin). */
export function rewriteLocation(loc: string, ap: Pick<AppFacts, 'internal_host' | 'internal_port'>): string {
  // Already relative ("login.html", "?page=2", "/x"): the browser resolves it against the page it requested.
  if (!/^([a-z][a-z0-9+.-]*:|[/\\]{2})/i.test(loc)) return loc;
  const norm = (h: string) =>
    h
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/\.$/, '');
  try {
    const u = new URL(
      loc,
      `http://${ap.internal_host.includes(':') ? `[${ap.internal_host}]` : ap.internal_host}:${ap.internal_port}`,
    );
    // Host names are case-insensitive and may carry a trailing dot; the port may be implicit or explicit.
    if (norm(u.hostname) === norm(ap.internal_host))
      return `${u.pathname.startsWith('//') ? '/.' : ''}${u.pathname}${u.search}${u.hash}`; // "//x" would be another host
  } catch {
    /* fallthrough */
  }
  return loc;
}

/** What to log (for IT) and what to show the user when the connector path to the app fails. */
export function upstreamFailure(code: string | undefined, requestId: string): { log: string; user: string } {
  if (code === 'EPROTO' || code === 'HPE_INVALID_CONSTANT' || code === 'HPE_CR_EXPECTED') {
    return {
      log: `the app does not speak the protocol it is registered with (${code}): check "Connection" (HTTPS or plain HTTP) in the app's settings`,
      user: `The application is not set up right (HTTPS or plain HTTP). Quote request ID ${requestId} to IT.`,
    };
  }
  if (code && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO|ERR_TLS|ALTNAME/.test(code)) {
    return {
      log: `upstream TLS certificate not trusted (${code}): if the app uses an internal CA, add it to the gateway with NODE_EXTRA_CA_CERTS, and check that the certificate names the app's internal host`,
      user: `The application's security certificate is not trusted by the access gateway. Quote request ID ${requestId} to IT.`,
    };
  }
  return {
    log: 'connector could not reach app',
    user: `The connector could not reach the application. Quote request ID ${requestId} to IT.`,
  };
}
