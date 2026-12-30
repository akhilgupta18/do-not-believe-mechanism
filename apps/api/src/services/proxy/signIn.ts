/** How apps sign people in themselves, behind DNB: answers posted by a provider's site, and the Authorization header. */
import { hiddenBody, overridesMethod } from './body.ts';
import { esc } from './rules.ts';

export const MAX_SIGN_IN_PATHS = 5;

/**
 * An address where an app takes sign-in answers: path and query exactly as a browser sends them. They are compared as
 * written, so nothing a browser would rewrite (dot segments, characters it encodes) may be in it.
 */
export function signInPathOk(p: string): boolean {
  if (p.length > 300 || !/^\/(?!\/)[\w.~%!$&'()*+,;=:@/?-]*$/.test(p)) return false;
  const path = p.split('?')[0]!;
  if (/(^|\/)(\.|%2e){1,2}(\/|$)/i.test(path) || path.toLowerCase().startsWith('/__dnb')) return false;
  return !overridesMethod({}, p);
}

/** What providers send: SAML, WS-Federation and OpenID Connect. Receivers must ignore names they don't know, so others are left out. */
const FIELDS = new Set([
  ...['SAMLResponse', 'SAMLRequest', 'RelayState'],
  ...['wa', 'wresult', 'wctx', 'wct'],
  ...['code', 'state', 'id_token', 'access_token', 'token_type', 'expires_in', 'scope', 'iss', 'session_state'],
  ...['client_info', 'response', 'error', 'error_description', 'error_uri'],
]);

/** The fields of a posted sign-in answer, or null if it isn't one. */
export function signInAnswer(headers: Record<string, unknown>, body: Buffer): [string, string][] | null {
  if (hiddenBody(headers)) return null;
  const fields = [...new URLSearchParams(body.toString('utf8'))].filter(([k]) => FIELDS.has(k));
  const names = new Set(fields.map(([k]) => k));
  if (names.size !== fields.length) return null; // twice the same name: two readers could take different ones
  const has = (...n: string[]) => n.some((k) => names.has(k));
  const answer =
    has('SAMLResponse', 'SAMLRequest', 'wresult', 'response') ||
    (names.has('state') && has('code', 'id_token', 'access_token', 'error'));
  return answer ? fields : null;
}

export const isForm = (contentType: unknown) =>
  /^application\/x-www-form-urlencoded\s*(;|$)/i.test(String(contentType ?? '').trim());

/**
 * The browser sends no SameSite cookies with a post from another site: neither DNB's, which says who this is, nor the app's.
 * This page, at the app's own address, posts the same fields again. That request has the cookies and goes through every check.
 */
export function postAgainPage(path: string, fields: [string, string][], nonce: string): string {
  const inputs = fields.map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Signing in</title></head>
<body><form method="post" action="${esc(path)}">${inputs}<noscript><p>JavaScript is off.</p><button>Continue signing in</button></noscript></form>
<script nonce="${nonce}">document.forms[0].submit()</script></body></html>`;
}

/** Headers of that page. No `form-action`: browsers apply it to where the app redirects afterwards, too. */
export const postAgainHeaders = (nonce: string) => ({
  'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'self'`,
  'cache-control': 'no-store',
  // With no-referrer, browsers would say `Origin: null` on the second post, and the app might refuse it.
  'referrer-policy': 'same-origin',
});

/**
 * May the Authorization header of a person's browser go on to the app? It is between the two of them (Basic, a page's own
 * token), except for DNB's own tokens, which no app may see, and Windows sign-in: Negotiate and NTLM sign in a connection,
 * not a request, and connections to apps are shared by the requests of a person.
 */
export function passesToApp(authorization: string | undefined): boolean {
  if (!authorization) return false;
  const [scheme = '', value = ''] = authorization.trim().split(/\s+/, 2);
  return !/^(negotiate|ntlm|kerberos)$/i.test(scheme) && !/^dnb[a-z]*_/i.test(value);
}

/** Without the offers of Windows sign-in, a browser takes the next one (Basic) instead of trying what can't work. */
export const offersThatWork = (wwwAuthenticate: string): string =>
  wwwAuthenticate
    .split(/,(?=\s*[\w-]+(?:\s+[\w-]+\s*=|\s*(?:,|$)))/)
    .map((o) => o.trim())
    .filter((o) => o && !/^(negotiate|ntlm|kerberos)(\s|$)/i.test(o))
    .join(', ');
