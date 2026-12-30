/** The cookies of an app: kept under names of ours in the browser, and given back to the app under its own. */
import { PLATFORM_COOKIE_RE } from '../../app.ts';

/**
 * Cookies an app sets with HttpOnly travel as `__Host-h.<name>` on HTTPS (also `__Secure-` ones: those can be set for a whole domain). Browsers never let another origin set a
 * `__Host-` cookie, so JavaScript on a sibling app can't plant a `Domain=<apps domain>` cookie of the same name (session
 * fixation); pages can't read HttpOnly cookies, so the app doesn't notice. The broker gives the app the original name.
 */
export const HELD_COOKIE = '__Host-h';

/** A `__Host-` cookie always has the path `/`: the path the app asked for travels in the name (`__Host-h~<path>.<name>`). */
const heldName = (name: string, path: string) =>
  `${HELD_COOKIE}${path === '/' ? '' : `~${Buffer.from(path).toString('base64url')}`}.${name}`;

function readHeld(n: string): { name: string; path: string } | undefined {
  const m = /^__Host-h(?:~([\w-]+))?\.(.+)$/.exec(n);
  return m ? { name: m[2]!, path: m[1] ? Buffer.from(m[1], 'base64url').toString() : '/' } : undefined;
}

const pathOf = (target: string) => target.split('?')[0]!;

/** The path a cookie is for, as browsers work it out (RFC 6265, 5.1.4 and 5.2.4). */
function cookiePath(attrs: string[], target: string): string {
  const said = attrs
    .map((a) => /^\s*path\s*=(.*)$/i.exec(a)?.[1]!.trim())
    .filter((x) => x !== undefined)
    .at(-1);
  if (said?.startsWith('/')) return said;
  const p = pathOf(target);
  return p.startsWith('/') ? p.slice(0, p.lastIndexOf('/')) || '/' : '/';
}

const pathMatches = (cookie: string, request: string) =>
  request === cookie || (request.startsWith(cookie) && (cookie.endsWith('/') || request[cookie.length] === '/'));

const isHttpOnly = (attrs: string[]) => attrs.some((a) => a.trim().toLowerCase() === 'httponly');

export function holdCookie(setCookie: string, secure: boolean, target = '/'): string {
  if (!secure) return setCookie;
  const [pair = '', ...attrs] = setCookie.split(';');
  const i = pair.indexOf('=');
  const name = pair.slice(0, i).trim();
  if (i <= 0 || /^__Host-/i.test(name) || !isHttpOnly(attrs)) return setCookie;
  const kept = attrs.filter((a) => !['path', 'secure', 'domain'].includes(a.split('=')[0]!.trim().toLowerCase()));
  return [`${heldName(name, cookiePath(attrs, target))}=${pair.slice(i + 1)}`, ...kept, ' Path=/', ' Secure'].join(';');
}

/**
 * An app that clears or replaces its HttpOnly cookie without saying HttpOnly (Express `res.clearCookie`) means the same cookie.
 * The browser has it under the held name, so that one is cleared too; else signing out of the app would not sign out.
 */
export function releaseHeld(setCookies: string[], cookieHeader: string, target = '/'): string[] {
  const nameOf = (c: string) => c.split(';')[0]!.split('=')[0]!.trim();
  const sent = new Set(cookieHeader.split(';').map(nameOf));
  const again = new Set(setCookies.map(nameOf));
  const same = setCookies
    .filter((c) => !readHeld(nameOf(c)))
    .map((c) => heldName(nameOf(c), cookiePath(c.split(';').slice(1), target)));
  return [...new Set(same)]
    .filter((n) => sent.has(n) && !again.has(n))
    .map((n) => `${n}=; Path=/; Secure; HttpOnly; Max-Age=0`);
}

/** Names as an app may read them: PHP makes `laravel_session` of `laravel.session`. */
const asRead = (name: string) => name.replace(/[.[ ]/g, '_');

/** Names of HttpOnly cookies remembered per app. Some apps make up a new name for every sign-in. */
export const MAX_HELD_NAMES = 200;

/**
 * What an answer teaches about an app's cookies. A name that it set with HttpOnly is remembered with the app (`sid`), so that a
 * planted one is dropped also in a browser where the app has not set its own yet. A name that it sets openly as well (`-sid`)
 * can't be told apart. Undefined: nothing new.
 */
export function learnCookies(known: string[], setCookies: string[]): string[] | undefined {
  const now = new Set(known);
  for (const c of setCookies) {
    const [pair = '', ...attrs] = c.split(';');
    const i = pair.indexOf('=');
    const name = asRead(pair.slice(0, i).trim());
    if (i <= 0 || name.length > 200 || /^__Host-/i.test(name) || now.has(`-${name}`)) continue;
    const clears =
      !pair.slice(i + 1).trim() ||
      attrs.some(
        (a) =>
          /^\s*max-age\s*=\s*(0|-\d+)\s*$/i.test(a) ||
          (/^\s*expires\s*=/i.test(a) && Date.parse(a.slice(a.indexOf('=') + 1)) < Date.now()),
      );
    if (isHttpOnly(attrs)) {
      if (now.size < MAX_HELD_NAMES) now.add(name);
    } else if (!clears && now.delete(name)) now.add(`-${name}`);
  }
  return now.size === known.length && known.every((n) => now.has(n)) ? undefined : [...now];
}

/**
 * The Cookie header for the app: platform cookies removed, held cookies under their own name (where their path fits, longest
 * first), planted copies dropped. `known`: names this app sets with HttpOnly (learnCookies); only given on HTTPS.
 */
export function cookiesForApp(cookieHeader: string, target = '/', known: string[] = []): string {
  const pairs = cookieHeader
    .split(';')
    .map((c) => c.trim())
    .filter((c) => c && !PLATFORM_COOKIE_RE.test(c));
  const nameOf = (p: string) => p.slice(0, Math.max(0, p.indexOf('=')) || p.length);
  const held = pairs.flatMap((p) => {
    const h = readHeld(nameOf(p));
    return h ? [{ ...h, value: p.slice(nameOf(p).length) }] : [];
  });
  const own = new Set([...held.map((h) => asRead(h.name)), ...known]);
  // ASP.NET finds a cookie whatever its capitals: another spelling is a planted copy as well, unless the app sets that one itself.
  const folded = new Set([...own].map((n) => n.toLowerCase()));
  const planted = (name: string) => own.has(name) || (folded.has(name.toLowerCase()) && !own.has(`-${name}`));
  const request = pathOf(target);
  return [
    ...held
      .filter((h) => pathMatches(h.path, request))
      .sort((a, b) => b.path.length - a.path.length)
      .map((h) => h.name + h.value),
    ...pairs.filter((p) => !readHeld(nameOf(p)) && !planted(asRead(nameOf(p).trim()))),
  ].join('; ');
}
