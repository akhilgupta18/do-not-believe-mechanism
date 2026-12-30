import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { isInternalSource } from './ssrf.ts';

/**
 * Makes logs and reports safe to send to someone else (support bundles). Removes secrets, and replaces people's
 * addresses and public IP addresses by stand-ins. The same salt gives the same stand-in, so events can still be matched
 * within one bundle; without the salt a stand-in can't be checked against a guess.
 * Order matters: exact known secrets first, then shapes of secrets, then personal data.
 */
export interface ScrubOptions {
  salt: string;
  /** Values that must never appear: name → value. */ secrets?: Record<string, string | undefined>;
}

// Every rule starts only at the beginning of a word and has bounded repeats: logs contain text chosen by strangers, and
// one long line must not keep the tool busy for minutes.
const NAME = String.raw`(?:secret|password|passwd|token|api[_-]?key|authorization|cookie|private|credential|otp|code_verifier|encryption_?key)`;
/** "clientSecret": "…", also inside a quoted string, where the quotes are written \". */
// Built from the constant name list above; every repeat is bounded
const JSON_SECRET = new RegExp(String.raw`("[^"\\\n]{0,80}${NAME}[^"\\\n]{0,80}"\s*:\s*)"(?:[^"\\]|\\.)*"`, 'gi');
// Built from the constant name list above; every repeat is bounded
const NESTED_JSON_SECRET = new RegExp(
  String.raw`(\\+"[^"\\\n]{0,80}${NAME}[^"\\\n]{0,80}\\+"\s*:\s*)\\+"[^"\n]*"`,
  'gi',
);
/** name=value, name: value, password 'value'. A colon counts only with a space, or "token.ts:12" would lose its line number. */
const VALUE = String.raw`("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)`;
// Built from the constant name list above; every repeat is bounded
const ASSIGNED_SECRET = new RegExp(
  String.raw`(?<![\w.-])([\w.-]{0,60}${NAME}[\w.-]{0,60}(?:\s{0,3}=\s{0,3}|:\s{1,3}|\s{1,3}(?=['"])))${VALUE}`,
  'gi',
);
const HEADER = /(?<![\w-])((?:set-cookie|cookie|(?:proxy-)?authorization)\s{0,3}[:=]\s{0,3})[^\n"']+/gi;
const GONE = '[removed]';
/** Shorter values would blank out ordinary words, and can't be told apart from them. */
const MIN_SECRET = 6;

/** Not somebody's address: private ranges, and "listen on every address". */
const harmlessIp = (ip: string) => ip === '0.0.0.0' || ip === '::' || isInternalSource(ip);
/** Query strings and fragments carry sign-in codes and tokens. */
const withoutQuery = (word: string) => {
  const q = word.search(/[?#]/);
  const slash = word.indexOf('/');
  return slash >= 0 && q > slash && q < word.length - 1 ? `${word.slice(0, q)}?${GONE}` : word;
};
/** Random-looking: mixed case with digits, or long hex. Names, paths and our ids (usr_ + 32 hex) are not. */
const looksRandom = (s: string) => /^[0-9a-f]+$/i.test(s) || (/\d/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s));

export function createScrubber(o: ScrubOptions): (text: string) => string {
  const tag = (v: string) => createHash('sha256').update(`${o.salt}|${v.toLowerCase()}`).digest('hex').slice(0, 8);
  const known = Object.entries(o.secrets ?? {})
    .flatMap(([name, v]) =>
      v && v.length >= MIN_SECRET
        ? [...new Set([v, encodeURIComponent(v), JSON.stringify(v).slice(1, -1)])].map((x) => [x, name] as const)
        : [],
    )
    .sort((a, b) => b[0].length - a[0].length); // a secret that contains another one first
  return (text) => {
    let t = text;
    for (const [value, name] of known) t = t.replaceAll(value, `[${name}]`);
    return t
      .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g, '[key or certificate removed]')
      .replace(/AGE-SECRET-KEY-[A-Z0-9-]+/g, GONE)
      .replace(/\b(?:[A-Z2-7]{5}-){4}[A-Z2-7]{5}\b/g, GONE) // emergency account password
      .replace(/(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,30}:\/\/)[^\s/@"']{1,500}@/gi, `$1${GONE}@`) // user:password@host
      .replace(HEADER, `$1${GONE}`)
      .replace(/\b(Bearer|Basic)\s+[\w.~+/=-]{8,}/gi, `$1 ${GONE}`)
      .replace(NESTED_JSON_SECRET, `$1\\"${GONE}\\"`)
      .replace(JSON_SECRET, `$1"${GONE}"`)
      .replace(ASSIGNED_SECRET, `$1${GONE}`)
      .replace(/[^\s"'<>\\]+/g, withoutQuery)
      .replace(/\bdnb[a-z]*_[A-Za-z0-9_-]{20,}/g, GONE)
      .replace(/(sha256:)?(?<![\w+/=-])[\w+/=-]{40,}/g, (m, digest?: string) => (!digest && looksRandom(m) ? GONE : m))
      .replace(
        /(?<![\w.%+-])[\w.+-]{1,100}(?:@|%40)([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8})/gi,
        (m, domain: string) => (/^person-[0-9a-f]{8}@/.test(m) ? m : `person-${tag(m)}@${domain}`),
      )
      .replace(/(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)/g, (m) =>
        isIP(m) && !harmlessIp(m) ? `public-ip-${tag(m)}` : m,
      )
      .replace(/(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:.])/gi, (m) =>
        isIP(m) === 6 && !harmlessIp(m) ? `public-ip-${tag(m)}` : m,
      );
  };
}

/** Is this setting's value a secret? Used for `.env` files and the environment. */
export const isSecretSetting = (name: string) => /KEY|PASSWORD|SECRET|TOKEN|DATABASE_URL/.test(name);

/** The secrets in a `.env` file or environment, with the parts of a database URL that are secret on their own. */
export function secretsFrom(env: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, v] of Object.entries(env)) {
    if (!v || !isSecretSetting(name)) continue;
    if (name === 'DATABASE_URL') {
      try {
        const p = new URL(v).password;
        if (p) {
          out.DATABASE_URL = p;
          out.DATABASE_URL_password = decodeURIComponent(p);
        }
      } catch {
        out.DATABASE_URL = v;
      }
      continue;
    }
    for (const [i, part] of v
      .split(',')
      .map((x) => x.trim())
      .entries())
      out[i ? `${name}_${i + 1}` : name] = part;
  }
  return out;
}

/** `NAME=value   # comment` lines, as Docker Compose reads them. */
export function parseDotEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const eq = line.indexOf('=');
    const name = line
      .slice(0, Math.max(0, eq))
      .trim()
      .replace(/^export\s/, '')
      .trim();
    if (!/^[A-Za-z_]\w*$/.test(name)) continue;
    const raw = line.slice(eq + 1).trim();
    const quote = raw[0] === '"' || raw[0] === "'" ? raw[0] : undefined;
    const end = quote ? raw.indexOf(quote, 1) : raw.search(/(?:^|\s)#/); // a # inside a value is part of it
    out[name] = quote && end > 0 ? raw.slice(1, end) : raw.slice(0, !quote && end >= 0 ? end : undefined).trim();
  }
  return out;
}
