import type { JsonWebKey } from 'node:crypto';
import { AppError } from '../lib/errors.ts';
import { safeFetchJson } from '../lib/ssrf.ts';
import { claim, verifySignature } from './oidc.ts';

/**
 * Who a job or program is, said by the platform it runs on: GitHub Actions, GitLab and Kubernetes sign a token for it that
 * lives for minutes. An administrator says whose tokens to trust, and for which job; nothing secret is stored anywhere.
 */
export interface Trust {
  issuer: string;
  subject?: string;
  claims: Record<string, string>;
  /** The issuer's public keys, if DNB can't fetch them (a cluster of your own). */ keys?: JsonWebKey[];
}

/** One of these must be named: issuers like GitHub sign tokens for the whole world. */
export const OWN_CLAIMS = ['repository', 'repository_id', 'project_path', 'project_id'];
/** What lives longer is a stored secret again. */
export const MAX_LIFETIME_S = 24 * 3600;
const KEPT_MS = 10 * 60_000;
const AGAIN_MS = 60_000;

/** With words for the log of the job: what is wrong, not what would be right. */
export class NotTrusted extends Error {}

const kept = new Map<string, { at: number; keys?: JsonWebKey[]; problem?: string }>();
const fetching = new Map<string, Promise<void>>();
async function fetchKeys(issuer: string, allowPrivate: boolean): Promise<void> {
  const had = kept.get(issuer)?.keys;
  try {
    const d = (await safeFetchJson(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`, allowPrivate)) as {
      issuer?: unknown;
      jwks_uri?: unknown;
    };
    if (d.issuer !== issuer) throw new Error('it says it is another issuer');
    const { keys } = (await safeFetchJson(String(d.jwks_uri), allowPrivate)) as { keys?: unknown };
    if (!Array.isArray(keys)) throw new Error('it shows no keys');
    kept.set(issuer, { at: Date.now(), keys: keys as JsonWebKey[] });
  } catch (e) {
    kept.set(issuer, { at: Date.now(), keys: had, problem: (e as Error).message });
  } // the old ones do until it answers again
}
/** Fetched at most once a minute for each issuer, whatever is sent here; jobs that start together wait for the same answer. */
async function keysOf(issuer: string, allowPrivate: boolean, again: boolean): Promise<JsonWebKey[]> {
  const had = kept.get(issuer);
  const age = had ? Date.now() - had.at : Infinity;
  if (!had || age > KEPT_MS || (age > AGAIN_MS && (again || had.problem))) {
    if (kept.size > 1000) kept.clear();
    let now = fetching.get(issuer);
    if (!now) {
      now = fetchKeys(issuer, allowPrivate).finally(() => fetching.delete(issuer));
      fetching.set(issuer, now);
    }
    await now;
  }
  const { keys, problem } = kept.get(issuer) ?? {};
  if (!keys) throw new NotTrusted(`the keys of the issuer could not be fetched: ${problem ?? 'try again'}`);
  return keys;
}
export const forgetKeys = () => kept.clear();

/** The claims of a token that this rule trusts; otherwise NotTrusted. */
export async function trustedClaims(
  trust: Trust,
  token: string,
  o: { audiences: string[]; allowPrivate: boolean; now?: number },
): Promise<Record<string, unknown>> {
  const check = (keys: JsonWebKey[]) => {
    try {
      return verifySignature(token, keys);
    } catch (e) {
      if (e instanceof AppError) return e;
      throw new NotTrusted("the token can't be read");
    }
  };
  let r = check(trust.keys ?? (await keysOf(trust.issuer, o.allowPrivate, false)));
  // Issuers change their keys: look once more before saying no.
  if (r instanceof AppError && !trust.keys) r = check(await keysOf(trust.issuer, o.allowPrivate, true));
  if (r instanceof AppError) throw new NotTrusted('the signature of the token is not from this issuer');
  const c = r;
  const now = (o.now ?? Date.now()) / 1000;
  if (c.iss !== trust.issuer) throw new NotTrusted('the token is from another issuer');
  const aud = [c.aud].flat();
  if (!aud.length || !aud.every((a) => typeof a === 'string' && o.audiences.includes(a.replace(/\/$/, ''))))
    throw new NotTrusted(`the token was made for someone else (audience): ask for one for ${o.audiences[0]}`);
  if (typeof c.exp !== 'number' || typeof c.iat !== 'number') throw new NotTrusted('the token has no time (iat, exp)');
  if (c.exp < now - 60) throw new NotTrusted('the token has expired');
  if (c.iat > now + 60 || (typeof c.nbf === 'number' && c.nbf > now + 60))
    throw new NotTrusted('the token is not valid yet');
  if (c.exp - c.iat > MAX_LIFETIME_S)
    throw new NotTrusted('the token lives longer than a day: only short ones are trusted');
  if (trust.subject !== undefined && c.sub !== trust.subject)
    throw new NotTrusted('the token is for another job or program (sub)');
  for (const [k, v] of Object.entries(trust.claims)) {
    const got = claim(c, k);
    if (!['string', 'number', 'boolean'].includes(typeof got) || String(got) !== v)
      throw new NotTrusted(`the token is for another job or program (${k})`);
  }
  return c;
}
