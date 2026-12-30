import type { Db } from '../db/index.ts';
import { newToken, sha256 } from '../lib/crypto.ts';

/**
 * Browsers in which a person has completed a sign-in before (an HttpOnly cookie, stored hashed).
 *
 * Anyone can type wrong passwords, and a swarm can do it for every employee at once. So the lock that follows applies to
 * unknown browsers; a known one has its own count and goes first in the queue for password checks. The cookie opens
 * nothing: password and authenticator are still needed, and its own wrong guesses lock it like any other.
 */
export const BROWSER_DAYS = 180;
const MAX_PER_USER = 10;

export async function knownBrowser(
  db: Db,
  token: string | undefined,
  userId: string,
): Promise<{ hash: string; locked: boolean } | undefined> {
  if (!token) return undefined;
  const r = await db.one<{ locked: boolean }>(
    `SELECT COALESCE(locked_until > now(), false) AS locked FROM sign_in_browsers WHERE token_hash = $1 AND user_id = $2 AND expires_at > now()`,
    [sha256(token), userId],
  );
  return r && { hash: sha256(token), locked: r.locked };
}

/** One statement, like the account's own count: concurrent guesses are all counted. */
export async function browserFailed(db: Db, hash: string, userId: string, max: number, minutes: number): Promise<void> {
  await db.query(
    `UPDATE sign_in_browsers SET failed_logins = CASE WHEN locked_until <= now() THEN 1 ELSE failed_logins + 1 END,
      locked_until = CASE WHEN (CASE WHEN locked_until <= now() THEN 1 ELSE failed_logins + 1 END) >= $3::int
                          THEN COALESCE(CASE WHEN locked_until > now() THEN locked_until END, now() + make_interval(mins => $4::int)) ELSE NULL END
    WHERE token_hash = $1 AND user_id = $2`,
    [hash, userId, max, minutes],
  );
}

/** After a completed sign-in. Returns the cookie value (the same one if this browser has one: several people may share it). */
export async function rememberBrowser(
  db: Db,
  token: string | undefined,
  u: { tenantId: string; userId: string },
): Promise<string> {
  const value = token && /^dnbb_[\w-]{43}$/.test(token) ? token : newToken('dnbb');
  await db.query(
    `INSERT INTO sign_in_browsers (token_hash, user_id, tenant_id, expires_at) VALUES ($1,$2,$3, now() + make_interval(days => $4))
                  ON CONFLICT (token_hash, user_id) DO UPDATE SET failed_logins = 0, locked_until = NULL, last_used_at = now(), expires_at = EXCLUDED.expires_at`,
    [sha256(value), u.userId, u.tenantId, BROWSER_DAYS],
  );
  await db.query(
    `DELETE FROM sign_in_browsers WHERE user_id = $1 AND token_hash NOT IN (SELECT token_hash FROM sign_in_browsers WHERE user_id = $1 ORDER BY last_used_at DESC LIMIT ${MAX_PER_USER})`,
    [u.userId],
  );
  return value;
}

/** "Sign out everywhere" and MFA reset: a lost laptop is a stranger again. */
export const forgetBrowsers = (db: Pick<Db, 'query'>, userId: string, except?: string) =>
  db.query(`DELETE FROM sign_in_browsers WHERE user_id = $1 AND token_hash IS DISTINCT FROM $2`, [
    userId,
    except ? sha256(except) : null,
  ]);
