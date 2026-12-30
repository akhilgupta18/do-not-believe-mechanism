import { randomInt, timingSafeEqual } from 'node:crypto';
import type { Db } from '../db/index.ts';
import type { AppDeps } from '../app.ts';
import { sha256 } from '../lib/crypto.ts';
import { layout, sendEmail, type Message, type SendResult } from './email.ts';
import { getSettings } from './tenant.ts';

/**
 * Identity checks before anyone's sign-in factors are reset (helpdesk social engineering: "I lost my phone,
 * please reset my MFA"), and the cooling-off period after a reset.
 *
 *  - device:       the person approves in the portal, on a browser where they are still signed in with MFA.
 *  - email:        a 6-digit code goes to their work email; the caller reads it back to the helpdesk.
 *  - second_admin: the helpdesk writes how they checked (e.g. ID in person) and a DIFFERENT admin approves.
 *
 * Self-service recovery uses the same table: an email code, plus approval on a signed-in browser if the
 * person has one. A check is single-use, bound to the admin who started it, and expires.
 */
export type CheckPurpose = 'mfa_reset' | 'mfa_setup' | 'self_recovery' | 'password_reset';
export type CheckMethod = 'device' | 'email' | 'second_admin';
export interface CheckRow {
  id: string;
  tenant_id: string;
  user_id: string;
  requested_by: string | null;
  purpose: CheckPurpose;
  method: CheckMethod;
  status: 'pending' | 'verified' | 'denied' | 'used' | 'expired' | 'cancelled';
  code_hash: string | null;
  code_attempts: number;
  justification: string | null;
  decided_by: string | null;
  decided_at: Date | null;
  needs_device: boolean;
  device_ok: boolean;
  email_ok: boolean;
  session_id: string | null;
  created_at: Date;
  expires_at: Date;
  used_at: Date | null;
}

export const CHECK_MINUTES: Record<CheckMethod, number> = { device: 15, email: 15, second_admin: 120 };
export const CODE_ATTEMPTS = 5;
/**
 * Sessions that prove the person still holds a factor: signed in with MFA (or a passkey), and still usable, so
 * neither expired nor idle longer than the idle timeout (such a session is refused, so it could never approve).
 */
const MFA_SESSION = `user_id = $1 AND state = 'active' AND revoked_at IS NULL AND expires_at > now() AND auth_strength IN ('mfa', 'phishing_resistant') AND NOT mfa_vouched
  AND last_seen_at > now() - make_interval(mins => $3::int)`;

export async function mfaSessionCount(
  db: Db,
  userId: string,
  idleMinutes: number,
  exceptSessionId?: string,
): Promise<number> {
  const r = await db.one<{ n: number }>(
    `SELECT count(*)::int AS n FROM user_sessions WHERE ${MFA_SESSION} AND id IS DISTINCT FROM $2`,
    [userId, exceptSessionId ?? null, idleMinutes],
  );
  return r?.n ?? 0;
}

export const newCode = () => String(randomInt(0, 1_000_000)).padStart(6, '0');

/** Compare a code with the stored hash, counting attempts atomically; too many wrong ones end the check. */
export async function tryCode(db: Db, checkId: string, code: string): Promise<'ok' | 'wrong' | 'locked'> {
  const r = await db.one<{ code_hash: string | null; code_attempts: number }>(
    `UPDATE identity_checks SET code_attempts = code_attempts + 1 WHERE id = $1 AND status = 'pending' AND expires_at > now() AND code_attempts < $2 RETURNING code_hash, code_attempts`,
    [checkId, CODE_ATTEMPTS],
  );
  // No row: used up (the cap holds even for guesses sent in parallel), expired, or not pending.
  if (!r?.code_hash) {
    await db.query(
      `UPDATE identity_checks SET status = 'expired' WHERE id = $1 AND status = 'pending' AND code_attempts >= $2`,
      [checkId, CODE_ATTEMPTS],
    );
    return 'locked';
  }
  const a = Buffer.from(r.code_hash);
  const b = Buffer.from(sha256(code.trim()));
  if (a.length === b.length && timingSafeEqual(a, b)) return 'ok';
  if (r.code_attempts >= CODE_ATTEMPTS) {
    await db.query(`UPDATE identity_checks SET status = 'expired' WHERE id = $1 AND status = 'pending'`, [checkId]);
    return 'locked';
  }
  return 'wrong';
}

/** Mark checks past their time as expired (read paths call this, so lists and polls are always current). */
export const expireChecks = (db: Db, tenantId: string) =>
  db.query(
    `UPDATE identity_checks SET status = 'expired' WHERE tenant_id = $1 AND status IN ('pending', 'verified') AND expires_at <= now()`,
    [tenantId],
  );

/** Start (or extend) the cooling-off period; returns its end, or null when the organization turned it off. */
export async function startCooloff(db: Db, tenantId: string, userId: string): Promise<Date | null> {
  const hours = (await getSettings(db, tenantId)).recoveryCooloffHours;
  if (!hours || hours <= 0) return null;
  const r = await db.one<{ until: Date }>(
    `UPDATE users SET recovery_until = GREATEST(COALESCE(recovery_until, now()), now() + make_interval(hours => $2::int)) WHERE id = $1 RETURNING recovery_until AS until`,
    [userId, hours],
  );
  return r?.until ?? null;
}

export async function inCooloff(db: Db, userId: string): Promise<Date | null> {
  const r = await db.one<{ until: Date | null }>(
    `SELECT recovery_until AS until FROM users WHERE id = $1 AND recovery_until > now()`,
    [userId],
  );
  return r?.until ?? null;
}

/**
 * May this reset not start now, because another one was made recently? Until when. One reset of each kind goes together (a
 * stolen account needs a new password and a new second factor), each with its own identity check; a second one of the same kind waits.
 */
export async function resetWaits(
  db: Db,
  tenantId: string,
  userId: string,
  purpose: 'mfa_reset' | 'password_reset',
): Promise<Date | null> {
  const until = await inCooloff(db, userId);
  if (!until) return null;
  const hours = (await getSettings(db, tenantId)).recoveryCooloffHours + 24; // a password link may have been used a day after its check
  const done = new Set(
    (
      await db.query<{ purpose: string }>(
        `SELECT DISTINCT purpose FROM identity_checks WHERE user_id = $1 AND status = 'used' AND used_at > now() - make_interval(hours => $2::int)`,
        [userId, hours],
      )
    ).map((r) => r.purpose),
  );
  const mfa = done.has('mfa_reset') || done.has('self_recovery');
  const password = done.has('password_reset');
  return (purpose === 'mfa_reset' ? password && !mfa : mfa && !password) ? null : until;
}
const orgName = async (db: Db, tenantId: string) =>
  (await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [tenantId]))?.name ?? 'your organization';

export function codeMessage(o: {
  to: string;
  organization: string;
  code: string;
  minutes: number;
  selfService: boolean;
  requester?: string;
}): Message {
  const who = o.selfService
    ? 'You asked to recover your sign-in'
    : `${o.requester ?? 'Your IT help desk'} is checking that it's really you before resetting your sign-in`;
  return {
    to: [o.to],
    subject: `Your ${o.organization} verification code: ${o.code}`,
    ...layout({
      title: `Verification code: ${o.code}`,
      intro: [
        `${who} (${o.to}). The code works for ${o.minutes} minutes.`,
        o.selfService ? 'Enter it on the sign-in page.' : 'Read it out to the help desk only if YOU called them.',
      ],
      footer: [
        'If you did not ask for this, do not share the code with anyone, and tell your IT team: someone may be trying to take over your account.',
      ],
    }),
  };
}

export function resetNoticeMessage(o: {
  to: string;
  organization: string;
  what: string;
  by: string;
  until: Date | null;
  support: string;
}): Message {
  const until = o.until ? `${o.until.toISOString().slice(0, 16).replace('T', ' ')} UTC` : null;
  return {
    to: [o.to],
    subject: `Your ${o.organization} sign-in was reset`,
    ...layout({
      title: 'Your sign-in was reset',
      intro: [
        `${o.what} for ${o.to} (${o.by}).`,
        ...(until
          ? [
              `Until ${until}, apps marked high or critical stay closed to you. This protects you if someone else asked for the reset.`,
            ]
          : []),
      ],
      footer: [`If this wasn't you, contact ${o.support} right away: someone may be trying to take over your account.`],
    }),
  };
}

/**
 * Demo mode only: a "mailbox" for the seeded *@demo.dnb.local people, so the email check and self-service
 * recovery can be tried without a mail server (GET /api/dev/identity-code). Demo mode is refused in production.
 */
const DEMO_SUFFIX = '@demo.dnb.local';
const demoMailbox = new Map<string, { code: string; at: number }>();
export const usesDemoMailbox = (d: { config: { demoMode: boolean } }, email: string) =>
  d.config.demoMode && email.toLowerCase().endsWith(DEMO_SUFFIX);
export function demoCode(email: string, maxAgeMs = 20 * 60_000): string | null {
  const e = demoMailbox.get(email.toLowerCase());
  return e && Date.now() - e.at < maxAgeMs ? e.code : null;
}

/**
 * A new address proves nothing for a while: otherwise whoever can rename a person (a provisioning token, a hijacked provider)
 * renames them to their own mailbox, reads the code there, and resets the sign-in.
 */
export const NEW_EMAIL_DAYS = 7;
export const emailIsNew = async (db: Pick<Db, 'one'>, userId: string): Promise<boolean> =>
  !!(await db.one(`SELECT 1 FROM users WHERE id = $1 AND email_changed_at > now() - make_interval(days => $2::int)`, [
    userId,
    NEW_EMAIL_DAYS,
  ]));
/** Can a code reach this person: a mail server, or (demo mode) the demo mailbox. */
export async function codeDeliverable(
  d: Pick<AppDeps, 'config' | 'db'>,
  tenantId: string,
  email: string,
): Promise<boolean> {
  return (
    usesDemoMailbox(d, email) || !!(await d.db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [tenantId]))
  );
}

/** Email a code for a check; null = no mail server (the caller explains), otherwise the send result. */
export async function sendCode(
  d: Pick<AppDeps, 'config' | 'db' | 'keys' | 'metrics'>,
  tenantId: string,
  to: string,
  code: string,
  o: { selfService: boolean; requester?: string; minutes: number },
): Promise<SendResult | null> {
  const demo = usesDemoMailbox(d, to);
  if (demo) demoMailbox.set(to.toLowerCase(), { code, at: Date.now() });
  const r = await sendEmail(
    d,
    tenantId,
    'account',
    codeMessage({ to, organization: await orgName(d.db, tenantId), code, ...o }),
  );
  // Demo without a mail server: the demo mailbox is the delivery.
  return r ?? (demo ? { ok: true, rejected: [] } : null);
}

/** Tell the person their factors were reset (best effort: a missing mail server never blocks the reset). */
export async function sendResetNotice(
  d: Pick<AppDeps, 'config' | 'db' | 'keys' | 'metrics'>,
  tenantId: string,
  to: string,
  o: { what: string; by: string; until: Date | null },
) {
  const s = await getSettings(d.db, tenantId);
  return sendEmail(
    d,
    tenantId,
    'account',
    resetNoticeMessage({ to, organization: await orgName(d.db, tenantId), support: s.supportContact, ...o }),
  ).catch(() => null);
}

export function checkOut(c: CheckRow, names: Record<string, string> = {}) {
  return {
    id: c.id,
    userId: c.user_id,
    purpose: c.purpose,
    method: c.method,
    status: c.status,
    requestedBy: c.requested_by ? { id: c.requested_by, name: names[c.requested_by] ?? null } : null,
    decidedBy: c.decided_by ? { id: c.decided_by, name: names[c.decided_by] ?? null } : null,
    justification: c.justification,
    attemptsLeft: c.method === 'email' ? Math.max(0, CODE_ATTEMPTS - c.code_attempts) : undefined,
    createdAt: new Date(c.created_at).toISOString(),
    expiresAt: new Date(c.expires_at).toISOString(),
  };
}
