import { ALWAYS, type Held } from './cluster.ts';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import type { AuditInput } from '../lib/audit.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { endAppSessions } from '../routes/directory.ts';
import { writeBindings } from '../routes/policies.ts';
import { layout, sendEmail } from './email.ts';
import { forgetBrowsers } from './signInBrowsers.ts';

/**
 * Guests: people of other companies who need a few apps for a while.
 *
 *  - Somebody here, the sponsor, vouches for them: before the sponsor confirms, there is no invitation and no sign-in. When the
 *    sponsor leaves, their guests' access ends.
 *  - The account ends on a day (to the second for apps, see evaluate()); the sponsor can extend it.
 *  - They sign in with a passkey, or with their own company's identity provider if it was added as one for guests. Never a password.
 *  - Policies for "everyone" or for roles don't give them anything; only ones that name them or a group they were put in.
 *  - Restricted unless an administrator says otherwise: an isolated session (look only, no downloads), without a registered device.
 */
export const GUEST_INVITE_DAYS = 7;
const REMIND_DAYS = 7;
type Who = Pick<AuditInput, 'tenantId' | 'actor' | 'sourceIp' | 'requestId'>;
export interface GuestRow {
  id: string;
  tenant_id: string;
  email: string;
  display_name: string;
  status: string;
  guest_company: string | null;
  guest_sponsor_id: string;
  guest_confirmed_at: Date | null;
  guest_expires_at: Date;
  guest_restricted: boolean;
}

export const loadGuest = async (db: Pick<Db, 'one'>, tenantId: string, id: string): Promise<GuestRow> => {
  const g = await db.one<GuestRow>(
    `SELECT * FROM users WHERE tenant_id = $1 AND id = $2 AND guest AND deleted_at IS NULL`,
    [tenantId, id],
  );
  if (!g) throw notFound('Guest');
  return g;
};

/** The apps a guest was invited to: one policy of their own, which ends when they do. */
export async function setGuestApps(
  t: Db,
  g: Pick<GuestRow, 'id' | 'email' | 'guest_restricted'> & { tenant_id: string; until: Date },
  apps: string[],
  by: string,
): Promise<{ id: string; name: string }[]> {
  const ids = [...new Set(apps)];
  const found = await t.query<{ id: string; name: string; sensitivity: string; app_type: string; mcp: boolean }>(
    `SELECT id, name, sensitivity, app_type, mcp FROM applications WHERE tenant_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL AND status <> 'decommissioned' ORDER BY name`,
    [g.tenant_id, ids],
  );
  if (found.length !== ids.length)
    throw new AppError('VALIDATION_FAILED', 'One of these applications does not exist.', {
      fields: [{ path: 'applications', message: 'Unknown application' }],
    });
  const closed = found.filter(
    (a) =>
      a.mcp ||
      (g.guest_restricted && (a.app_type !== 'web' || a.sensitivity === 'high' || a.sensitivity === 'critical')),
  );
  if (closed.length)
    throw new AppError(
      'VALIDATION_FAILED',
      `Restricted guests can't open ${closed.map((a) => a.name).join(', ')}: only web apps of low or medium sensitivity.`,
      { fields: [{ path: 'applications', message: 'Web apps of low or medium sensitivity only' }] },
    );
  const old = await t.one<{ id: string }>(
    `SELECT id FROM policies WHERE tenant_id = $1 AND deleted_at IS NULL AND created_by = $2`,
    [g.tenant_id, `guest:${g.id}`],
  );
  if (!found.length) {
    if (old) {
      await t.query(`UPDATE policies SET deleted_at = now() WHERE id = $1`, [old.id]);
      await t.query(`DELETE FROM policy_bindings WHERE policy_id = $1`, [old.id]);
    }
    return found;
  }
  const id = old?.id ?? newId('pol');
  if (old)
    await t.query(`UPDATE policies SET expires_at = $2, version = version + 1, updated_at = now() WHERE id = $1`, [
      id,
      g.until,
    ]);
  else
    await t.query(
      `INSERT INTO policies (id, tenant_id, name, description, effect, priority, subjects, conditions, created_by, expires_at) VALUES ($1,$2,$3,$4,'allow',100,$5,'{"minAuthStrength":"mfa"}',$6,$7)`,
      [
        id,
        g.tenant_id,
        `Guest: ${g.email}`.slice(0, 120),
        `Made with the invitation by ${by}. Change it under Guests; it ends with the guest's access.`,
        JSON.stringify({ users: [g.id] }),
        `guest:${g.id}`,
        g.until,
      ],
    );
  await writeBindings(t, g.tenant_id, id, { applications: found.map((a) => a.id) });
  return found;
}

/** A fresh one-time link. Nothing else of the account changes. */
export async function guestLink(
  d: Pick<AppDeps, 'db' | 'config' | 'keys' | 'metrics'>,
  g: Pick<GuestRow, 'id' | 'email'> & { tenant_id: string },
  by: string,
): Promise<{ inviteUrl: string; emailed: boolean }> {
  const token = newToken('inv');
  await d.db.query(
    `UPDATE users SET invite_token_hash = $2, invite_expires_at = now() + make_interval(days => ${GUEST_INVITE_DAYS}), updated_at = now() WHERE id = $1`,
    [g.id, sha256(token)],
  );
  const inviteUrl = `${d.config.webOrigin}/guest#token=${token}`;
  const org = (await d.db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [g.tenant_id]))?.name ?? '';
  let emailed = false;
  try {
    const r = await sendEmail(d, g.tenant_id, 'invite', {
      to: [g.email],
      subject: `You're invited to ${org} as a guest`,
      ...layout({
        title: `You're invited to ${org} as a guest`,
        intro: [
          `${by} vouched for you. With the link below you can open the apps of ${org} that were shared with you.`,
          `It is for ${g.email} and works for ${GUEST_INVITE_DAYS} days.`,
        ],
        button: { label: 'Accept the invitation', url: inviteUrl },
        footer: [
          'If you did not expect this invitation, ignore this email. Do not forward it: the link gives access to your account.',
        ],
      }),
    });
    emailed = !!r?.ok;
  } catch {
    /* the link is in the answer */
  }
  return { inviteUrl, emailed };
}

/** Access ends now: sign-ins, apps, and a link that is still out there. */
export async function endGuest(
  d: Pick<AppDeps, 'db' | 'audit'>,
  who: Who,
  g: Pick<GuestRow, 'id' | 'email' | 'guest_company'> & { tenant_id: string },
  reason: string,
  by: string,
): Promise<boolean> {
  return d.db.tx(async (t) => {
    if (
      !(await t.one(
        `UPDATE users SET status = 'disabled', disabled_by = 'guest', invite_token_hash = NULL, guest_expires_at = LEAST(guest_expires_at, now()), updated_at = now() WHERE id = $1 AND status <> 'disabled' AND deleted_at IS NULL RETURNING id`,
        [g.id],
      ))
    )
      return false;
    await t.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [g.id]);
    await endAppSessions(t, g.id, by, 'guest access ended');
    await forgetBrowsers(t, g.id);
    await d.audit.record(
      {
        ...who,
        action: 'guest.ended',
        result: 'success',
        target: { type: 'user', id: g.id, label: g.email },
        reason,
        details: { company: g.guest_company },
      },
      t,
    );
    return true;
  });
}

/** New end, counted from now. Someone whose access had ended can sign in again with what they have. */
/** The end is `days` from now. `keepLater`: a sponsor extends, and what an administrator gave for longer stays. */
export async function extendGuest(t: Db, g: GuestRow, days: number, keepLater = false): Promise<Date> {
  const r = (await t.one<{ until: Date }>(
    `UPDATE users SET guest_expires_at = GREATEST(now() + make_interval(days => $2), CASE WHEN $3::boolean THEN guest_expires_at END), guest_reminded_at = NULL, updated_at = now(), disabled_by = CASE WHEN disabled_by = 'guest' THEN NULL ELSE disabled_by END,
      status = CASE WHEN status = 'disabled' AND disabled_by = 'guest' THEN CASE WHEN external_id IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = users.id) THEN 'active' ELSE 'invited' END ELSE status END WHERE id = $1 RETURNING guest_expires_at AS until`,
    [g.id, days, keepLater],
  ))!;
  await t.query(
    `UPDATE policies SET expires_at = $3, updated_at = now() WHERE tenant_id = $1 AND created_by = $2 AND deleted_at IS NULL`,
    [g.tenant_id, `guest:${g.id}`, r.until],
  );
  return new Date(r.until);
}

/** Ends what is over, also when the sponsor has left; reminds sponsors a week before. */
export async function guestSweep(
  d: Pick<AppDeps, 'db' | 'audit' | 'config' | 'keys' | 'metrics'>,
  held: Held = ALWAYS,
): Promise<number> {
  const over = await d.db.query<GuestRow & { left: boolean }>(
    `SELECT g.*, (s.status <> 'active' OR s.deleted_at IS NOT NULL) AS left FROM users g JOIN users s ON s.id = g.guest_sponsor_id WHERE g.guest AND g.deleted_at IS NULL AND g.status <> 'disabled' AND (g.guest_expires_at <= now() OR s.status <> 'active' OR s.deleted_at IS NOT NULL) LIMIT 500`,
  );
  let n = 0;
  for (const g of over)
    try {
      if (!held()) break;
      if (
        await endGuest(
          d,
          { tenantId: g.tenant_id, actor: { type: 'system', label: 'guests' } },
          g,
          g.left
            ? 'The person who vouched for this guest no longer has an active account.'
            : "The guest's time is over.",
          'guests',
        )
      )
        n++;
    } catch (e) {
      console.error('guest could not be ended', g.id, e);
    }
  if (!held()) return n;
  // Claimed by this statement, so told once, whoever sends it.
  const soon = await d.db.query<
    GuestRow & { sponsor: string }
  >(`UPDATE users g SET guest_reminded_at = now() FROM users s WHERE s.id = g.guest_sponsor_id AND g.guest AND g.deleted_at IS NULL AND g.status = 'active' AND g.guest_reminded_at IS NULL
    AND g.guest_expires_at < now() + interval '${REMIND_DAYS} days' AND g.created_at < now() - interval '1 day' RETURNING g.*, s.email AS sponsor`);
  for (const g of soon)
    await tellSponsor(
      d,
      g.tenant_id,
      g.sponsor,
      'Does your guest still need access?',
      `The access of ${g.email} ends on ${new Date(g.guest_expires_at).toISOString().slice(0, 10)} (UTC). Extend it if they still need it; otherwise do nothing.`,
    );
  return n;
}

export async function tellSponsor(
  d: Pick<AppDeps, 'db' | 'config' | 'keys' | 'metrics'>,
  tenantId: string,
  to: string,
  title: string,
  text: string,
): Promise<void> {
  try {
    await sendEmail(d, tenantId, 'account', {
      to: [to],
      subject: title,
      ...layout({
        title,
        intro: [text],
        button: { label: 'Open the portal', url: `${d.config.webOrigin}/portal` },
        footer: ['You get this because you vouch for a guest in Do Not Believe.'],
      }),
    });
  } catch {
    /* the portal shows it */
  }
}
