import { randomBytes } from 'node:crypto';
import type { AppDeps } from '../app.ts';
import { systemDb, type Db } from '../db/index.ts';
import { newId } from '../lib/crypto.ts';
import { backupStatus } from './backups.ts';
import { installationTenantId } from './tenant.ts';
import { postToChat, type ChatKind, type ChatMessage } from './chat.ts';
import { layout, sendEmail, type EmailSettingsRow, type Message } from './email.ts';
import { asSystem } from '../db/scope.ts';

/**
 * Security alerts to administrators.
 *
 * A channel (email, Slack or Teams) follows the audit log with a cursor (like SIEM streaming), so alerts survive restarts and an
 * unreachable mail server or webhook, and every alert is backed by an audit event. The first alert is sent at once;
 * after that everything that happens during a pause arrives together in one message. Anyone can lock accounts by
 * typing wrong passwords, so the pause after lockouts alone is long; emergency events never wait for a pause.
 */
export const ALERT_CATEGORIES = [
  'emergency',
  'lockouts',
  'recovery',
  'connectors',
  'backups',
  'requests',
  'updates',
  'monitoring',
] as const;
export type AlertCategory = (typeof ALERT_CATEGORIES)[number];

export const ACTIONS: Record<AlertCategory, string[]> = {
  emergency: [
    'auth.break_glass',
    'break_glass.created',
    'break_glass.deleted',
    'break_glass.resealed',
    'app.emergency_mode_started',
    'app.emergency_mode_extended',
    'app.emergency_mode_ended',
    'app.emergency_mode_expired',
    'agent.swarm_detected',
    'agent.kill_switch_on',
    'agent.kill_switch_off',
    'device.known_bad_file',
    'device.old_certificate_used',
  ],
  lockouts: ['user.locked', 'agent.auto_suspended'],
  recovery: [
    'device.edr_alert',
    'agent.unusual',
    'auth.unusual_sign_in',
    'access.mass_download',
    'user.mfa_reset',
    'user.password_reset_link_issued',
    'user.recovered',
    'identity_check.denied',
    'device.reported_lost',
    'scim.user_deactivation_refused',
    'tenant.domain_record_missing',
    'tenant.domain_unverified',
  ],
  connectors: [
    'connector.heartbeat_failed',
    'connector.healthy',
    'connector.degraded',
    'connector.old_credential_used',
  ],
  backups: ['backup.failed', 'backup.overdue', 'backup.recovered'],
  requests: [
    'policy.requested',
    'access_request.created',
    'approval.requested',
    'access_review.started',
    'access_review.not_started',
    'session.waiting_for_watcher',
  ],
  updates: ['system.vulnerable_version'],
  // Whoever wants to work unseen starts here.
  monitoring: [
    'integration.sync_failing',
    'integration.deleted',
    'settings.protection_loosened',
    'audit.sink_paused',
    'audit.sink_deleted',
    'audit.sink_failing',
    'alerts.channel_deleted',
    'alerts.turned_off',
    'alerts.channel_changed',
    'alerts.settings_changed',
    'audit.sink_redirected',
    'email.settings_changed',
    'email.settings_removed',
  ],
};
/** Every action with its kind, for SQL: which of them a channel wants. */
const PAIRS = Object.entries(ACTIONS).flatMap(([k, actions]) => actions.map((x) => [x, k] as const));
const QUIET = PAIRS.filter(([, k]) => k !== 'lockouts');
// Further known-bad files on a computer whose signal is open are recorded, not alerted: one computer must not flood the list.
// Failed emergency sign-ins can be caused by anyone (the lockout is reported); a connector's first start is not a recovery.
const RELEVANT = `NOT (action = 'auth.break_glass' AND result <> 'success') AND NOT (action IN ('connector.healthy', 'connector.degraded') AND COALESCE(details->>'from', '') <> 'offline')
  AND NOT (action = 'device.known_bad_file' AND details->>'signalOpen' = 'true') AND NOT (action IN ('auth.unusual_sign_in', 'device.edr_alert') AND details->>'severity' = 'low')`;
export const RELEVANT_FOR_TESTS = RELEVANT;
export const MAX_LISTED = 20;
export const PAUSE_SECONDS = 120;
export const LOCKOUT_PAUSE_SECONDS = 900;

interface EventRow {
  seq: string;
  occurred_at: Date;
  action: string;
  actor_label: string | null;
  target_label: string | null;
  source_ip: string | null;
  reason: string | null;
}
export interface ChannelRow {
  id: string;
  tenant_id: string;
  kind: 'email' | ChatKind;
  name: string;
  webhook_url_enc: string | null;
  categories: AlertCategory[];
  to_admins: boolean;
  extra_recipients: string[];
  cursor_seq: string;
  failures: number;
  enabled: boolean;
}

/** One alert in plain words. Every value comes from the audit event. */
export function describe(e: EventRow): { title: string; detail: string } {
  const what = e.target_label ?? 'unknown';
  const by = e.actor_label ? ` by ${e.actor_label}` : '';
  const from = e.source_ip ? ` from ${e.source_ip}` : '';
  const why = e.reason ? ` ${e.reason}` : '';
  const at = `${new Date(e.occurred_at).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  const T: Record<string, [string, string]> = {
    'auth.break_glass': [
      'Emergency account used',
      `Emergency account ${what} signed in${from}. If this was not a real emergency, end its session now. Reseal the account afterwards.`,
    ],
    'break_glass.created': ['Emergency account created', `Emergency account ${what} was created${by}.`],
    'break_glass.deleted': ['Emergency account deleted', `Emergency account ${what} was deleted${by}.`],
    'break_glass.resealed': ['Emergency account resealed', `Emergency account ${what} got new credentials${by}.`],
    'app.emergency_mode_started': [
      'Emergency mode turned on',
      `${what}: device checks are relaxed${by ? `, turned on${by}` : ''}.${why}`,
    ],
    'app.emergency_mode_extended': ['Emergency mode extended', `${what}: extended${by}.${why}`],
    'app.emergency_mode_ended': ['Emergency mode ended', `${what}: ended${by}. Normal device checks apply again.`],
    'app.emergency_mode_expired': [
      'Emergency mode ended',
      `${what}: reached its end time. Normal device checks apply again.`,
    ],
    'auth.unusual_sign_in': [
      'Unusual sign-in',
      `${what}:${why} If it wasn't them, end their sessions and reset their sign-in.`,
    ],
    'access.mass_download': ['Someone is taking a lot out of an app', `${what}:${why}`],
    'user.mfa_reset': [
      'Authenticator app reset by the help desk',
      `${what}: reset${by} after an identity check. High and critical apps stay closed to them for a while.`,
    ],
    'user.password_reset_link_issued': [
      'Password reset by the help desk',
      `${what}: a reset link was issued${by} after an identity check, and the old password no longer works. When they use it, they are signed out everywhere, and high and critical apps stay closed to them for a while.`,
    ],
    'user.recovered': [
      'Sign-in recovered by the person',
      `${what} recovered their sign-in themselves (password and email code)${from}. If they didn't, end their sessions and reset their password.`,
    ],
    'identity_check.denied': [
      'A sign-in reset was refused',
      `${what}:${why || ' an identity check was refused.'} Someone may be trying to take over this account.`,
    ],
    'device.reported_lost': [
      'Device reported lost or stolen',
      `${what} was reported lost or stolen${by}. It can no longer be used, and its owner was signed out everywhere.`,
    ],
    'tenant.domain_record_missing': ['Email domain record missing', `${what}:${why}`],
    'tenant.domain_unverified': ['Email domain no longer verified', `${what}:${why}`],
    'device.known_bad_file': ['Known-bad file on a computer', `${what}:${why} A risk signal was raised for its owner.`],
    'device.old_certificate_used': [
      "A device's files may have been copied",
      `A replaced certificate of the device "${what}" was used again${from}. It was refused. If its owner didn't restore the computer from a backup, revoke the device and look into it.`,
    ],
    'user.locked': [
      'Account locked',
      `${what}:${why || ' too many failed sign-ins.'}${e.source_ip ? ` Last attempt${from}.` : ''}`,
    ],
    'device.edr_alert': ['Your endpoint protection raised an alert', `${what}:${why}`],
    'integration.sync_failing': ["Endpoint protection can't be read", `${what}: DNB hears of no new alerts.${why}`],
    'integration.deleted': [
      'A connection to device management or endpoint protection was deleted',
      `${what} was deleted${by}.`,
    ],
    'agent.unusual': [
      'An AI agent does something unusual',
      `${what}:${why} If nobody changed what it is for, disable it and look at its recent activity.`,
    ],
    'agent.auto_suspended': ['AI agent suspended', `${what}:${why}`],
    'agent.swarm_detected': ['Many AI agents are being refused', `${what}:${why}`],
    'agent.kill_switch_on': ['All AI agents stopped', `The kill switch was turned on${by}.${why}`],
    'agent.kill_switch_off': ['AI agents allowed again', `The kill switch was turned off${by}.${why}`],
    'connector.heartbeat_failed': [
      'Connector offline',
      `${what} stopped responding. Apps that only this connector serves are unreachable.`,
    ],
    'connector.healthy': ['Connector back online', `${what} is working again.`],
    'connector.degraded': [
      'Connector back online, with problems',
      `${what} answers again, but reports that something is not right. See Connectors.`,
    ],
    'backup.failed': [
      'Database backup failed',
      'The last scheduled backup failed. The reason is on the Overview page (super admins).',
    ],
    'backup.overdue': ['No recent database backup', 'There is no recent successful backup. Check the backup service.'],
    // Not the reason: it is the requester's own text, and alerts also go out by email (links in it would come from us).
    'access_request.created': [
      'Access request waiting for a decision',
      `${e.actor_label ?? 'Someone'} asks for ${what}. Read the reason, and approve or deny it, under Access requests.`,
    ],
    'access_review.started': [
      'Access review started',
      `"${what}" was started${by}. Answer the questions about apps without an owner under Access reviews.`,
    ],
    'session.waiting_for_watcher': [
      'Somebody has to watch a session',
      `${e.actor_label ?? 'Someone'} opened ${what}. The session starts when a colleague watches it, under Recordings, within 10 minutes.`,
    ],
    'approval.requested': [
      'A change needs a second administrator',
      `${e.actor_label ?? 'Someone'} asks for:${why} Approve or refuse it under Approvals. If they didn't ask for it, their account may be stolen.`,
    ],
    'policy.requested': [
      'Policy request waiting for approval',
      `${e.actor_label ?? 'Someone'} asks for the policy "${what}". Approve or reject it under Policies.`,
    ],
    'system.vulnerable_version': ['Known vulnerability in the running version', `${what}:${why}`],
    'connector.old_credential_used': [
      'A connector credential may have been copied',
      `A replaced credential of the connector "${what}" was used again${from}. If only one computer should have it, revoke the connector and enroll it again.`,
    ],
    'audit.sink_paused': [
      'Audit streaming paused',
      `The destination "${what}" no longer gets events${by}. If this was not planned, someone may be hiding what they do.`,
    ],
    'audit.sink_deleted': [
      'Audit streaming destination removed',
      `The destination "${what}" was removed${by}. If this was not planned, someone may be hiding what they do.`,
    ],
    'audit.sink_failing': [
      'Audit streaming is failing',
      `Events do not reach "${what}":${why || ' the destination does not answer.'}`,
    ],
    'alerts.channel_deleted': ['Alert channel removed', `"${what}" no longer gets alerts${by}.`],
    'audit.sink_redirected': [
      'Audit streaming destination changed',
      `The address, key or format of the destination "${what}" was changed${by}. If this was not planned, someone may be hiding what they do.`,
    ],
    'alerts.channel_changed': ['Alert channel changed', `"${what}" was changed${by}.${why}`],
    'settings.protection_loosened': ['A protection of the organization was loosened', `Changed${by}${from}.${why}`],
    'alerts.settings_changed': ['Email alerts changed', `Who gets alerts by email, or which ones, was changed${by}.`],
    'alerts.turned_off': ['Email alerts turned off', `Alerts are no longer emailed${by}.`],
    'email.settings_changed': [
      'Mail server changed',
      `Invitations, sign-in codes and alerts now go through another mail server setting${by}.`,
    ],
    'email.settings_removed': ['Mail server removed', `Nothing is emailed any more${by}.`],
    'scim.user_deactivation_refused': [
      'Your directory wanted to disable somebody with a role',
      `${what}: DNB does not let it, because they have a role here. If they leave, disable the account in the console.`,
    ],
    'access_review.not_started': [
      'An access review could not start',
      'A repeated access review did not start. The audit log says why; you can start one by hand under Access reviews.',
    ],
    'backup.recovered': ['Database backups work again', 'The last scheduled backup succeeded.'],
  };
  const [title, detail] = T[e.action] ?? [e.action, what];
  return { title, detail: `${detail} (${at})` };
}

interface Alerts {
  organization: string;
  consoleUrl: string;
  events: EventRow[];
  total: number;
}
function summary(o: Alerts) {
  const items = o.events.map(describe);
  const more = o.total - items.length;
  const first = items[0]!.title;
  if (o.total === 1) items[0]!.title = ''; // it is the heading already
  const requests = o.events.every((e) => ACTIONS.requests.includes(e.action));
  if (more > 0) items.push({ title: `And ${more} more`, detail: 'See the audit log.' });
  return {
    title: o.total === 1 ? first : `${o.total} alerts`,
    subject: o.total === 1 ? first : `${first} and ${o.total - 1} more`,
    intro: `From ${o.organization}'s Do Not Believe console:`,
    items,
    button:
      requests && o.events.every((e) => e.action === 'access_request.created')
        ? { label: 'Open access requests', url: `${o.consoleUrl}/admin/access-requests` }
        : requests && o.events.every((e) => e.action === 'approval.requested')
          ? { label: 'Open approvals', url: `${o.consoleUrl}/admin/approvals` }
          : requests && o.events.every((e) => e.action === 'session.waiting_for_watcher')
            ? { label: 'Open recordings', url: `${o.consoleUrl}/admin/recordings` }
            : requests && o.events.every((e) => e.action === 'access_review.started')
              ? { label: 'Open access reviews', url: `${o.consoleUrl}/admin/access-reviews` }
              : requests
                ? { label: 'Open policies', url: `${o.consoleUrl}/admin/policies` }
                : { label: 'Open the audit log', url: `${o.consoleUrl}/admin/audit` },
  };
}

export function alertMessage(o: Alerts & { to: string[] }): Message {
  const m = summary(o);
  return {
    to: o.to,
    subject: `[${o.organization}] ${m.subject}`,
    ...layout({
      title: m.title,
      intro: [m.intro],
      items: m.items,
      button: m.button,
      footer: [
        'You get this because you administer this organization, or an administrator added this address.',
        'Change it under Settings → Alerts.',
      ],
    }),
  };
}
export function alertChat(o: Alerts): ChatMessage {
  const m = summary(o);
  return { title: m.subject, intro: m.intro, items: m.items, button: m.button };
}

/** Who gets alerts now: active super and security admins (people, not emergency accounts) plus the channel's extra addresses. */
export async function alertRecipients(
  db: Db,
  tenantId: string,
  c?: Pick<ChannelRow, 'to_admins' | 'extra_recipients'>,
): Promise<string[]> {
  const admins =
    c && !c.to_admins
      ? []
      : await db.query<{ email: string }>(
          `SELECT DISTINCT lower(u.email) AS email FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key IN ('super_admin', 'security_admin')
      WHERE u.tenant_id = $1 AND u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person' ORDER BY 1`,
          [tenantId],
        );
  return [...new Set([...admins.map((a) => a.email), ...(c?.extra_recipients ?? []).map((x) => x.toLowerCase())])];
}

export const auditHead = async (db: Pick<Db, 'one'>, tenantId: string): Promise<string> =>
  (await db.one<{ s: string | null }>(`SELECT max(seq) AS s FROM audit_events WHERE tenant_id = $1`, [tenantId]))?.s ??
  '0';

/** Email is set up for the first time (or again): alert the admins about everything from now on. */
export async function startEmailAlerts(db: Pick<Db, 'one' | 'query'>, tenantId: string): Promise<void> {
  await db.query(
    `INSERT INTO alert_channels (id, tenant_id, kind, categories, cursor_seq) VALUES ($1, $2, 'email', $3, $4)
                  ON CONFLICT (tenant_id) WHERE kind = 'email' DO UPDATE SET cursor_seq = EXCLUDED.cursor_seq, failures = 0, last_error = NULL, next_attempt_at = now()`,
    [newId('alc'), tenantId, [...ALERT_CATEGORIES], await auditHead(db, tenantId)],
  );
}

/**
 * Whoever got alerts until now hears that they won't (all of them) any more: sent the old way, after the change was saved.
 * Otherwise only the new address or mail server, perhaps an attacker's, would learn of it. In the background: the old way may be down,
 * which is a good reason for the change.
 */
export function tellFormer(
  d: AppDeps,
  former: ChannelRow | undefined,
  e: Pick<EventRow, 'action' | 'actor_label' | 'target_label' | 'source_ip'> & { reason?: string | null },
  mail?: EmailSettingsRow,
): void {
  if (!former?.enabled || !former.categories.includes('monitoring')) return;
  void asSystem(async () => {
    const organization =
      (await d.db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [former.tenant_id]))?.name ??
      'Do Not Believe';
    await send(
      d,
      former,
      {
        organization,
        consoleUrl: d.config.webOrigin,
        events: [{ seq: '0', occurred_at: new Date(), reason: null, ...e }],
        total: 1,
      },
      mail,
    );
  }).catch(() => undefined);
}

async function send(
  d: AppDeps,
  c: ChannelRow,
  o: Alerts,
  mail?: EmailSettingsRow,
): Promise<{ ok: true; rejected: string[] } | { ok: false; error: string } | null> {
  if (c.kind !== 'email') {
    // An unreadable URL (destroyed key) is this channel's failure, with its back-off.
    let url: string;
    try {
      url = await d.keys.decrypt(c.tenant_id, 'alert_channel.webhook_url', c.webhook_url_enc!);
    } catch {
      return { ok: false, error: 'The saved webhook can no longer be read. Enter it again.' };
    }
    const r = await postToChat(d, c.kind, url, alertChat(o));
    return r.ok ? { ok: true, rejected: [] } : r;
  }
  const to = await alertRecipients(d.db, c.tenant_id, c);
  if (to.length === 0)
    return { ok: false, error: 'Nobody to send alerts to: there is no active administrator and no extra address.' };
  return sendEmail(d, c.tenant_id, 'alert', alertMessage({ ...o, to }), mail);
}

/** Send what is new on one channel. Returns the number of alerts sent, or null if another replica is on it. */
/** What waits for the pause between messages goes out before the way it would go is changed or gone: it may be about the very person
 *  who does that. Bounded: the old way may be down, which is a good reason to change it. */
export async function sendWaitingAlerts(d: AppDeps, channelId: string, ms = 10_000): Promise<void> {
  await d.db.query(`UPDATE alert_channels SET next_attempt_at = now() WHERE id = $1`, [channelId]);
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    deliverAlerts(d, channelId).catch(() => null),
    new Promise((r) => {
      timer = setTimeout(r, ms);
    }),
  ]);
  clearTimeout(timer);
}

export async function deliverAlerts(d: AppDeps, channelId: string): Promise<number | null> {
  const token = `${d.cluster.replicaId}:${randomBytes(6).toString('hex')}`;
  const c = await d.db.one<ChannelRow>(
    `UPDATE alert_channels SET lease_owner = $2, lease_until = now() + interval '60 seconds'
      WHERE id = $1 AND enabled AND (lease_until IS NULL OR lease_until < now()) RETURNING *`,
    [channelId, token],
  );
  if (!c) return null;
  try {
    const head = await auditHead(d.db, c.tenant_id);
    if (BigInt(head) <= BigInt(c.cursor_seq)) return 0;
    const actions = c.categories.flatMap((k) => ACTIONS[k] ?? []);
    const where = `tenant_id = $1 AND seq > $2 AND seq <= $3 AND action = ANY($4::text[]) AND ${RELEVANT}`;
    const args = [c.tenant_id, c.cursor_seq, head, actions];
    const total =
      (await d.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM audit_events WHERE ${where}`, args))?.n ?? 0;
    if (total === 0) {
      await d.db.query(
        // Looked at now: with many organizations the ones that waited longest come first in the next round.
        `UPDATE alert_channels SET cursor_seq = GREATEST(cursor_seq, $3), next_attempt_at = GREATEST(next_attempt_at, now()) WHERE id = $1 AND lease_owner = $2`,
        [c.id, token, head],
      );
      return 0;
    }
    // A used emergency account first, then emergencies, and lockouts last: anyone can cause those, and a flood must not push the rest out.
    const events = await d.db.query<EventRow>(
      `SELECT seq, occurred_at, action, actor_label, target_label, source_ip, reason FROM audit_events WHERE ${where} ORDER BY (action = 'auth.break_glass') DESC, (action = ANY($5::text[])) DESC, (action = ANY($6::text[])), seq LIMIT ${MAX_LISTED}`,
      [...args, ACTIONS.emergency, ACTIONS.lockouts],
    );
    const onlyLockouts = !(await d.db.one(
      `SELECT 1 FROM audit_events WHERE ${where} AND action <> ALL($5::text[]) LIMIT 1`,
      [...args, ACTIONS.lockouts],
    ));
    const org =
      (await d.db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [c.tenant_id]))?.name ??
      'Do Not Believe';
    const r = await send(d, c, { organization: org, consoleUrl: d.config.webOrigin, events, total });
    if (!r) return 0; // email was removed meanwhile
    const about = {
      tenantId: c.tenant_id,
      actor: { type: 'system' as const, label: 'alerts' },
      target: { type: 'alert_channel', id: c.id, label: c.name },
    };
    if (!r.ok) {
      const failures = c.failures + 1;
      await d.db.query(
        `UPDATE alert_channels SET failures = $3, last_error = $4, next_attempt_at = now() + make_interval(secs => $5) WHERE id = $1 AND lease_owner = $2`,
        [c.id, token, failures, r.error, Math.min(900, 30 * 2 ** Math.min(failures - 1, 5))],
      );
      if (failures === 1)
        await d.audit.record({ ...about, action: 'alerts.delivery_failing', result: 'failure', reason: r.error });
      return 0;
    }
    await d.db.query(
      `UPDATE alert_channels SET cursor_seq = GREATEST(cursor_seq, $3), failures = 0, last_error = $4, last_delivery_at = now(), next_attempt_at = now() + make_interval(secs => $5) WHERE id = $1 AND lease_owner = $2`,
      [
        c.id,
        token,
        head,
        r.rejected.length ? `The mail server refused: ${r.rejected.join(', ')}`.slice(0, 500) : null,
        onlyLockouts ? LOCKOUT_PAUSE_SECONDS : PAUSE_SECONDS,
      ],
    );
    if (c.failures > 0) await d.audit.record({ ...about, action: 'alerts.delivery_recovered', result: 'success' });
    return total;
  } finally {
    await d.db.query(`UPDATE alert_channels SET lease_until = NULL WHERE id = $1 AND lease_owner = $2`, [c.id, token]);
  }
}

/** Every channel that is due and has something new to look at (email only where a mail server is set up). */
export async function alertSweep(d: AppDeps): Promise<number> {
  const due = await d.db.query<{ id: string }>(
    `SELECT c.id FROM alert_channels c JOIN tenants t ON t.id = c.tenant_id AND t.status = 'active'
      WHERE c.enabled AND (c.kind <> 'email' OR EXISTS (SELECT 1 FROM email_settings e WHERE e.tenant_id = c.tenant_id))
        AND ((c.next_attempt_at <= now() AND EXISTS (SELECT 1 FROM audit_events e2 WHERE e2.tenant_id = c.tenant_id AND e2.seq > c.cursor_seq))
          OR (c.failures = 0 AND 'emergency' = ANY(c.categories)
              AND EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = c.tenant_id AND seq > c.cursor_seq AND action = ANY($1::text[]) AND ${RELEVANT}))
          -- The long pause after a message about lockouts is for more lockouts only.
          OR (c.failures = 0 AND c.last_delivery_at < now() - make_interval(secs => ${PAUSE_SECONDS})
              AND EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = c.tenant_id AND seq > c.cursor_seq AND ${RELEVANT}
                            AND action IN (SELECT k.name FROM unnest($2::text[], $3::text[]) AS k(name, kind) WHERE k.kind = ANY(c.categories)))))
      ORDER BY c.next_attempt_at LIMIT 200`,
    [ACTIONS.emergency, QUIET.map(([x]) => x), QUIET.map(([, k]) => k)],
  );
  let n = 0;
  // A few at a time: one slow mail server must not hold up the other organizations.
  for (let i = 0; i < due.length; i += 10) {
    const sent = await Promise.allSettled(due.slice(i, i + 10).map(({ id }) => deliverAlerts(d, id)));
    for (const s of sent) {
      if (s.status === 'fulfilled') n += s.value ?? 0;
      else console.error('alert delivery failed', s.reason);
    }
  }
  return n;
}

/**
 * Backups are installation-wide and written by another tool: turn a change of their state into one audit event
 * for the organization that runs the installation (its alert channels then pick it up). Exactly once, also with several replicas.
 */
export async function backupStateSweep(
  d: Pick<AppDeps, 'config' | 'db' | 'audit'>,
  now = new Date(),
): Promise<string | null> {
  const s = await backupStatus(d.db, d.config.backupMaxAgeHours, now);
  if (!s) return null;
  let state = 'ok';
  if (s.stale && s.lastSuccessAt) state = 'overdue';
  else if (s.lastRun && !s.lastRun.ok) state = 'failed';
  else if (s.stale) {
    // Never backed up: normal in the first hours of a new installation.
    const first = await d.db.one<{ at: Date | null }>(`SELECT min(created_at) AS at FROM tenants`);
    if (first?.at && now.getTime() - new Date(first.at).getTime() > s.maxAgeHours * 3_600_000) state = 'overdue';
  }
  return systemDb(d.db).tx(async (t) => {
    await t.query(`INSERT INTO instance_state (name, state) VALUES ('backup', 'ok') ON CONFLICT (name) DO NOTHING`);
    // Nobody to tell yet: the change is told once that organization exists.
    const op = await installationTenantId(t, d.config.operatorTenant);
    const to = await t.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active' AND id = $1`, [op]);
    if (!to.length) return null;
    const changed = await t.query(
      `UPDATE instance_state SET state = $1, changed_at = now() WHERE name = 'backup' AND state <> $1 RETURNING name`,
      [state],
    );
    if (!changed.length) return null;
    // Told to the organization that runs the installation only (its alert channels): customers of a hosted install aren't.
    for (const { id } of to) {
      await d.audit.record(
        {
          tenantId: id,
          actor: { type: 'system', label: 'backup-monitor' },
          action: state === 'ok' ? 'backup.recovered' : `backup.${state}`,
          result: state === 'ok' ? 'success' : 'failure',
        },
        t,
      );
    }
    return state;
  });
}
