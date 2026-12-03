import { randomBytes } from 'node:crypto';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { newId } from '../lib/crypto.ts';
import { backupStatus } from './backups.ts';
import { postToChat, type ChatKind, type ChatMessage } from './chat.ts';
import { layout, sendEmail, type Message } from './email.ts';

/**
 * Security alerts to administrators.
 *
 * A channel (email, Slack or Teams) follows the audit log with a cursor (like SIEM streaming), so alerts survive restarts and an
 * unreachable mail server or webhook, and every alert is backed by an audit event. The first alert is sent at once;
 * after that everything that happens during a pause arrives together in one message. Anyone can lock accounts by
 * typing wrong passwords, so the pause after lockouts alone is long; emergency events never wait for a pause.
 */
export const ALERT_CATEGORIES = ['emergency', 'lockouts', 'connectors', 'backups', 'requests', 'updates'] as const;
export type AlertCategory = (typeof ALERT_CATEGORIES)[number];

const ACTIONS: Record<AlertCategory, string[]> = {
  emergency: ['auth.break_glass', 'break_glass.created', 'break_glass.deleted', 'break_glass.resealed', 'app.emergency_mode_started', 'app.emergency_mode_extended', 'app.emergency_mode_ended', 'app.emergency_mode_expired', 'agent.swarm_detected', 'agent.kill_switch_on', 'agent.kill_switch_off'],
  lockouts: ['user.locked', 'agent.auto_suspended'],
  connectors: ['connector.heartbeat_failed', 'connector.healthy'],
  backups: ['backup.failed', 'backup.overdue', 'backup.recovered'],
  requests: ['policy.requested'],
  updates: ['system.vulnerable_version'],
};
// Failed emergency sign-ins can be caused by anyone (the lockout is reported); a connector's first start is not a recovery.
const RELEVANT = `NOT (action = 'auth.break_glass' AND result <> 'success') AND NOT (action = 'connector.healthy' AND COALESCE(details->>'from', '') <> 'offline')`;
export const MAX_LISTED = 20;
export const PAUSE_SECONDS = 120;
export const LOCKOUT_PAUSE_SECONDS = 900;

interface EventRow { seq: string; occurred_at: Date; action: string; actor_label: string | null; target_label: string | null; source_ip: string | null; reason: string | null }
interface ChannelRow { id: string; tenant_id: string; kind: 'email' | ChatKind; name: string; webhook_url_enc: string | null; categories: AlertCategory[]; to_admins: boolean; extra_recipients: string[]; cursor_seq: string; failures: number }

/** One alert in plain words. Every value comes from the audit event. */
export function describe(e: EventRow): { title: string; detail: string } {
  const what = e.target_label ?? 'unknown'; const by = e.actor_label ? ` by ${e.actor_label}` : '';
  const from = e.source_ip ? ` from ${e.source_ip}` : '';
  const why = e.reason ? ` ${e.reason}` : '';
  const at = `${new Date(e.occurred_at).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
  const T: Record<string, [string, string]> = {
    'auth.break_glass': ['Emergency account used', `Emergency account ${what} signed in${from}. If this was not a real emergency, end its session now. Reseal the account afterwards.`],
    'break_glass.created': ['Emergency account created', `Emergency account ${what} was created${by}.`],
    'break_glass.deleted': ['Emergency account deleted', `Emergency account ${what} was deleted${by}.`],
    'break_glass.resealed': ['Emergency account resealed', `Emergency account ${what} got new credentials${by}.`],
    'app.emergency_mode_started': ['Emergency mode turned on', `${what}: device checks are relaxed${by ? `, turned on${by}` : ''}.${why}`],
    'app.emergency_mode_extended': ['Emergency mode extended', `${what}: extended${by}.${why}`],
    'app.emergency_mode_ended': ['Emergency mode ended', `${what}: ended${by}. Normal device checks apply again.`],
    'app.emergency_mode_expired': ['Emergency mode ended', `${what}: reached its end time. Normal device checks apply again.`],
    'user.locked': ['Account locked', `${what}:${why || ' too many failed sign-ins.'}${e.source_ip ? ` Last attempt${from}.` : ''}`],
    'agent.auto_suspended': ['AI agent suspended', `${what}:${why}`],
    'agent.swarm_detected': ['Many AI agents are being refused', `${what}:${why}`],
    'agent.kill_switch_on': ['All AI agents stopped', `The kill switch was turned on${by}.${why}`],
    'agent.kill_switch_off': ['AI agents allowed again', `The kill switch was turned off${by}.${why}`],
    'connector.heartbeat_failed': ['Connector offline', `${what} stopped responding. Apps that only this connector serves are unreachable.`],
    'connector.healthy': ['Connector back online', `${what} is working again.`],
    'backup.failed': ['Database backup failed', 'The last scheduled backup failed. The reason is on the Overview page (super admins).'],
    'backup.overdue': ['No recent database backup', 'There is no recent successful backup. Check the backup service.'],
    'policy.requested': ['Policy request waiting for approval', `${e.actor_label ?? 'Someone'} asks for the policy "${what}". Approve or reject it under Policies.`],
    'system.vulnerable_version': ['Known vulnerability in the running version', `${what}:${why}`],
    'backup.recovered': ['Database backups work again', 'The last scheduled backup succeeded.'],
  };
  const [title, detail] = T[e.action] ?? [e.action, what];
  return { title, detail: `${detail} (${at})` };
}

interface Alerts { organization: string; consoleUrl: string; events: EventRow[]; total: number }
function summary(o: Alerts) {
  const items = o.events.map(describe); const more = o.total - items.length; const first = items[0]!.title;
  if (o.total === 1) items[0]!.title = '';                  // it is the heading already
  const requests = o.events.every((e) => ACTIONS.requests.includes(e.action));
  if (more > 0) items.push({ title: `And ${more} more`, detail: 'See the audit log.' });
  return {
    title: o.total === 1 ? first : `${o.total} alerts`, subject: o.total === 1 ? first : `${first} and ${o.total - 1} more`,
    intro: `From ${o.organization}'s Do Not Believe console:`, items,
    button: requests ? { label: 'Open policies', url: `${o.consoleUrl}/admin/policies` } : { label: 'Open the audit log', url: `${o.consoleUrl}/admin/audit` },
  };
}

export function alertMessage(o: Alerts & { to: string[] }): Message {
  const m = summary(o);
  return {
    to: o.to, subject: `[${o.organization}] ${m.subject}`,
    ...layout({ title: m.title, intro: [m.intro], items: m.items, button: m.button, footer: ['You get this because you administer this organization, or an administrator added this address.', 'Change it under Settings → Alerts.'] }),
  };
}
export function alertChat(o: Alerts): ChatMessage {
  const m = summary(o);
  return { title: m.subject, intro: m.intro, items: m.items, button: m.button };
}

/** Who gets alerts now: active super and security admins (people, not emergency accounts) plus the channel's extra addresses. */
export async function alertRecipients(db: Db, tenantId: string, c?: Pick<ChannelRow, 'to_admins' | 'extra_recipients'>): Promise<string[]> {
  const admins = c && !c.to_admins ? [] : await db.query<{ email: string }>(
    `SELECT DISTINCT lower(u.email) AS email FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key IN ('super_admin', 'security_admin')
      WHERE u.tenant_id = $1 AND u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person' ORDER BY 1`, [tenantId]);
  return [...new Set([...admins.map((a) => a.email), ...(c?.extra_recipients ?? []).map((x) => x.toLowerCase())])];
}

export const auditHead = async (db: Pick<Db, 'one'>, tenantId: string): Promise<string> =>
  (await db.one<{ s: string | null }>(`SELECT max(seq) AS s FROM audit_events WHERE tenant_id = $1`, [tenantId]))?.s ?? '0';

/** Email is set up for the first time (or again): alert the admins about everything from now on. */
export async function startEmailAlerts(db: Pick<Db, 'one' | 'query'>, tenantId: string): Promise<void> {
  await db.query(`INSERT INTO alert_channels (id, tenant_id, kind, categories, cursor_seq) VALUES ($1, $2, 'email', $3, $4)
                  ON CONFLICT (tenant_id) WHERE kind = 'email' DO UPDATE SET cursor_seq = EXCLUDED.cursor_seq, failures = 0, last_error = NULL, next_attempt_at = now()`,
    [newId('alc'), tenantId, [...ALERT_CATEGORIES], await auditHead(db, tenantId)]);
}

async function send(d: AppDeps, c: ChannelRow, o: Alerts): Promise<{ ok: true; rejected: string[] } | { ok: false; error: string } | null> {
  if (c.kind !== 'email') {
    // An unreadable URL (destroyed key) is this channel's failure, with its back-off.
    let url: string;
    try { url = await d.keys.decrypt(c.tenant_id, 'alert_channel.webhook_url', c.webhook_url_enc!); } catch { return { ok: false, error: 'The saved webhook can no longer be read. Enter it again.' }; }
    const r = await postToChat(d, c.kind, url, alertChat(o));
    return r.ok ? { ok: true, rejected: [] } : r;
  }
  const to = await alertRecipients(d.db, c.tenant_id, c);
  if (to.length === 0) return { ok: false, error: 'Nobody to send alerts to: there is no active administrator and no extra address.' };
  return sendEmail(d, c.tenant_id, 'alert', alertMessage({ ...o, to }));
}

/** Send what is new on one channel. Returns the number of alerts sent, or null if another replica is on it. */
export async function deliverAlerts(d: AppDeps, channelId: string): Promise<number | null> {
  const token = `${d.cluster.replicaId}:${randomBytes(6).toString('hex')}`;
  const c = await d.db.one<ChannelRow>(
    `UPDATE alert_channels SET lease_owner = $2, lease_until = now() + interval '60 seconds'
      WHERE id = $1 AND enabled AND (lease_until IS NULL OR lease_until < now()) RETURNING *`, [channelId, token]);
  if (!c) return null;
  try {
    const head = await auditHead(d.db, c.tenant_id);
    if (BigInt(head) <= BigInt(c.cursor_seq)) return 0;
    const actions = c.categories.flatMap((k) => ACTIONS[k] ?? []);
    const where = `tenant_id = $1 AND seq > $2 AND seq <= $3 AND action = ANY($4::text[]) AND ${RELEVANT}`;
    const args = [c.tenant_id, c.cursor_seq, head, actions];
    const total = (await d.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM audit_events WHERE ${where}`, args))?.n ?? 0;
    if (total === 0) { await d.db.query(`UPDATE alert_channels SET cursor_seq = GREATEST(cursor_seq, $3) WHERE id = $1 AND lease_owner = $2`, [c.id, token, head]); return 0; }
    // Emergency events first: a flood of lockouts must not push them out of the list.
    const events = await d.db.query<EventRow>(`SELECT seq, occurred_at, action, actor_label, target_label, source_ip, reason FROM audit_events WHERE ${where} ORDER BY (action = ANY($5::text[])) DESC, seq LIMIT ${MAX_LISTED}`, [...args, ACTIONS.emergency]);
    const onlyLockouts = !await d.db.one(`SELECT 1 FROM audit_events WHERE ${where} AND action <> ALL($5::text[]) LIMIT 1`, [...args, ACTIONS.lockouts]);
    const org = (await d.db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [c.tenant_id]))?.name ?? 'Do Not Believe';
    const r = await send(d, c, { organization: org, consoleUrl: d.config.webOrigin, events, total });
    if (!r) return 0;                          // email was removed meanwhile
    const about = { tenantId: c.tenant_id, actor: { type: 'system' as const, label: 'alerts' }, target: { type: 'alert_channel', id: c.id, label: c.name } };
    if (!r.ok) {
      const failures = c.failures + 1;
      await d.db.query(`UPDATE alert_channels SET failures = $3, last_error = $4, next_attempt_at = now() + make_interval(secs => $5) WHERE id = $1 AND lease_owner = $2`,
        [c.id, token, failures, r.error, Math.min(900, 30 * 2 ** Math.min(failures - 1, 5))]);
      if (failures === 1) await d.audit.record({ ...about, action: 'alerts.delivery_failing', result: 'failure', reason: r.error });
      return 0;
    }
    await d.db.query(`UPDATE alert_channels SET cursor_seq = GREATEST(cursor_seq, $3), failures = 0, last_error = $4, last_delivery_at = now(), next_attempt_at = now() + make_interval(secs => $5) WHERE id = $1 AND lease_owner = $2`,
      [c.id, token, head, r.rejected.length ? `The mail server refused: ${r.rejected.join(', ')}`.slice(0, 500) : null, onlyLockouts ? LOCKOUT_PAUSE_SECONDS : PAUSE_SECONDS]);
    if (c.failures > 0) await d.audit.record({ ...about, action: 'alerts.delivery_recovered', result: 'success' });
    return total;
  } finally { await d.db.query(`UPDATE alert_channels SET lease_until = NULL WHERE id = $1 AND lease_owner = $2`, [c.id, token]); }
}

/** Every channel that is due and has something new to look at (email only where a mail server is set up). */
export async function alertSweep(d: AppDeps): Promise<number> {
  const due = await d.db.query<{ id: string }>(
    `SELECT c.id FROM alert_channels c JOIN tenants t ON t.id = c.tenant_id AND t.status = 'active'
      WHERE c.enabled AND (c.kind <> 'email' OR EXISTS (SELECT 1 FROM email_settings e WHERE e.tenant_id = c.tenant_id))
        AND ((c.next_attempt_at <= now() AND EXISTS (SELECT 1 FROM audit_events e2 WHERE e2.tenant_id = c.tenant_id AND e2.seq > c.cursor_seq))
          OR (c.failures = 0 AND 'emergency' = ANY(c.categories)
              AND EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = c.tenant_id AND seq > c.cursor_seq AND action = ANY($1::text[]) AND ${RELEVANT})))
      ORDER BY c.next_attempt_at LIMIT 200`, [ACTIONS.emergency]);
  let n = 0;
  // A few at a time: one slow mail server must not hold up the other organizations.
  for (let i = 0; i < due.length; i += 10) {
    const sent = await Promise.allSettled(due.slice(i, i + 10).map(({ id }) => deliverAlerts(d, id)));
    for (const s of sent) { if (s.status === 'fulfilled') n += s.value ?? 0; else console.error('alert delivery failed', s.reason); }
  }
  return n;
}

/**
 * Backups are installation-wide and written by another tool: turn a change of their state into one audit event
 * per organization (which the alert channels then pick up). Exactly once, also with several replicas.
 */
export async function backupStateSweep(d: Pick<AppDeps, 'config' | 'db' | 'audit'>, now = new Date()): Promise<string | null> {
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
  return d.db.tx(async (t) => {
    await t.query(`INSERT INTO instance_state (name, state) VALUES ('backup', 'ok') ON CONFLICT (name) DO NOTHING`);
    const changed = await t.query(`UPDATE instance_state SET state = $1, changed_at = now() WHERE name = 'backup' AND state <> $1 RETURNING name`, [state]);
    if (!changed.length) return null;
    for (const { id } of await t.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active' ORDER BY id`)) {
      await d.audit.record({ tenantId: id, actor: { type: 'system', label: 'backup-monitor' }, action: state === 'ok' ? 'backup.recovered' : `backup.${state}`, result: state === 'ok' ? 'success' : 'failure' }, t);
    }
    return state;
  });
}
