import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { newId } from '../lib/crypto.ts';
import { layout, sendEmail, type Message } from './email.ts';
import { securityScore, STALE_ACCOUNT_DAYS, type SecurityScore } from './securityScore.ts';
import { getSettings, seesInstallation } from './tenant.ts';

/**
 * The weekly security report: the score and what to do next, device compliance, risky people, apps and accounts
 * nobody uses, temporary access and what AI agents did. Scheduled in UTC (weekday and hour); the console shows each
 * past report in the reader's own time zone. Each period is built exactly once, whatever the number of replicas.
 */
export interface ReportSchedule { enabled: boolean; weekday: number; hourUtc: number; /** When it was last chosen (ISO, UTC). */ changedAt?: string }
export const DEFAULT_REPORT_SCHEDULE: ReportSchedule = { enabled: true, weekday: 1, hourUtc: 7 };
const DAY = 86_400_000;
export const UNUSED_APP_DAYS = 30;

export interface SecurityReport {
  periodStart: string; periodEnd: string; organization: string;
  score: Pick<SecurityScore, 'score' | 'grade'> & { previous: number | null; /** With the installation's own checks (operator's super admins). */ installation?: number; nextSteps: { title: string; detail: string; nextStep?: string }[] };
  devices: { total: number; healthy: number; warning: number; unhealthy: number; silent: number };
  riskyPeople: { email: string; signals: number; worst: string }[];
  unusedApps: { name: string; lastUsed: string | null }[];
  unusedAccounts: { count: number; examples: string[] };
  temporaryAccess: { approved: number; denied: number; pending: number };
  agents: { name: string; requests: number; refused: number; status: string }[];
}

export const reportSchedule = async (db: Db, tenantId: string): Promise<ReportSchedule> =>
  ({ ...DEFAULT_REPORT_SCHEDULE, ...((await getSettings(db, tenantId)) as unknown as { securityReport?: Partial<ReportSchedule> }).securityReport });

/** The latest scheduled moment at or before `now` (UTC). */
export function lastSlot(s: Pick<ReportSchedule, 'weekday' | 'hourUtc'>, now: Date): Date {
  const t = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), s.hourUtc));
  t.setUTCDate(t.getUTCDate() - ((t.getUTCDay() - s.weekday + 7) % 7));
  if (t > now) t.setUTCDate(t.getUTCDate() - 7);
  return t;
}

export async function buildReport(d: Pick<AppDeps, 'db' | 'config'>, tenantId: string, end: Date, opts: { installation?: boolean } = {}): Promise<SecurityReport> {
  const db = d.db; const start = new Date(end.getTime() - 7 * DAY);
  const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [tenantId]);
  const score = await securityScore(d, tenantId, { installation: opts.installation, now: end });
  const prev = await db.one<{ score: number }>(`SELECT (CASE WHEN $3::boolean THEN report->'score'->>'installation' ELSE report->'score'->>'score' END)::int AS score FROM security_reports
    WHERE tenant_id = $1 AND period_end <= $2 AND period_end >= $4 ORDER BY period_end DESC LIMIT 1`, [tenantId, new Date(end.getTime() - 6 * DAY), !!opts.installation, new Date(end.getTime() - 9 * DAY)]);   // last week's, not one that was sent by hand an hour ago
  const dev = (await db.one<SecurityReport['devices']>(`SELECT count(*)::int AS total, count(*) FILTER (WHERE posture_status = 'healthy')::int AS healthy,
      count(*) FILTER (WHERE posture_status = 'warning')::int AS warning, count(*) FILTER (WHERE posture_status = 'blocked')::int AS unhealthy,
      count(*) FILTER (WHERE last_checkin_at IS NULL OR last_checkin_at < $2)::int AS silent
    FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`, [tenantId, start]))!;
  const risky = await db.query<{ email: string; signals: number; worst: string }>(`SELECT COALESCE(u.email, left(r.description, 80)) AS email, count(*)::int AS signals,
      (array_agg(r.severity ORDER BY array_position(ARRAY['critical','high','medium','low'], r.severity)))[1] AS worst
    FROM risk_signals r LEFT JOIN users u ON u.id = r.user_id WHERE r.tenant_id = $1 AND r.status = 'open' GROUP BY 1       -- some are about an AI agent, not a person
    ORDER BY min(array_position(ARRAY['critical','high','medium','low'], r.severity)), count(*) DESC, 1 LIMIT 5`, [tenantId]);
  const unusedApps = await db.query<{ name: string; last: Date | null }>(`SELECT a.name, (SELECT max(s.created_at) FROM access_sessions s WHERE s.tenant_id = a.tenant_id AND s.application_id = a.id) AS last
    FROM applications a WHERE a.tenant_id = $1 AND a.status = 'published' AND a.deleted_at IS NULL AND a.created_at < $2
      AND NOT EXISTS (SELECT 1 FROM access_sessions s WHERE s.tenant_id = a.tenant_id AND s.application_id = a.id AND s.created_at >= $2) ORDER BY a.name LIMIT 20`, [tenantId, new Date(end.getTime() - UNUSED_APP_DAYS * DAY)]);
  const staleWhere = `FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person' AND status = 'active' AND COALESCE(last_login_at, created_at) < $2`;
  const staleArgs = [tenantId, new Date(end.getTime() - STALE_ACCOUNT_DAYS * DAY)];
  const stale = (await db.one<{ n: number }>(`SELECT count(*)::int AS n ${staleWhere}`, staleArgs))!.n;
  const staleExamples = (await db.query<{ email: string }>(`SELECT email ${staleWhere} ORDER BY COALESCE(last_login_at, created_at) LIMIT 5`, staleArgs)).map((r) => r.email);
  const jit = (await db.one<SecurityReport['temporaryAccess']>(`SELECT count(*) FILTER (WHERE status IN ('approved', 'expired', 'ended') AND decided_at >= $2 AND decided_at < $3)::int AS approved,
      count(*) FILTER (WHERE status = 'denied' AND decided_at >= $2 AND decided_at < $3)::int AS denied, count(*) FILTER (WHERE status = 'pending')::int AS pending
    FROM access_requests WHERE tenant_id = $1`, [tenantId, start, end]))!;
  const agents = await db.query<{ name: string; requests: number; refused: number; status: string }>(`SELECT g.name, g.status,
      count(e.seq)::int AS requests, count(e.seq) FILTER (WHERE e.result <> 'success')::int AS refused
    FROM agents g LEFT JOIN audit_events e ON e.tenant_id = g.tenant_id AND e.actor_id = g.id AND e.action = 'agent.request' AND e.occurred_at >= $2 AND e.occurred_at < $3
    WHERE g.tenant_id = $1 AND g.deleted_at IS NULL GROUP BY g.id, g.name, g.status ORDER BY count(e.seq) DESC, g.name LIMIT 10`, [tenantId, start, end]);
  return {
    periodStart: start.toISOString(), periodEnd: end.toISOString(), organization: org?.name ?? '',
    score: { score: score.score, grade: score.grade, previous: prev?.score ?? null,
      nextSteps: score.checks.filter((c) => c.status !== 'pass').slice(0, 3).map((c) => ({ title: c.title, detail: c.detail, nextStep: c.nextStep })) },
    devices: dev, riskyPeople: risky,
    unusedApps: unusedApps.map((a) => ({ name: a.name, lastUsed: a.last ? new Date(a.last).toISOString() : null })),
    unusedAccounts: { count: stale, examples: staleExamples }, temporaryAccess: jit, agents,
  };
}

const day = (iso: string) => `${iso.slice(0, 10)}`;
export function reportMessage(r: SecurityReport, to: string[], consoleUrl: string): Message {
  const delta = r.score.previous === null ? '' : r.score.score === r.score.previous ? ' (unchanged)' : ` (${r.score.score > r.score.previous ? '+' : ''}${r.score.score - r.score.previous} since last week)`;
  const items = [
    { title: `Security score: ${r.score.score} of 100, grade ${r.score.grade}${delta}`, detail: r.score.nextSteps.length ? `Next steps: ${r.score.nextSteps.map((s) => `${s.title}: ${s.detail}${s.nextStep ? ` ${s.nextStep}` : ''}`).join(' · ')}` : 'Every check passes.' },
    { title: 'Devices', detail: r.devices.total ? `${r.devices.healthy} healthy, ${r.devices.warning} with warnings, ${r.devices.unhealthy} unhealthy of ${r.devices.total}; ${r.devices.silent} did not check in this week.` : 'No devices are registered.' },
    { title: 'People at risk', detail: r.riskyPeople.length ? r.riskyPeople.map((p) => `${p.email} (${p.signals} open, worst ${p.worst})`).join(', ') : 'No open risk signals.' },
    { title: `Apps nobody opened in ${UNUSED_APP_DAYS} days`, detail: r.unusedApps.length ? r.unusedApps.map((a) => a.name).join(', ') : 'Every published app was used.' },
    { title: `Accounts unused for ${STALE_ACCOUNT_DAYS} days`, detail: r.unusedAccounts.count ? `${r.unusedAccounts.count}: ${r.unusedAccounts.examples.join(', ')}${r.unusedAccounts.count > r.unusedAccounts.examples.length ? '…' : ''}` : 'None.' },
    { title: 'Temporary access', detail: `${r.temporaryAccess.approved} approved and ${r.temporaryAccess.denied} denied this week; ${r.temporaryAccess.pending} waiting for a decision.` },
    { title: 'AI agents', detail: r.agents.length ? r.agents.map((a) => `${a.name}: ${a.requests} requests, ${a.refused} refused${a.status !== 'active' ? ` (${a.status})` : ''}`).join(' · ') : 'No AI agents.' },
  ];
  return { to, subject: `[${r.organization}] Weekly security report: ${r.score.score}/100`,
    ...layout({ title: `Weekly security report for ${r.organization}`, intro: [`${day(r.periodStart)} to ${day(r.periodEnd)} (UTC).`], items,
      button: { label: 'Open the security score', url: `${consoleUrl}/admin/security` }, footer: ['You get this because you administer this organization. Change it under Security score → Weekly report.'] }) };
}

/** Admins who get the report, split by whether they see installation checks (super admins). */
async function recipients(db: Db, tenantId: string): Promise<{ email: string; superAdmin: boolean }[]> {
  return db.query(`SELECT lower(u.email) AS email, bool_or(r.role_key = 'super_admin') AS "superAdmin" FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key IN ('super_admin', 'security_admin')
    WHERE u.tenant_id = $1 AND u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person' GROUP BY lower(u.email) ORDER BY 1`, [tenantId]);
}

/** Build, keep and send one period's report. null: someone else already did this period. */
export async function sendReport(d: Pick<AppDeps, 'db' | 'config' | 'keys' | 'metrics' | 'audit'>, tenantId: string, end: Date, opts: { force?: boolean } = {}): Promise<{ id: string; recipients: number; error: string | null } | null> {
  const people = await recipients(d.db, tenantId);
  const report = await buildReport(d, tenantId, end, { installation: false });
  // The operator's super admins see installation checks too: their score is another number, compared with its own past.
  const full = people.some((p) => p.superAdmin) && await seesInstallation(d.db, d.config.operatorTenant, { tenantId, roles: ['super_admin'] }) ? await buildReport(d, tenantId, end, { installation: true }) : null;
  if (full) report.score.installation = full.score.score;
  const id = newId('srep');
  // A second try goes only to those who didn't get the first.
  const before = opts.force ? (await d.db.one<{ to: string[] | null }>(`SELECT report->'sentTo' AS to FROM security_reports WHERE tenant_id = $1 AND period_end = $2 AND error IS NOT NULL`, [tenantId, report.periodEnd]))?.to ?? [] : [];
  const claimed = await d.db.one<{ id: string }>(`INSERT INTO security_reports (id, tenant_id, period_start, period_end, report, error) VALUES ($1,$2,$3,$4,$5,'Not sent yet.')
    ON CONFLICT (tenant_id, period_end) DO ${opts.force ? 'UPDATE SET report = EXCLUDED.report, created_at = now()' : 'NOTHING'} RETURNING id`, [id, tenantId, report.periodStart, report.periodEnd, JSON.stringify(report)]);
  if (!claimed) return null;
  let sent = before.length; let error: string | null = null; const sentTo = [...before]; const waiting = people.filter((p) => !before.includes(p.email));
  for (const group of [waiting.filter((p) => p.superAdmin), waiting.filter((p) => !p.superAdmin)]) {
    if (!group.length) continue;
    const r = group[0]!.superAdmin && full ? full : report;
    const res = await sendEmail(d, tenantId, 'report', reportMessage(r, group.map((p) => p.email), d.config.webOrigin));
    if (res === null) { error = 'Email is not set up (Settings → Email).'; break; }
    if (res.ok) { sent += group.length - res.rejected.length; sentTo.push(...group.map((p) => p.email)); } else error = res.error;
  }
  await d.db.query(`UPDATE security_reports SET recipients = $2, error = $3, report = report || $4::jsonb WHERE id = $1`, [claimed.id, sent, error, JSON.stringify({ sentTo })]);
  await d.audit.record({ tenantId, actor: { type: 'system', label: 'security-report' }, action: 'security.report_sent', result: error ? 'failure' : 'success', target: { type: 'tenant', id: tenantId }, reason: error ?? undefined, details: { reportId: claimed.id, recipients: sent, score: report.score.score } });
  return { id: claimed.id, recipients: sent, error };
}

/** Every few minutes: organizations whose weekly moment has come (within a day, so a restart doesn't skip a week). */
export async function securityReportSweep(d: Pick<AppDeps, 'db' | 'config' | 'keys' | 'metrics' | 'audit'>, now = new Date()): Promise<number> {
  const tenants = await d.db.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active'`);
  let n = 0;
  for (const t of tenants) try {
    const s = await reportSchedule(d.db, t.id);
    if (!s.enabled) continue;
    const slot = lastSlot(s, now);
    if (now.getTime() - slot.getTime() > DAY) continue;
    if (s.changedAt && Date.parse(s.changedAt) > slot.getTime()) continue;      // chosen after that moment had passed: next week
    // A mail server that was down at that moment: tried again every hour, for the day. Without a mail server there is nothing to try.
    const had = await d.db.one<{ done: boolean }>(`SELECT (error IS NULL OR error LIKE 'Email is not set up%' OR created_at > now() - CASE WHEN error = 'Not sent yet.' THEN interval '10 minutes' ELSE interval '1 hour' END) AS done FROM security_reports WHERE tenant_id = $1 AND period_end = $2`, [t.id, slot]);
    if (had?.done) continue;
    if (await sendReport(d, t.id, slot, { force: !!had })) n++;
  } catch (e) { console.error('weekly security report failed', t.id, e); }   // the other organizations still get theirs
  return n;
}
