import { loadPolicies } from './context.ts';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { backupStatus } from './backups.ts';
import { getSettings } from './tenant.ts';
import { updateStatus } from './updates.ts';

/**
 * The organization's security score: each check looks at real data (never a self-assessment), says what it found in
 * numbers, and what to do next. Score = weighted share of what passes; a partly met check gets partial credit.
 * Installation checks (backups, the running version) only for super admins, who can act on them.
 */
export type CheckStatus = 'pass' | 'warn' | 'fail';
export interface ScoreCheck {
  key: string;
  title: string;
  status: CheckStatus;
  weight: number;
  /** 0..1: how much of the weight this check earns. */
  credit: number;
  detail: string;
  nextStep?: string;
  href?: string;
}
export interface SecurityScore {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  checks: ScoreCheck[];
  computedAt: string;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** The verb that goes with `n` things: `${plural(n, 'person', 'people')} ${verb(n, 'has', 'have')}`. */
const verb = (n: number, one: string, many: string) => (n === 1 ? one : many);
const share = (bad: number, total: number) => (total ? Math.max(0, 1 - bad / total) : 1);
const statusOf = (credit: number): CheckStatus => (credit >= 0.999 ? 'pass' : credit >= 0.6 ? 'warn' : 'fail');
export const STALE_ACCOUNT_DAYS = 90;

export async function securityScore(
  d: Pick<AppDeps, 'db' | 'config'>,
  tenantId: string,
  opts: { installation?: boolean; now?: Date } = {},
): Promise<SecurityScore> {
  const db: Db = d.db;
  const now = opts.now ?? new Date();
  const n = async (sql: string, params: unknown[] = [tenantId]) => (await db.one<{ n: number }>(sql, params))?.n ?? 0;
  const checks: ScoreCheck[] = [];
  const add = (c: Omit<ScoreCheck, 'status' | 'credit'> & { credit: number; status?: CheckStatus }) =>
    checks.push({ ...c, status: c.status ?? statusOf(c.credit) });

  const PEOPLE = `FROM users u WHERE u.tenant_id = $1 AND u.deleted_at IS NULL AND u.kind = 'person' AND u.status = 'active'`;
  const HAS_PASSKEY = `EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)`;
  const people = await n(`SELECT count(*)::int AS n ${PEOPLE}`);
  const noPasskey = await n(`SELECT count(*)::int AS n ${PEOPLE} AND NOT ${HAS_PASSKEY}`);
  add({
    key: 'passkeys',
    title: 'Passkeys',
    weight: 15,
    credit: share(noPasskey, people),
    detail: noPasskey
      ? `${plural(noPasskey, 'person', 'people')} of ${people} ${verb(noPasskey, 'has', 'have')} no passkey. Passkeys can't be phished.`
      : 'Everyone has a passkey.',
    nextStep: noPasskey
      ? 'Ask them to add one under Security in the portal, or require passkeys for critical apps.'
      : undefined,
    href: '/admin/users',
  });

  // A second factor at DNB, or sign-in through the organization's own provider (which brings its own).
  const noFactor = await n(
    `SELECT count(*)::int AS n ${PEOPLE} AND NOT u.mfa_enrolled AND NOT ${HAS_PASSKEY} AND u.idp_id IS NULL`,
  );
  add({
    key: 'mfa',
    title: 'Second factor',
    weight: 15,
    credit: share(noFactor, people),
    detail: noFactor
      ? `${plural(noFactor, 'person', 'people')} ${verb(noFactor, 'signs', 'sign')} in with a password alone.`
      : 'Everyone signs in with a second factor or single sign-on.',
    nextStep: noFactor
      ? 'Send each of them a setup link: Users → the person → MFA setup link. Do it before you ask for a second factor: without one, those apps are closed to them.'
      : undefined,
    href: '/admin/users',
  });

  const admins = `SELECT DISTINCT u.id FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key IN ('super_admin', 'security_admin')
    WHERE u.tenant_id = $1 AND u.deleted_at IS NULL AND u.kind = 'person' AND u.status = 'active'`;
  const adminCount = await n(`SELECT count(*)::int AS n FROM (${admins}) a`);
  const adminsNoPasskey = await n(
    `SELECT count(*)::int AS n FROM (${admins}) a WHERE NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = a.id)`,
  );
  add({
    key: 'admin_passkeys',
    title: 'Administrators with passkeys',
    weight: 10,
    credit: adminsNoPasskey ? 0 : 1,
    detail: adminsNoPasskey
      ? `${plural(adminsNoPasskey, 'administrator')} of ${adminCount} can sign in without a passkey.`
      : 'Every administrator has a passkey.',
    nextStep: adminsNoPasskey
      ? 'Administrators are the first target: each should add a passkey or security key.'
      : undefined,
    href: '/admin/users',
  });

  const settings = await getSettings(db, tenantId);
  add({
    key: 'guardrails',
    title: 'Sensitivity guardrails',
    weight: 10,
    credit: settings.enforceGuardrails ? 1 : 0,
    detail: settings.enforceGuardrails
      ? 'Every app gets at least the requirements of its sensitivity.'
      : 'Guardrails are switched off: an allow policy alone decides.',
    nextStep: settings.enforceGuardrails
      ? undefined
      : 'Turn them on under Settings, or apply the Small company baseline.',
    href: '/admin/settings',
  });

  // Sensitive apps that a device the company doesn't manage can open (by policy and guardrail together).
  const apps = await db.query<{ id: string; name: string; sensitivity: string }>(
    `SELECT id, name, sensitivity FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL AND sensitivity IN ('high', 'critical')`,
    [tenantId],
  );
  const pols = await db.query<{
    conditions: { requireManagedDevice?: boolean; allowUnmanagedViaIsolation?: boolean; device?: string };
    effect: string;
    everyone: boolean;
    apps: string[] | null;
    sens: string[] | null;
    all: boolean;
  }>(
    `SELECT p.conditions, p.effect, COALESCE((p.subjects->>'everyone')::boolean, false) AS everyone, array_agg(b.target_value) FILTER (WHERE b.target_kind = 'application') AS apps, array_agg(b.target_value) FILTER (WHERE b.target_kind = 'sensitivity') AS sens, bool_or(b.target_kind = 'all') AS "all"
       FROM policies p JOIN policy_bindings b ON b.policy_id = p.id WHERE p.tenant_id = $1 AND p.deleted_at IS NULL AND p.status = 'active' AND p.enabled AND p.mode = 'enforce' AND p.access_request_id IS NULL
        AND NOT COALESCE(jsonb_array_length(NULLIF(p.subjects->'agents', 'null'::jsonb)) > 0, false) AND NOT COALESCE((p.subjects->>'allAgents')::boolean, false) GROUP BY p.id`,
    [tenantId],
  );
  const open = apps.filter((ap) => {
    const g = settings.enforceGuardrails ? settings.guardrails[ap.sensitivity] : undefined;
    if (g?.requireManagedDevice) return false;
    const about = pols.filter((p) => p.all || p.apps?.includes(ap.id) || p.sens?.includes(ap.sensitivity));
    // "Block everyone unless managed" closes it as well.
    if (about.some((p) => p.effect === 'deny' && p.everyone && p.conditions?.requireManagedDevice)) return false;
    // With "managed" in the device posture an unmanaged computer is never healthy, so asking for a healthy one keeps it out.
    const healthy = (d: string | undefined) => d === 'healthy' || d === 'healthy_or_warning';
    const posture = settings.posture.requireManaged;
    return about.some(
      (p) =>
        p.effect === 'allow' &&
        !p.conditions?.requireManagedDevice &&
        !(posture && (healthy(p.conditions?.device) || healthy(g?.device))),
    );
  });
  add({
    key: 'unmanaged',
    title: 'Sensitive apps on company devices only',
    weight: 10,
    credit: share(open.length, apps.length),
    detail: open.length
      ? `${plural(open.length, 'high or critical app')} can be opened from devices the company doesn't manage: ${open
          .slice(0, 5)
          .map((x) => x.name)
          .join(', ')}${open.length > 5 ? '…' : ''}.`
      : apps.length
        ? 'High and critical apps need a company-managed device.'
        : 'No high or critical apps are published.',
    nextStep: open.length ? 'Require a managed device in their policies, or apply Strict for finance apps.' : undefined,
    href: '/admin/policies',
  });

  const all = (await loadPolicies(db, tenantId)).filter(
    (p) => p.enabled && p.effect === 'allow' && p.mode !== 'monitor' && p.subjects.everyone,
  );
  const wide = apps.filter((ap) =>
    all.some(
      (p) =>
        p.targets.all ||
        p.targets.applications?.includes(ap.id) ||
        p.targets.sensitivities?.includes(ap.sensitivity as never),
    ),
  );
  add({
    key: 'narrow_access',
    title: 'Sensitive apps only for those who need them',
    weight: 5,
    credit: share(wide.length, apps.length),
    detail: wide.length
      ? `Everyone may open ${plural(wide.length, 'high or critical app')}: ${wide
          .slice(0, 5)
          .map((x) => x.name)
          .join(
            ', ',
          )}${wide.length > 5 ? '…' : ''}. One taken-over computer is enough to reach ${verb(wide.length, 'it', 'them')}.`
      : 'No rule lets everyone into a high or critical app.',
    nextStep: wide.length
      ? 'Name groups in their rules, or let people ask for access for a few hours (the app → Access requests).'
      : undefined,
    href: '/admin/policies',
  });
  const each = await n(
    `SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL AND sensitivity = 'critical' AND NOT confirm_sessions`,
  );
  const critical = apps.filter((x) => x.sensitivity === 'critical').length;
  add({
    key: 'passkey_each_time',
    title: 'Passkey each time for critical apps',
    weight: 3,
    credit: 1 - (critical ? each / critical : 0) * 0.5,
    detail: each
      ? `${plural(each, 'critical app')} ${verb(each, 'opens', 'open')} without a new passkey: whoever controls a signed-in computer gets in.`
      : critical
        ? 'Critical apps ask for a passkey each time they are opened.'
        : 'No critical apps are published.',
    nextStep: each ? 'Turn it on for the app, or apply the pack Against a taken-over computer.' : undefined,
    href: '/admin/security',
  });
  add({
    key: 'second_admin',
    title: 'A second administrator for risky changes',
    weight: 3,
    credit: settings.fourEyes ? 1 : 0.5,
    detail: settings.fourEyes
      ? 'Risky changes wait until another administrator approves them.'
      : 'One taken-over administrator can switch protections off alone.',
    nextStep: settings.fourEyes ? undefined : 'Turn it on under Settings. It needs two super admins.',
    href: '/admin/settings',
  });

  const devices = await db.one<{ total: number; bad: number }>(
    `SELECT count(*)::int AS total, count(*) FILTER (WHERE posture_status = 'blocked')::int AS bad FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`,
    [tenantId],
  );
  add({
    key: 'devices',
    title: 'Healthy devices',
    weight: 8,
    credit: share(devices!.bad, devices!.total),
    detail: devices!.total
      ? devices!.bad
        ? `${plural(devices!.bad, 'device')} of ${devices!.total} ${verb(devices!.bad, 'is', 'are')} unhealthy.`
        : devices!.total === 1
          ? 'The one device is healthy or close to it.'
          : `All ${plural(devices!.total, 'device')} are healthy or close to it.`
      : 'No devices are registered yet.',
    nextStep: devices!.bad ? 'Open Devices to see what each one is missing.' : undefined,
    href: '/admin/devices',
  });

  const risky = await n(
    `SELECT count(*)::int AS n FROM risk_signals WHERE tenant_id = $1 AND status = 'open' AND severity IN ('high', 'critical') AND created_at < $2`,
    [tenantId, new Date(now.getTime() - 7 * 86_400_000)],
  );
  add({
    key: 'risk',
    title: 'Risk signals looked at',
    weight: 7,
    credit: risky ? 0 : 1,
    detail: risky
      ? `${plural(risky, 'high-risk signal')} ${verb(risky, 'has', 'have')} been open for more than a week.`
      : 'No high-risk signal has waited more than a week.',
    nextStep: risky ? 'Review them under Risk signals: resolve, or act on the account.' : undefined,
    href: '/admin/risk',
  });

  const stale = await n(`SELECT count(*)::int AS n ${PEOPLE} AND COALESCE(u.last_login_at, u.created_at) < $2`, [
    tenantId,
    new Date(now.getTime() - STALE_ACCOUNT_DAYS * 86_400_000),
  ]);
  add({
    key: 'stale_accounts',
    title: 'Unused accounts',
    weight: 5,
    credit: share(stale, people),
    detail: stale
      ? `${plural(stale, 'account')} ${verb(stale, 'has', 'have')} not signed in for ${STALE_ACCOUNT_DAYS} days but still ${verb(stale, 'has its', 'have their')} access.`
      : `Every account was used in the last ${STALE_ACCOUNT_DAYS} days.`,
    nextStep: stale ? 'Disable the ones that are no longer needed.' : undefined,
    href: '/admin/users',
  });

  const groups = await db.query<{ healthy: number }>(
    `SELECT count(c.id) FILTER (WHERE c.status = 'healthy' AND c.deleted_at IS NULL)::int AS healthy FROM connector_groups g
      LEFT JOIN connectors c ON c.connector_group_id = g.id WHERE g.tenant_id = $1 AND g.deleted_at IS NULL
        AND EXISTS (SELECT 1 FROM applications a WHERE a.connector_group_id = g.id AND a.status = 'published' AND a.deleted_at IS NULL) GROUP BY g.id`,
    [tenantId],
  );
  const down = groups.filter((g) => g.healthy === 0).length;
  const single = groups.filter((g) => g.healthy === 1).length;
  add({
    key: 'connectors',
    title: 'Connectors',
    weight: 5,
    credit: groups.length ? (groups.length - down - single * 0.5) / groups.length : 1,
    detail: down
      ? `${plural(down, 'connector group')} with published apps ${verb(down, 'has', 'have')} no working connector.`
      : single
        ? `${plural(single, 'connector group')} ${verb(single, 'depends', 'depend')} on a single connector.`
        : groups.length
          ? 'Every group with apps has two or more working connectors.'
          : 'No connector groups serve apps yet.',
    nextStep:
      down || single
        ? "Run a second connector in each group, so one restart or failure doesn't take the apps away."
        : undefined,
    href: '/admin/connectors',
  });

  const edr = await db.one<{ n: number; ok: number; quiet: number }>(
    `SELECT count(*)::int AS n, count(*) FILTER (WHERE provider = 'webhook' AND failures = 0)::int AS quiet, count(*) FILTER (WHERE failures = 0 AND last_event_at > now() - interval '7 days')::int AS ok FROM signal_integrations WHERE tenant_id = $1 AND kind IN ('edr', 'generic') AND enabled AND deleted_at IS NULL`,
    [tenantId],
  );
  add({
    key: 'edr',
    title: 'Endpoint protection reports to DNB',
    weight: 3,
    credit: edr!.ok ? 1 : 0.5,
    detail: edr!.ok
      ? 'An alert there raises the risk here, and closes sensitive apps.'
      : edr!.n
        ? "It is connected, but DNB has heard nothing from it for a week, or can't read it."
        : 'DNB only knows what each computer says about itself. A taken-over one says that all is well.',
    nextStep: edr!.ok
      ? undefined
      : edr!.quiet
        ? 'No alert came through the webhook for a week. That may be good news: send a test alert to see that the way still works.'
        : edr!.n
          ? 'See the error under Devices → MDM & EDR integrations.'
          : 'Connect CrowdStrike or Microsoft Defender under Devices, or send alerts of another product to a webhook.',
    href: '/admin/devices',
  });
  const alerts =
    await n(`SELECT count(*)::int AS n FROM alert_channels c WHERE c.tenant_id = $1 AND c.enabled AND c.failures = 0 AND c.categories @> ARRAY['emergency', 'lockouts', 'connectors']
      AND (c.kind <> 'email' OR EXISTS (SELECT 1 FROM email_settings e WHERE e.tenant_id = c.tenant_id))`);
  add({
    key: 'alerts',
    title: 'Alerts reach someone',
    weight: 5,
    credit: alerts ? 1 : 0,
    detail: alerts
      ? 'Emergency use, locked accounts and failures are sent to administrators.'
      : 'No channel sends all of these: emergency sign-ins, locked accounts and failing connectors.',
    nextStep: alerts
      ? undefined
      : 'Set up email, Slack or Teams under Settings → Alerts, or see there why sending fails.',
    href: '/admin/settings',
  });

  const sso = await n(
    `SELECT count(*)::int AS n FROM identity_providers WHERE tenant_id = $1 AND enabled AND NOT for_guests AND kind <> 'local' AND deleted_at IS NULL`,
  );
  add({
    key: 'sso',
    title: 'Single sign-on',
    weight: 3,
    credit: sso ? 1 : 0.5,
    status: sso ? 'pass' : 'warn',
    detail: sso
      ? 'People sign in with your identity provider; leavers lose access there.'
      : 'People have passwords of their own at DNB.',
    nextStep: sso ? undefined : 'Connect your identity provider (Okta, Entra ID, Google…) under Identity providers.',
    href: '/admin/identity-providers',
  });

  const breakGlass = await n(
    `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND deleted_at IS NULL AND (break_glass_used_at IS NULL OR break_glass_used_at <= break_glass_sealed_at)`,
  );
  const opened = breakGlass
    ? 0
    : await n(
        `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND deleted_at IS NULL`,
      );
  add({
    key: 'emergency',
    title: 'Emergency access prepared',
    weight: 3,
    credit: breakGlass ? 1 : 0.5,
    status: breakGlass ? 'pass' : 'warn',
    detail: breakGlass
      ? 'A sealed emergency account is ready for when single sign-on is down.'
      : opened
        ? 'The emergency account was used and not sealed again: whoever used it still knows its credentials.'
        : 'There is no emergency account for an identity-provider outage.',
    nextStep: breakGlass
      ? undefined
      : opened
        ? 'Reseal it under Settings → Emergency access, and store the new credentials safely offline.'
        : 'Create one under Settings → Emergency access and store it safely offline.',
    href: '/admin/settings',
  });

  const sinks = await n(
    `SELECT count(*)::int AS n FROM audit_sinks WHERE tenant_id = $1 AND log = 'organization' AND enabled`,
  );
  const arriving = await n(
    `SELECT count(*)::int AS n FROM audit_sinks WHERE tenant_id = $1 AND log = 'organization' AND enabled AND failures = 0`,
  );
  add({
    key: 'audit_stream',
    title: 'Audit log kept elsewhere too',
    weight: 2,
    credit: arriving ? 1 : 0.5,
    status: arriving ? 'pass' : 'warn',
    detail: arriving
      ? 'The audit log is streamed to another system as it happens.'
      : sinks
        ? 'The audit log should go to another system, but nothing arrives there now.'
        : 'The audit log lives only in DNB.',
    nextStep: arriving
      ? undefined
      : sinks
        ? 'See the error under Audit log → Stream to your SIEM.'
        : 'Stream it to your SIEM or log store under Audit log → Stream to your SIEM.',
    href: '/admin/audit',
  });

  const agents = await n(
    `SELECT count(*)::int AS n FROM agents WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'active'`,
  );
  const bearer = await n(
    `SELECT count(*)::int AS n FROM agents WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'active' AND NOT require_dpop`,
  );
  if (agents) {
    add({
      key: 'agents_dpop',
      title: 'AI agent tokens bound to their key',
      weight: 2,
      credit: share(bearer, agents),
      detail: bearer
        ? `${plural(bearer, 'AI agent')} ${verb(bearer, 'accepts', 'accept')} tokens without proof of their key; a stolen token works for anyone.`
        : 'Every AI agent proves its key with each request.',
      nextStep: bearer ? 'Turn on "Require the agent\'s own key" for each agent once it supports it.' : undefined,
      href: '/admin/agents',
    });
  }

  if (opts.installation) {
    const b = await backupStatus(db, d.config.backupMaxAgeHours, now);
    if (b)
      add({
        key: 'backups',
        title: 'Database backups',
        weight: 10,
        credit: b.stale || (b.lastRun && !b.lastRun.ok) ? 0 : 1,
        detail: b.stale
          ? `No successful backup in the last ${b.maxAgeHours} h.`
          : b.lastRun && !b.lastRun.ok
            ? 'The last backup failed.'
            : 'Backups are recent and the last one worked.',
        nextStep:
          b.stale || (b.lastRun && !b.lastRun.ok)
            ? 'See the reason on the Overview page and fix the backup service.'
            : undefined,
        href: '/admin',
      });
    const u = await updateStatus(db, d.config, now);
    if (u.supported !== null || u.advisories.length) {
      const vulnerable = u.advisories.length > 0;
      add({
        key: 'version',
        title: 'Running a safe version',
        weight: 10,
        credit: vulnerable ? 0 : u.supported === false || u.information?.stale ? 0.5 : 1,
        detail: vulnerable
          ? `Version ${u.version} has known vulnerabilities.`
          : u.supported === false
            ? `Version ${u.version} is no longer supported.`
            : u.information?.stale
              ? `No known vulnerabilities, but the release information is ${u.information.ageDays} days old and may miss one.`
              : `Version ${u.version} has no known vulnerabilities.`,
        nextStep:
          vulnerable || u.supported === false
            ? `Upgrade${u.latest ? ` to ${u.latest}` : ''}: see Settings → Version and updates.`
            : u.information?.stale
              ? 'Import the current release information under Settings → Version and updates.'
              : undefined,
        href: '/admin/settings',
      });
    }
  }

  const total = checks.reduce((a, c) => a + c.weight, 0);
  const score = Math.round((100 * checks.reduce((a, c) => a + c.weight * c.credit, 0)) / total);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  // Most to gain first.
  checks.sort((a, b) => b.weight * (1 - b.credit) - a.weight * (1 - a.credit));
  return { score, grade, checks, computedAt: now.toISOString() };
}
