import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, isReservedEmail, requirePerm, route, safeName } from '../lib/http.ts';
import { ALERT_CATEGORIES, alertRecipients, auditHead, deliverAlerts, startEmailAlerts, tellFormer, type AlertCategory, type ChannelRow } from '../services/alerts.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { loadEmailSettings, resolveMailServer, sendEmail, testMessage, type EmailSettingsRow } from '../services/email.ts';

const address = z.string().trim().email('Enter an email address').max(254).refine((v) => !isReservedEmail(v), 'Reserved domain');
const settingsBody = z.object({
  host: z.string().trim().toLowerCase().max(253).regex(/^[a-z0-9]([a-z0-9.:-]*[a-z0-9])?$/, 'Enter a server name only, e.g. smtp.example.com'),
  port: z.number().int().min(1).max(65535),
  security: z.enum(['starttls', 'tls', 'none']),
  username: safeName(320).or(z.literal('')).default(''),
  password: z.string().min(1).max(1000).optional(),
  fromAddress: address,
  fromName: safeName(80),
});
const alertsBody = z.object({
  enabled: z.boolean(),
  toAdmins: z.boolean(),
  extraRecipients: z.array(address).max(10),
  categories: z.array(z.enum(ALERT_CATEGORIES)).min(1, 'Choose at least one kind of alert').max(ALERT_CATEGORIES.length),
});

/** Settings → Email (the organization's mail server) and Settings → Alerts. */
export default async function emailRoutes(app: FastifyInstance) {
  const { db, audit, config, keys } = app.deps;
  /** The whole row, as it is before a change: how the people who got alerts until now are told (tellFormer). */
  const emailChannel = (tenantId: string) => db.one<ChannelRow>(`SELECT * FROM alert_channels WHERE tenant_id = $1 AND kind = 'email'`, [tenantId]);

  route(app, { method: 'GET', url: '/api/settings/email', summary: 'Outgoing mail server of this organization (never the password)', tag: 'Settings', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const s = await loadEmailSettings(db, a.tenantId);
    if (!s) return { configured: false };
    return {
      configured: true, host: s.host, port: s.port, security: s.security, username: s.username ?? '', hasPassword: !!s.password_enc, fromAddress: s.from_address, fromName: s.from_name,
      lastSuccessAt: s.last_success_at, lastError: s.last_error, lastErrorAt: s.last_error_at,
    };
  });

  route(app, { method: 'PUT', url: '/api/settings/email', summary: 'Set the outgoing mail server (invitations and alerts)', tag: 'Settings', permission: 'settings:write', body: settingsBody, rateLimit: { max: 30, timeWindow: '1 minute' } }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'settings:write');
    denyInEmergencySession(a, 'change the mail server');
    requireRecentStrongAuth(a, 'changing the mail server');   // it carries identity codes and invitations
    const username = body.username || null;
    if (!username && body.password) throw new AppError('VALIDATION_FAILED', 'Enter the username for this password.', { fields: [{ path: 'username', message: 'Required with a password' }] });
    if (username && body.security === 'none') throw new AppError('VALIDATION_FAILED', 'A username and password are only sent over an encrypted connection.', { fields: [{ path: 'security', message: 'Choose STARTTLS or TLS' }] });
    await resolveMailServer(config, body);
    const entered = body.password ? await keys.encrypt(a.tenantId, 'email.password', body.password) : null;
    const channel = await emailChannel(a.tenantId);
    const former = await db.tx(async (t) => {
      // A stored password belongs to the server and account it was entered for: otherwise anyone who may edit
      // settings could point it at their own server and receive it. Checked on the locked row, so two admins
      // saving at once can't combine one server with the other's password.
      const cur = await t.one<EmailSettingsRow>(`SELECT * FROM email_settings WHERE tenant_id = $1 FOR UPDATE`, [a.tenantId]);
      const keep = !!cur?.password_enc && cur.host === body.host && cur.port === body.port && cur.username === username;
      if (username && !entered && !keep) throw new AppError('VALIDATION_FAILED', cur?.password_enc ? 'Enter the password again: it was saved for another server or username.' : 'Enter the password.', { fields: [{ path: 'password', message: 'Required' }] });
      const password = username ? entered ?? cur!.password_enc : null;
      // The status is about the saved settings: after a change it is unknown until the next email.
      await t.query(`INSERT INTO email_settings (tenant_id, host, port, security, username, password_enc, from_address, from_name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                     ON CONFLICT (tenant_id) DO UPDATE SET host = $2, port = $3, security = $4, username = $5, password_enc = $6, from_address = $7, from_name = $8, last_success_at = NULL, last_error = NULL, last_error_at = NULL, updated_at = now()`,
        [a.tenantId, body.host, body.port, body.security, username, password, body.fromAddress, body.fromName]);
      if (!cur) await startEmailAlerts(t, a.tenantId);
      // New server details: try waiting alerts now instead of after the back-off.
      else await t.query(`UPDATE alert_channels SET next_attempt_at = now() WHERE tenant_id = $1 AND kind = 'email' AND failures > 0`, [a.tenantId]);
      await audit.record({ ...auditBase(req), action: cur ? 'email.settings_changed' : 'email.settings_added', result: 'success', details: { host: body.host, port: body.port, security: body.security, username, fromAddress: body.fromAddress, fromName: body.fromName, newSignIn: !!entered } }, t);
      return cur;
    });
    if (former && (former.host !== body.host || former.port !== body.port || former.username !== username)) tellFormer(app.deps, channel, { action: 'email.settings_changed', actor_label: a.email, target_label: null, source_ip: req.clientIp }, former);
    return { ok: true };
  });

  route(app, { method: 'DELETE', url: '/api/settings/email', summary: 'Remove the mail server: no more invitation emails or alerts', tag: 'Settings', permission: 'settings:write' }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    denyInEmergencySession(a, 'change the mail server');
    requireRecentStrongAuth(a, 'changing the mail server');   // it carries identity codes and invitations
    const channel = await emailChannel(a.tenantId);
    const gone = await db.one<EmailSettingsRow>(`DELETE FROM email_settings WHERE tenant_id = $1 RETURNING *`, [a.tenantId]);
    if (!gone) throw notFound('Mail server');
    await audit.record({ ...auditBase(req), action: 'email.settings_removed', result: 'success' });
    tellFormer(app.deps, channel, { action: 'email.settings_removed', actor_label: a.email, target_label: null, source_ip: req.clientIp }, gone);
    return { ok: true };
  });

  route(app, { method: 'POST', url: '/api/settings/email/test', summary: 'Send a test email to yourself', tag: 'Settings', permission: 'settings:write', rateLimit: { max: 10, timeWindow: '1 minute' } }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    denyInEmergencySession(a, 'send a test email');
    const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
    const r = await sendEmail(app.deps, a.tenantId, 'test', testMessage({ to: a.email, organization: org?.name ?? '', consoleUrl: config.webOrigin }));
    if (!r) throw new AppError('CONFLICT', 'Save the mail server first.');
    await audit.record({ ...auditBase(req), action: 'email.test_sent', result: r.ok ? 'success' : 'failure', reason: r.ok ? undefined : r.error });
    return r.ok ? { ok: true, message: `Sent to ${a.email}. Check the inbox and the spam folder.` } : { ok: false, message: r.error };
  });

  // ---- Alerts -------------------------------------------------------------------------------------
  type Channel = { enabled: boolean; to_admins: boolean; extra_recipients: string[]; categories: AlertCategory[]; last_delivery_at: Date | null; last_error: string | null };
  const loadChannel = (tenantId: string) => db.one<Channel>(`SELECT enabled, to_admins, extra_recipients, categories, last_delivery_at, last_error FROM alert_channels WHERE tenant_id = $1 AND kind = 'email'`, [tenantId]);

  route(app, { method: 'GET', url: '/api/settings/alerts', summary: 'Security alerts by email: what is sent and to whom', tag: 'Settings', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const c = await loadChannel(a.tenantId) ?? { enabled: false, to_admins: true, extra_recipients: [], categories: [...ALERT_CATEGORIES], last_delivery_at: null, last_error: null };
    return {
      emailConfigured: !!await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId]),
      enabled: c.enabled, toAdmins: c.to_admins, extraRecipients: c.extra_recipients, categories: c.categories, admins: await alertRecipients(db, a.tenantId),
      backupsMonitored: config.backupMaxAgeHours > 0, lastDeliveryAt: c.last_delivery_at, lastError: c.last_error,
    };
  });

  route(app, { method: 'PUT', url: '/api/settings/alerts', summary: 'Choose which alerts are emailed and to whom', tag: 'Settings', permission: 'settings:write', body: alertsBody }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'settings:write');
    denyInEmergencySession(a, 'change alerts');
    requireRecentStrongAuth(a, 'changing alerts');
    if (!await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId])) throw new AppError('CONFLICT', 'Set up the mail server first.');
    if (body.enabled && !body.toAdmins && body.extraRecipients.length === 0) throw new AppError('VALIDATION_FAILED', 'Choose who gets the alerts.', { fields: [{ path: 'extraRecipients', message: 'Add an address, or send alerts to administrators' }] });
    const extra = [...new Set(body.extraRecipients.map((x) => x.toLowerCase()))]; const categories = [...new Set(body.categories)];
    const running = await db.one<{ id: string }>(`SELECT id FROM alert_channels WHERE tenant_id = $1 AND kind = 'email' AND enabled`, [a.tenantId]);
    if (running) { await db.query(`UPDATE alert_channels SET next_attempt_at = now() WHERE id = $1`, [running.id]); await deliverAlerts(app.deps, running.id).catch(() => null); }          // what still waits for the pause goes to those who got them so far
    const before = await loadChannel(a.tenantId); const former = await emailChannel(a.tenantId);
    await db.tx(async (t) => {
      if (!before) await startEmailAlerts(t, a.tenantId);
      // Turned on again: from now on, not everything that happened while alerts were off.
      const head = body.enabled && !before?.enabled ? await auditHead(t, a.tenantId) : null;
      await t.query(`UPDATE alert_channels SET enabled = $2, to_admins = $3, extra_recipients = $4, categories = $5, cursor_seq = COALESCE($6::bigint, cursor_seq), last_error = NULL, next_attempt_at = now(), updated_at = now()
                      WHERE tenant_id = $1 AND kind = 'email'`, [a.tenantId, body.enabled, body.toAdmins, extra, categories, head]);
      await audit.record({ ...auditBase(req), action: before?.enabled && !body.enabled ? 'alerts.turned_off' : 'alerts.settings_changed', result: 'success', details: { from: before && { enabled: before.enabled, toAdmins: before.to_admins, extraRecipients: before.extra_recipients, categories: before.categories }, to: { enabled: body.enabled, toAdmins: body.toAdmins, extraRecipients: extra, categories } } }, t);
    });
    const fewer = !!before && ((before.to_admins && !body.toAdmins) || before.extra_recipients.some((x) => !extra.includes(x.toLowerCase())) || !categories.includes('monitoring'));
    if (!body.enabled || fewer) tellFormer(app.deps, former, { action: body.enabled ? 'alerts.settings_changed' : 'alerts.turned_off', actor_label: a.email, target_label: null, source_ip: req.clientIp });
    return { ok: true };
  });
}
