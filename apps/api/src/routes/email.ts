import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, isReservedEmail, requirePerm, route, safeName } from '../lib/http.ts';
import { assertSeen, fingerprint, seen } from '../lib/seen.ts';
import {
  ALERT_CATEGORIES,
  alertRecipients,
  auditHead,
  deliverAlerts,
  sendWaitingAlerts,
  startEmailAlerts,
  tellFormer,
  type AlertCategory,
  type ChannelRow,
} from '../services/alerts.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { MAIL_PROVIDERS, readGoogleKey } from '../services/mailToken.ts';
import {
  EMAIL_COLUMNS,
  loadEmailSettings,
  resolveMailServer,
  sendEmail,
  testMessage,
  type EmailSettingsRow,
} from '../services/email.ts';

const address = z
  .string()
  .trim()
  .email('Enter an email address')
  .max(254)
  .refine((v) => !isReservedEmail(v), 'Reserved domain');
/** Who the mail server lets in: a mailbox with a password, or an app of the organization's own at Microsoft 365 or Google. */
const settingsBody = z.object({
  auth: z.enum(['password', 'microsoft', 'google']).default('password'),
  /** Microsoft and Google: their servers are known, and nothing else gets the token. */
  host: z
    .string()
    .trim()
    .toLowerCase()
    .max(253)
    .regex(/^[a-z0-9]([a-z0-9.:-]*[a-z0-9])?$/, 'Enter a server name only, e.g. smtp.example.com')
    .optional(),
  port: z.number().int().min(1).max(65535).optional(),
  security: z.enum(['starttls', 'tls', 'none']).optional(),
  username: safeName(320).or(z.literal('')).default(''),
  /** The password; for Microsoft the client secret, for Google the key file of the service account. */
  password: z.string().min(1).max(10_000).optional(),
  tenant: z.uuid('The Entra tenant is its ID, like 1a2b3c4d-…').optional(),
  clientId: z.uuid('The application (client) ID, like 1a2b3c4d-…').optional(),
  fromAddress: address,
  fromName: safeName(80),
  seen,
});
const alertsBody = z.object({
  enabled: z.boolean(),
  toAdmins: z.boolean(),
  extraRecipients: z.array(address).max(10),
  categories: z
    .array(z.enum(ALERT_CATEGORIES))
    .min(1, 'Choose at least one kind of alert')
    .max(ALERT_CATEGORIES.length),
  seen,
});
const mailSeen = (s: EmailSettingsRow | undefined) =>
  fingerprint(
    s
      ? [s.auth, s.directory_id, s.application_id, s.host, s.port, s.security, s.username, s.from_address, s.from_name]
      : null,
  );
const alertsSeen = (
  c: { enabled: boolean; to_admins: boolean; extra_recipients: string[]; categories: string[] } | undefined,
) =>
  fingerprint(
    c ? [c.enabled, c.to_admins, c.extra_recipients, [...c.categories].sort((x, y) => x.localeCompare(y))] : null,
  );

/** The server to use, and that everything needed is there. */
function mailServer(b: z.infer<typeof settingsBody>) {
  const missing = (path: string, message: string) =>
    new AppError('VALIDATION_FAILED', message, { fields: [{ path, message }] });
  if (b.auth === 'password') {
    if (!b.host) throw missing('host', 'Enter the mail server.');
    if (!b.port) throw missing('port', 'Enter the port.');
    if (b.password && b.password.length > 1000) throw missing('password', 'This is too long for a password.');
    return { ...b, host: b.host, port: b.port, security: b.security ?? ('starttls' as const) };
  }
  if (!b.username) throw missing('username', 'Enter the mailbox that sends.');
  if (b.auth === 'microsoft' && !b.tenant) throw missing('tenant', 'Enter the Entra tenant ID.');
  if (b.auth === 'microsoft' && !b.clientId) throw missing('clientId', 'Enter the application (client) ID.');
  const { host, port, security } = MAIL_PROVIDERS[b.auth];
  return { ...b, host, port, security };
}

/** Settings → Email (the organization's mail server) and Settings → Alerts. */
export default async function emailRoutes(app: FastifyInstance) {
  const { db, audit, config, keys } = app.deps;
  /** The whole row, as it is before a change: how the people who got alerts until now are told (tellFormer). */
  const emailChannel = (tenantId: string) =>
    db.one<ChannelRow>(`SELECT * FROM alert_channels WHERE tenant_id = $1 AND kind = 'email'`, [tenantId]);

  route(
    app,
    {
      method: 'GET',
      url: '/api/settings/email',
      summary: 'Outgoing mail server of this organization (never the password)',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const s = await loadEmailSettings(db, a.tenantId);
      if (!s) return { configured: false, seen: mailSeen(undefined) };
      return {
        configured: true,
        auth: s.auth,
        tenant: s.directory_id,
        clientId: s.application_id,
        host: s.host,
        port: s.port,
        security: s.security,
        username: s.username ?? '',
        hasPassword: !!s.password_enc,
        fromAddress: s.from_address,
        fromName: s.from_name,
        lastSuccessAt: s.last_success_at,
        lastError: s.last_error,
        lastErrorAt: s.last_error_at,
        seen: mailSeen(s),
      };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/settings/email',
      summary: 'Set the outgoing mail server (invitations and alerts)',
      tag: 'Settings',
      permission: 'settings:write',
      body: settingsBody,
      rateLimit: { max: 30, timeWindow: '1 minute' },
    },
    async (req, _r, { body: sent }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change the mail server');
      requireRecentStrongAuth(a, 'changing the mail server'); // it carries identity codes and invitations
      const body = mailServer(sent);
      const oauth = body.auth !== 'password';
      const google = body.auth === 'google' && body.password ? readGoogleKey(body.password) : null;
      const username = body.username || null;
      assertSeen(body.seen, mailSeen(await loadEmailSettings(db, a.tenantId))); // before anything is sent through the old one
      if (!username && body.password)
        throw new AppError('VALIDATION_FAILED', 'Enter the username for this password.', {
          fields: [{ path: 'username', message: 'Required with a password' }],
        });
      if (username && body.security === 'none')
        throw new AppError('VALIDATION_FAILED', 'A username and password are only sent over an encrypted connection.', {
          fields: [{ path: 'security', message: 'Choose STARTTLS or TLS' }],
        });
      await resolveMailServer(config, body);
      const entered = body.password
        ? await keys.encrypt(a.tenantId, 'email.password', google ? JSON.stringify(google) : body.password)
        : null;
      const channel = await emailChannel(a.tenantId);
      const old = await db.one<EmailSettingsRow>(`SELECT ${EMAIL_COLUMNS} FROM email_settings WHERE tenant_id = $1`, [
        a.tenantId,
      ]);
      /**
       * Will mail go another way from now on? Whatever decides if it arrives counts, not only the server's name: with a wrong password
       * on the same server alerts would just stop, and those who got them would never hear of it.
       */
      const anotherWay = (was: EmailSettingsRow) =>
        !!entered ||
        was.auth !== body.auth ||
        was.host !== body.host ||
        was.port !== body.port ||
        was.security !== body.security ||
        was.username !== username ||
        was.from_address !== body.fromAddress ||
        (body.auth === 'microsoft' && (was.directory_id !== body.tenant || was.application_id !== body.clientId));
      if (channel?.enabled && !channel.failures && old && anotherWay(old))
        await sendWaitingAlerts(app.deps, channel.id);
      const former = await db.tx(async (t) => {
        // A stored password belongs to the server and account it was entered for: otherwise anyone who may edit
        // settings could point it at their own server and receive it. Checked on the locked row, so two admins
        // saving at once can't combine one server with the other's password.
        const cur = await t.one<EmailSettingsRow>(
          `SELECT ${EMAIL_COLUMNS} FROM email_settings WHERE tenant_id = $1 FOR UPDATE`,
          [a.tenantId],
        );
        assertSeen(body.seen, mailSeen(cur));
        // For Microsoft and Google it belongs to the app, and goes only to their sign-in: another mailbox may use it.
        const client =
          body.auth === 'microsoft'
            ? body.clientId!
            : body.auth === 'google'
              ? (google?.client_email ?? cur?.application_id ?? null)
              : null;
        const tenant = body.auth === 'microsoft' ? body.tenant! : null;
        const keep =
          !!cur?.password_enc &&
          cur.auth === body.auth &&
          (oauth
            ? cur.application_id === client && cur.directory_id === tenant
            : cur.host === body.host && cur.port === body.port && cur.username === username);
        if (username && !entered && !keep)
          throw new AppError(
            'VALIDATION_FAILED',
            oauth
              ? body.auth === 'google'
                ? 'Paste the key file of the service account.'
                : 'Enter the client secret.'
              : cur?.password_enc
                ? 'Enter the password again: it was saved for another server or username.'
                : 'Enter the password.',
            { fields: [{ path: 'password', message: 'Required' }] },
          );
        const password = username ? (entered ?? cur!.password_enc) : null;
        // The status is about the saved settings: after a change it is unknown until the next email.
        await t.query(
          `INSERT INTO email_settings (tenant_id, host, port, security, username, password_enc, from_address, from_name, auth, oauth_tenant, oauth_client) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
                     ON CONFLICT (tenant_id) DO UPDATE SET host = $2, port = $3, security = $4, username = $5, password_enc = $6, from_address = $7, from_name = $8, auth = $9, oauth_tenant = $10, oauth_client = $11, last_success_at = NULL, last_error = NULL, last_error_at = NULL, updated_at = now()`,
          [
            a.tenantId,
            body.host,
            body.port,
            body.security,
            username,
            password,
            body.fromAddress,
            body.fromName,
            body.auth,
            tenant,
            client,
          ],
        );
        if (!cur) await startEmailAlerts(t, a.tenantId);
        // New server details: try waiting alerts now instead of after the back-off.
        else
          await t.query(
            `UPDATE alert_channels SET next_attempt_at = now() WHERE tenant_id = $1 AND kind = 'email' AND failures > 0`,
            [a.tenantId],
          );
        await audit.record(
          {
            ...auditBase(req),
            action: cur ? 'email.settings_changed' : 'email.settings_added',
            result: 'success',
            details: {
              ...(oauth ? { auth: body.auth, clientId: client } : {}),
              host: body.host,
              port: body.port,
              security: body.security,
              username,
              fromAddress: body.fromAddress,
              fromName: body.fromName,
              newSignIn: !!entered,
            },
          },
          t,
        );
        return cur;
      });
      if (former && anotherWay(former))
        tellFormer(
          app.deps,
          channel,
          { action: 'email.settings_changed', actor_label: a.email, target_label: null, source_ip: req.clientIp },
          former,
        );
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/settings/email',
      summary: 'Remove the mail server: no more invitation emails or alerts',
      tag: 'Settings',
      permission: 'settings:write',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change the mail server');
      requireRecentStrongAuth(a, 'changing the mail server'); // it carries identity codes and invitations
      const channel = await emailChannel(a.tenantId);
      if (channel?.enabled && !channel.failures) await sendWaitingAlerts(app.deps, channel.id);
      const gone = await db.one<EmailSettingsRow>(
        `DELETE FROM email_settings WHERE tenant_id = $1 RETURNING ${EMAIL_COLUMNS}`,
        [a.tenantId],
      );
      if (!gone) throw notFound('Mail server');
      await audit.record({ ...auditBase(req), action: 'email.settings_removed', result: 'success' });
      tellFormer(
        app.deps,
        channel,
        { action: 'email.settings_removed', actor_label: a.email, target_label: null, source_ip: req.clientIp },
        gone,
      );
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/email/test',
      summary: 'Send a test email to yourself',
      tag: 'Settings',
      permission: 'settings:write',
      rateLimit: { max: 10, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'send a test email');
      const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
      const r = await sendEmail(
        app.deps,
        a.tenantId,
        'test',
        testMessage({ to: a.email, organization: org?.name ?? '', consoleUrl: config.webOrigin }),
      );
      if (!r) throw new AppError('CONFLICT', 'Save the mail server first.');
      await audit.record({
        ...auditBase(req),
        action: 'email.test_sent',
        result: r.ok ? 'success' : 'failure',
        reason: r.ok ? undefined : r.error,
      });
      return r.ok
        ? { ok: true, message: `Sent to ${a.email}. Check the inbox and the spam folder.` }
        : { ok: false, message: r.error };
    },
  );

  // ---- Alerts -------------------------------------------------------------------------------------
  type Channel = {
    enabled: boolean;
    to_admins: boolean;
    extra_recipients: string[];
    categories: AlertCategory[];
    last_delivery_at: Date | null;
    last_error: string | null;
  };
  const loadChannel = (tenantId: string) =>
    db.one<Channel>(
      `SELECT enabled, to_admins, extra_recipients, categories, last_delivery_at, last_error FROM alert_channels WHERE tenant_id = $1 AND kind = 'email'`,
      [tenantId],
    );

  route(
    app,
    {
      method: 'GET',
      url: '/api/settings/alerts',
      summary: 'Security alerts by email: what is sent and to whom',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const saved = await loadChannel(a.tenantId);
      const c = saved ?? {
        enabled: false,
        to_admins: true,
        extra_recipients: [],
        categories: [...ALERT_CATEGORIES],
        last_delivery_at: null,
        last_error: null,
      };
      return {
        emailConfigured: !!(await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId])),
        enabled: c.enabled,
        toAdmins: c.to_admins,
        extraRecipients: c.extra_recipients,
        categories: c.categories,
        admins: await alertRecipients(db, a.tenantId),
        backupsMonitored: config.backupMaxAgeHours > 0,
        lastDeliveryAt: c.last_delivery_at,
        lastError: c.last_error,
        seen: alertsSeen(saved),
      };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/settings/alerts',
      summary: 'Choose which alerts are emailed and to whom',
      tag: 'Settings',
      permission: 'settings:write',
      body: alertsBody,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change alerts');
      requireRecentStrongAuth(a, 'changing alerts');
      if (!(await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId])))
        throw new AppError('CONFLICT', 'Set up the mail server first.');
      if (body.enabled && !body.toAdmins && body.extraRecipients.length === 0)
        throw new AppError('VALIDATION_FAILED', 'Choose who gets the alerts.', {
          fields: [{ path: 'extraRecipients', message: 'Add an address, or send alerts to administrators' }],
        });
      const extra = [...new Set(body.extraRecipients.map((x) => x.toLowerCase()))];
      const categories = [...new Set(body.categories)];
      assertSeen(body.seen, alertsSeen(await loadChannel(a.tenantId)));
      const running = await db.one<{ id: string }>(
        `SELECT id FROM alert_channels WHERE tenant_id = $1 AND kind = 'email' AND enabled`,
        [a.tenantId],
      );
      if (running) {
        await db.query(`UPDATE alert_channels SET next_attempt_at = now() WHERE id = $1`, [running.id]);
        await deliverAlerts(app.deps, running.id).catch(() => null);
      } // what still waits for the pause goes to those who got them so far
      const before = await loadChannel(a.tenantId);
      const former = await emailChannel(a.tenantId);
      await db.tx(async (t) => {
        if (!before) await startEmailAlerts(t, a.tenantId);
        else
          assertSeen(
            body.seen,
            alertsSeen(
              await t.one<Channel>(`SELECT * FROM alert_channels WHERE tenant_id = $1 AND kind = 'email' FOR UPDATE`, [
                a.tenantId,
              ]),
            ),
          );
        // Turned on again: from now on, not everything that happened while alerts were off.
        const head = body.enabled && !before?.enabled ? await auditHead(t, a.tenantId) : null;
        await t.query(
          `UPDATE alert_channels SET enabled = $2, to_admins = $3, extra_recipients = $4, categories = $5, cursor_seq = COALESCE($6::bigint, cursor_seq), last_error = NULL, next_attempt_at = now(), updated_at = now()
                      WHERE tenant_id = $1 AND kind = 'email'`,
          [a.tenantId, body.enabled, body.toAdmins, extra, categories, head],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: before?.enabled && !body.enabled ? 'alerts.turned_off' : 'alerts.settings_changed',
            result: 'success',
            details: {
              from: before && {
                enabled: before.enabled,
                toAdmins: before.to_admins,
                extraRecipients: before.extra_recipients,
                categories: before.categories,
              },
              to: { enabled: body.enabled, toAdmins: body.toAdmins, extraRecipients: extra, categories },
            },
          },
          t,
        );
      });
      const fewer =
        !!before &&
        ((before.to_admins && !body.toAdmins) ||
          before.extra_recipients.some((x) => !extra.includes(x.toLowerCase())) ||
          !categories.includes('monitoring'));
      if (!body.enabled || fewer)
        tellFormer(app.deps, former, {
          action: body.enabled ? 'alerts.settings_changed' : 'alerts.turned_off',
          actor_label: a.email,
          target_label: null,
          source_ip: req.clientIp,
        });
      return { ok: true };
    },
  );
}
