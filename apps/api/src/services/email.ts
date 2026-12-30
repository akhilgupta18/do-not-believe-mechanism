import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import nodemailer from 'nodemailer';
import type { AppDeps } from '../app.ts';
import type { Config } from '../config.ts';
import { AppError } from '../lib/errors.ts';
import { isPrivateAddress } from '../lib/ssrf.ts';
import { forgetMailTokens, mailToken, MailTokenError, type MailAuth } from './mailToken.ts';

/**
 * Outgoing email through the organization's own mail server (SMTP).
 *
 *  - The server is entered by an admin, so the same rules as for other outbound connections apply: standard
 *    mail ports, public addresses only (checked on the address we then connect to, so DNS rebinding can't
 *    reach an internal host), TLS with a verified certificate. A mail relay inside the operator's own network
 *    must be allowed by the operator: DNB_SMTP_ALLOWED_HOSTS.
 *  - Sending is bounded in time and never throws: callers always have another way (the link on screen, retries).
 */
export type MailSecurity = 'starttls' | 'tls' | 'none';
/** What is read of the settings: the two ids under the names Microsoft gives them. They are public, no secrets. */
export const EMAIL_COLUMNS = '*, oauth_tenant AS directory_id, oauth_client AS application_id';
export interface EmailSettingsRow {
  tenant_id: string;
  host: string;
  port: number;
  security: MailSecurity;
  username: string | null;
  password_enc: string | null;
  from_address: string;
  from_name: string;
  last_success_at: Date | null;
  last_error: string | null;
  last_error_at: Date | null;
  auth: MailAuth;
  directory_id: string | null;
  application_id: string | null;
}
export interface Message {
  to: string[];
  subject: string;
  text: string;
  html: string;
}
/** `recipientRefused`: the server works, it just doesn't accept these addresses. */
export type SendResult = { ok: true; rejected: string[] } | { ok: false; error: string; recipientRefused?: boolean };

const MAIL_PORTS = [25, 465, 587, 2525];
/** Changed in tests. */
export const sending = { timeoutMs: 20_000 };

/** The operator allowed this internal relay: an entry is "host" (standard mail ports) or "host:port". */
export function isAllowedRelay(config: Pick<Config, 'smtpAllowedHosts'>, host: string, port: number): boolean {
  const h = host.toLowerCase();
  return (
    config.smtpAllowedHosts.includes(`${h}:${port}`) ||
    (MAIL_PORTS.includes(port) && config.smtpAllowedHosts.includes(h))
  );
}

/** Check the server against the rules above and return the address to connect to. */
export async function resolveMailServer(
  config: Pick<Config, 'smtpAllowedHosts'>,
  s: { host: string; port: number; security: MailSecurity },
): Promise<string> {
  const allowed = isAllowedRelay(config, s.host, s.port);
  const bad = (path: string, message: string) =>
    new AppError('VALIDATION_FAILED', message, { fields: [{ path, message }] });
  if (!allowed && !MAIL_PORTS.includes(s.port)) throw bad('port', `Use a mail port: ${MAIL_PORTS.join(', ')}.`);
  if (!allowed && s.security === 'none')
    throw bad(
      'security',
      'An unencrypted connection is only possible to a mail relay your operator has allowed (DNB_SMTP_ALLOWED_HOSTS).',
    );
  const addrs = isIP(s.host)
    ? [{ address: s.host, family: isIP(s.host) }]
    : await lookup(s.host, { all: true }).catch(() => []);
  if (addrs.length === 0) throw bad('host', `Could not find ${s.host}. Check the server name.`);
  if (!allowed && addrs.some((a) => isPrivateAddress(a.address)))
    throw bad(
      'host',
      'This server has an internal address. Your operator must allow it first (DNB_SMTP_ALLOWED_HOSTS).',
    );
  return (addrs.find((a) => a.family === 4) ?? addrs[0]!).address;
}

/** What an admin can act on, without stack traces or long server output. */
function explain(e: unknown, oauth = false): string {
  const x = e as Error & { code?: string; response?: string; responseCode?: number };
  const said = x.response ? ` The server said: ${x.response.replace(/\s+/g, ' ').slice(0, 200)}` : '';
  if (x instanceof AppError || x instanceof MailTokenError) return x.message;
  if (x.code === 'EAUTH' && oauth)
    return `The mail server doesn't let DNB send from this mailbox yet. Check the permission of the app for this mailbox; a new one can take up to an hour.${said}`;
  if (x.code === 'EAUTH') return `The mail server refused the username or password.${said}`;
  if (x.code === 'EENVELOPE') return `The mail server refused the sender or the recipient.${said}`;
  if (x.code === 'ETIMEDOUT')
    return 'The mail server did not answer in time. Check the server name, port and encryption (port 465 uses TLS, 587 uses STARTTLS), and that outbound mail is not blocked by a firewall.';
  if (/wrong version number/i.test(x.message))
    return 'This port does not use TLS from the start. Choose STARTTLS (usually port 587), or the port for TLS (usually 465).';
  if (x.code === 'ETLS' || /certificate|SSL|TLS/i.test(x.message))
    return `No secure connection to the mail server: ${x.message.slice(0, 200)}`;
  return `${x.message.slice(0, 200)}${said}`;
}

export const loadEmailSettings = (db: AppDeps['db'], tenantId: string) =>
  db.one<EmailSettingsRow>(`SELECT ${EMAIL_COLUMNS} FROM email_settings WHERE tenant_id = $1`, [tenantId]);

/** Send one message (`former`: through a mail server that was just replaced). null = this organization has no mail server configured. */
export async function sendEmail(
  d: Pick<AppDeps, 'config' | 'db' | 'keys' | 'metrics'>,
  tenantId: string,
  kind: 'test' | 'invite' | 'alert' | 'account' | 'report',
  m: Message,
  former?: EmailSettingsRow,
): Promise<SendResult | null> {
  const s = former ?? (await loadEmailSettings(d.db, tenantId));
  if (!s) return null;
  let r: SendResult;
  let timer: NodeJS.Timeout | undefined;
  const stop = new AbortController();
  try {
    // The limit covers everything, the name lookup included: callers hold a request or a lease meanwhile.
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }));
        // And it stops: a message that is delivered after all, but reported as failed, would be sent again and again.
        stop.abort();
      }, sending.timeoutMs);
    });
    r = await Promise.race([deliver(d, s, m, stop.signal), late]);
  } catch (e) {
    const x = e as { code?: string; rejected?: unknown[] };
    r = {
      ok: false,
      error: explain(e, s.auth !== 'password'),
      recipientRefused: x.code === 'EENVELOPE' && (x.rejected?.length ?? 0) >= m.to.length,
    };
  } finally {
    clearTimeout(timer);
  }
  d.metrics.emails.inc({ kind, result: r.ok ? 'success' : 'failure' });
  if (former) return r; // replaced settings: the status is about the new ones
  // One mistyped address in an invitation says nothing about the server: keep its status.
  if (!r.ok && r.recipientRefused && kind === 'invite') return r;
  await d.db.query(
    r.ok
      ? `UPDATE email_settings SET last_success_at = now(), last_error = NULL, last_error_at = NULL WHERE tenant_id = $1 AND $2::text IS NULL`
      : `UPDATE email_settings SET last_error = $2, last_error_at = now() WHERE tenant_id = $1`,
    [tenantId, r.ok ? null : r.error],
  );
  return r;
}

async function deliver(
  d: Pick<AppDeps, 'config' | 'keys'>,
  s: EmailSettingsRow,
  m: Message,
  signal: AbortSignal,
): Promise<SendResult> {
  const secret =
    s.username && s.password_enc ? await d.keys.decrypt(s.tenant_id, 'email.password', s.password_enc) : null;
  // The provider's sign-in is a fixed public address: an internal one is never right (only tests have one).
  const auth =
    secret === null
      ? undefined
      : s.auth === 'password'
        ? { user: s.username!, pass: secret }
        : {
            type: 'OAuth2' as const,
            user: s.username!,
            accessToken: await mailToken(s, secret, d.config.allowPrivateIdpUrls),
          };
  const address = await resolveMailServer(d.config, s);
  const transport = nodemailer.createTransport({
    host: address,
    port: s.port, // the checked address; the certificate is verified for the name
    tls: { ...(isIP(s.host) ? {} : { servername: s.host }), minVersion: 'TLSv1.2' },
    secure: s.security === 'tls',
    requireTLS: s.security === 'starttls',
    ignoreTLS: s.security === 'none',
    auth,
    name: new URL(d.config.publicUrl).hostname, // EHLO name: not the container's
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
    disableFileAccess: true,
    disableUrlAccess: true,
  });
  try {
    signal.throwIfAborted();
    const info = await transport.sendMail({
      signal,
      from: { name: s.from_name, address: s.from_address },
      to: m.to.map((a) => ({ name: '', address: a })),
      subject: m.subject,
      text: m.text,
      html: m.html,
      headers: { 'Auto-Submitted': 'auto-generated', 'X-Auto-Response-Suppress': 'All' }, // no out-of-office replies
    });
    return { ok: true, rejected: (info.rejected ?? []).map(String) };
  } catch (e) {
    if ((e as { code?: string }).code === 'EAUTH') forgetMailTokens();
    throw e;
  } finally {
    transport.close();
  }
}

// ---- Message layout ------------------------------------------------------------------------------
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export interface Layout {
  title: string;
  intro: string[];
  /** An empty title leaves only the detail. */ items?: { title: string; detail: string }[];
  button?: { label: string; url: string };
  footer: string[];
}

/** The same content as plain text and as simple HTML (no images, no tracking, nothing loaded from elsewhere). */
export function layout(l: Layout): { text: string; html: string } {
  const text =
    [
      l.title,
      ...l.intro,
      ...(l.items ?? []).map((i) => (i.title ? `* ${i.title}\n  ${i.detail}` : i.detail)),
      ...(l.button ? [`${l.button.label}:\n${l.button.url}`] : []),
      `--\n${l.footer.join('\n')}`,
    ].join('\n\n') + '\n';
  const p = (s: string, style = '') => `<p style="margin:0 0 14px;${style}">${esc(s)}</p>`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(l.title)}</title></head>
<body style="margin:0;padding:24px;background:#f1f5f9;font:15px/1.5 -apple-system,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a">
<div style="max-width:560px;margin:0 auto;padding:28px;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px">
<h1 style="margin:0 0 14px;font-size:19px">${esc(l.title)}</h1>
${l.intro.map((s) => p(s)).join('\n')}
${(l.items ?? []).map((i) => `<div style="margin:0 0 12px;padding:10px 14px;border-left:3px solid #4f46e5;background:#f8fafc">${i.title ? `<strong>${esc(i.title)}</strong><br>` : ''}${esc(i.detail)}</div>`).join('\n')}
${
  l.button
    ? `<p style="margin:20px 0"><a href="${esc(l.button.url)}" style="display:inline-block;padding:10px 18px;border-radius:8px;background:#4f46e5;color:#ffffff;text-decoration:none">${esc(l.button.label)}</a></p>
<p style="margin:0 0 14px;font-size:12px;color:#475569;word-break:break-all">Or copy this address: ${esc(l.button.url)}</p>`
    : ''
}
${l.footer.map((s) => p(s, 'margin-bottom:4px;font-size:12px;color:#64748b')).join('\n')}
</div></body></html>`;
  return { text, html };
}

/** The invited person's name is not used: whoever may invite could put any text there and mail it to strangers. */
export function inviteMessage(o: {
  to: string;
  organization: string;
  inviter: string;
  url: string;
  days: number;
}): Message {
  return {
    to: [o.to],
    subject: `You're invited to ${o.organization}`,
    ...layout({
      title: `You're invited to ${o.organization}`,
      intro: [
        `${o.inviter} has invited you to ${o.organization}'s access portal, where you open your organization's private apps.`,
        `Use the link below to set up your account (${o.to}). It works once and expires in ${o.days} days.`,
      ],
      button: { label: 'Accept the invitation', url: o.url },
      footer: [
        'If you did not expect this invitation, ignore this email. Do not forward it: the link gives access to your account.',
      ],
    }),
  };
}

export function testMessage(o: { to: string; organization: string; consoleUrl: string }): Message {
  return {
    to: [o.to],
    subject: `Test email from ${o.organization}`,
    ...layout({
      title: 'Email works',
      intro: [
        `This is a test from ${o.organization}'s Do Not Believe console. Invitations and alerts will be sent the same way.`,
      ],
      footer: [`Sent from ${o.consoleUrl}`],
    }),
  };
}
