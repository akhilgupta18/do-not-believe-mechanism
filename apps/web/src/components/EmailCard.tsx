import { useEffect, useState, type FormEvent } from 'react';
import { Mail, Send, Trash2 } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, ConfirmDialog, Field, Input, Select, Skeleton, Switch, Textarea, useToast } from './ui';
import { ErrorBanner, FieldGroup, Notice } from './common';

type Security = 'starttls' | 'tls' | 'none';
interface EmailSettings {
  configured: boolean; host?: string; port?: number; security?: Security; username?: string; hasPassword?: boolean; fromAddress?: string; fromName?: string;
  lastSuccessAt?: string | null; lastError?: string | null; lastErrorAt?: string | null;
}
interface AlertSettings {
  emailConfigured: boolean; enabled: boolean; toAdmins: boolean; extraRecipients: string[]; categories: string[]; admins: string[];
  backupsMonitored: boolean; lastDeliveryAt: string | null; lastError: string | null;
}
const EMAIL_CHANGED = 'dnb:email-changed';
const EMPTY = { host: '', port: '587', security: 'starttls' as Security, username: '', password: '', fromAddress: '', fromName: '' };
const SECURITY = [
  { value: 'starttls', label: 'STARTTLS (usually port 587)' }, { value: 'tls', label: 'TLS (usually port 465)' }, { value: 'none', label: 'None (allowed internal relay only)' },
];

/** Settings → Email: the organization's own mail server, used for invitations and alerts. */
export function EmailCard() {
  const { can, session } = useSession();
  const canWrite = can('settings:write') && !session?.user?.breakGlass;
  const toast = useToast();
  const q = useApiQuery<EmailSettings>('/api/settings/email');
  const [f, setF] = useState(EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [test, setTest] = useState<{ ok: boolean; message: string } | null>(null);
  const [removing, setRemoving] = useState(false);
  const d = q.data;

  const reset = (v: EmailSettings | undefined) => setF(v?.configured
    ? { host: v.host!, port: String(v.port), security: v.security!, username: v.username ?? '', password: '', fromAddress: v.fromAddress!, fromName: v.fromName! } : EMPTY);
  const saved = JSON.stringify(d?.configured ? [d.host, String(d.port), d.security, d.username ?? '', d.fromAddress, d.fromName] : []);
  useEffect(() => { reset(d); }, [saved]); // only when the saved values change, not on every reload
  const dirty = !!f.password || JSON.stringify([f.host.trim(), f.port, f.security, f.username.trim(), f.fromAddress.trim(), f.fromName.trim()]) !== saved;
  const set = (k: keyof typeof EMPTY) => (e: { target: { value: string } }) => setF((v) => ({ ...v, [k]: e.target.value }));

  const save = async (ev: FormEvent) => {
    ev.preventDefault(); setBusy('save'); setErrors({}); setError(null); setTest(null);
    try {
      await http.put('/api/settings/email', { host: f.host.trim(), port: Number(f.port), security: f.security, username: f.username.trim(), password: f.password || undefined, fromAddress: f.fromAddress.trim(), fromName: f.fromName.trim() });
      setF((v) => ({ ...v, password: '' })); toast.success('Mail server saved', 'Send a test email to check it.');
      await q.reload(); window.dispatchEvent(new Event(EMAIL_CHANGED));
    } catch (e) { if (isApiError(e) && Object.keys(e.fields).length) setErrors(e.fields); else setError(e); } finally { setBusy(null); }
  };
  const sendTest = async () => {
    setBusy('test'); setTest(null); setError(null);
    try { setTest(await http.post<{ ok: boolean; message: string }>('/api/settings/email/test')); await q.reload(); } catch (e) { setError(e); } finally { setBusy(null); }
  };

  return (
    <Card id="email">
      <CardHeader title="Email" description="Your own mail server, used to send invitations and alerts. Without it, administrators copy invitation links by hand."
        actions={d?.configured ? (d.lastError ? <Badge tone="danger">Not working</Badge> : d.lastSuccessAt ? <Badge tone="success">Working</Badge> : <Badge tone="warning">Not tested</Badge>) : null} />
      <CardBody className="space-y-4">
        {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : !d ? <Skeleton className="h-24" /> : (
          <form onSubmit={save} className="space-y-4" noValidate>
            {error ? <ErrorBanner error={error} /> : null}
            {!d.configured && !canWrite && <Notice title="No mail server yet">A super admin can set one up.</Notice>}
            {(canWrite || d.configured) && <>
              <div className="grid gap-4 md:grid-cols-3">
                <Field label="Server" required error={errors.host} hint="The SMTP server of your mail provider."><Input value={f.host} onChange={set('host')} disabled={!canWrite} placeholder="smtp.example.com" maxLength={253} /></Field>
                <Field label="Encryption" error={errors.security}><Select value={f.security} disabled={!canWrite} options={SECURITY}
                  onChange={(e) => { const security = e.target.value as Security; setF((v) => ({ ...v, security, port: ['587', '465', '25'].includes(v.port) ? { starttls: '587', tls: '465', none: '25' }[security] : v.port })); }} /></Field>
                <Field label="Port" required error={errors.port}><Input type="number" min={1} max={65535} value={f.port} onChange={set('port')} disabled={!canWrite} /></Field>
                <Field label="Username" error={errors.username} hint="Leave empty if the server needs no sign-in."><Input value={f.username} onChange={set('username')} disabled={!canWrite} autoComplete="off" maxLength={320} /></Field>
                <Field label="Password" error={errors.password} hint={d.hasPassword ? 'Saved. Leave empty to keep it.' : 'Use an app password or a send-only account, never a person\'s own mailbox password. Stored encrypted.'}><Input type="password" value={f.password} onChange={set('password')} disabled={!canWrite} autoComplete="new-password" maxLength={1000} /></Field>
                <span className="hidden md:block" />
                <Field label="Sender address" required error={errors.fromAddress} hint="An address this server may send from."><Input type="email" value={f.fromAddress} onChange={set('fromAddress')} disabled={!canWrite} placeholder="access@example.com" /></Field>
                <Field label="Sender name" required error={errors.fromName}><Input value={f.fromName} onChange={set('fromName')} disabled={!canWrite} placeholder="Example IT" maxLength={80} /></Field>
              </div>
              {canWrite && <div className="flex flex-wrap gap-2">
                <Button type="submit" loading={busy === 'save'} disabled={!dirty || !f.host.trim() || !f.fromAddress.trim() || !f.fromName.trim()} icon={<Mail className="h-4 w-4" aria-hidden />}>Save mail server</Button>
                {d.configured && <Button variant="secondary" onClick={sendTest} loading={busy === 'test'} disabled={dirty} icon={<Send className="h-4 w-4" aria-hidden />}>Send test email</Button>}
                {d.configured && <Button variant="ghost" onClick={() => setRemoving(true)} icon={<Trash2 className="h-4 w-4" aria-hidden />}>Remove</Button>}
              </div>}
            </>}
            {test && <Notice tone={test.ok ? 'success' : 'danger'} title={test.ok ? 'Test email sent' : 'The test email was not sent'}>{test.message}</Notice>}
            {!test && d.lastError && <Notice tone="danger" title={`The last email was not sent${d.lastErrorAt ? ` (${formatDateTime(d.lastErrorAt)})` : ''}`}>{d.lastError}</Notice>}
          </form>
        )}
      </CardBody>
      <ConfirmDialog open={removing} onClose={() => setRemoving(false)} title="Remove the mail server?" confirmLabel="Remove mail server"
        description="Invitations and alerts are no longer emailed. The saved password is deleted."
        onConfirm={async () => { try { await http.del('/api/settings/email'); setTest(null); toast.success('Mail server removed'); await q.reload(); window.dispatchEvent(new Event(EMAIL_CHANGED)); } catch (e) { toast.error(e); throw e; } }} />
    </Card>
  );
}

export const CATEGORIES = [
  { key: 'emergency', label: 'Emergency access', description: 'An emergency account is used or changed, emergency mode is turned on or off for an app, many AI agents misbehave together, the kill switch is used, or a known-bad file is found on a computer.' },
  { key: 'lockouts', label: 'Locked accounts', description: 'Too many wrong passwords or authenticator codes, or an AI agent was suspended.' },
  { key: 'recovery', label: 'Account recovery and lost devices', description: 'Someone\'s sign-in was reset or recovered, a reset was refused, a device was reported lost or stolen, or an email domain\'s DNS record is gone.' },
  { key: 'connectors', label: 'Connectors', description: 'A connector goes offline or comes back.' },
  { key: 'backups', label: 'Backups', description: 'A database backup fails, is overdue, or works again.' },
  { key: 'requests', label: 'Approval requests', description: 'An application owner asks for a policy that needs your approval.' },
  { key: 'updates', label: 'Vulnerabilities', description: 'The running DNB version has a newly known vulnerability (needs release information, see Version and updates).' },
  { key: 'monitoring', label: 'Security monitoring', description: 'Audit streaming is paused, removed or failing, or the mail server or alerts were changed.' },
];
/** The chosen kinds in the order shown, so two selections can be compared. */
const inOrder = (chosen: string[]) => CATEGORIES.map((c) => c.key).filter((k) => chosen.includes(k));
const addresses = (s: string) => s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

/** Settings → Alerts by email: which security events are emailed, and to whom. */
export function AlertsCard() {
  const { can, session } = useSession();
  const canWrite = can('settings:write') && !session?.user?.breakGlass;
  const toast = useToast();
  const q = useApiQuery<AlertSettings>('/api/settings/alerts');
  const [f, setF] = useState<{ enabled: boolean; toAdmins: boolean; extra: string; categories: string[] } | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const d = q.data;
  useEffect(() => { const again = () => void q.reload(); window.addEventListener(EMAIL_CHANGED, again); return () => window.removeEventListener(EMAIL_CHANGED, again); }, [q.reload]);
  const saved = d ? JSON.stringify([d.enabled, d.toAdmins, d.extraRecipients, inOrder(d.categories)]) : '';
  useEffect(() => { if (d) setF({ enabled: d.enabled, toAdmins: d.toAdmins, extra: d.extraRecipients.join('\n'), categories: d.categories }); }, [saved]); // only when the saved values change
  const dirty = !!f && JSON.stringify([f.enabled, f.toAdmins, addresses(f.extra), inOrder(f.categories)]) !== saved;

  const save = async (ev: FormEvent) => {
    ev.preventDefault(); if (!f) return;
    setBusy(true); setErrors({}); setError(null);
    try { await http.put('/api/settings/alerts', { enabled: f.enabled, toAdmins: f.toAdmins, ...(f.enabled || !d ? { extraRecipients: addresses(f.extra), categories: f.categories } : { extraRecipients: d.extraRecipients, categories: d.categories.length ? d.categories : CATEGORIES.map((c) => c.key) }) }); toast.success('Alerts saved'); await q.reload(); }
    catch (e) { if (isApiError(e) && Object.keys(e.fields).length) setErrors(e.fields); else setError(e); } finally { setBusy(false); }
  };
  const extraError = errors.extraRecipients ?? Object.entries(errors).find(([k]) => k.startsWith('extraRecipients.'))?.[1];

  return (
    <Card id="alerts">
      <CardHeader title="Alerts by email" description="Email administrators when something needs attention. The first alert is sent at once; more that follow soon after arrive together in one email." />
      <CardBody>
        {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : !d || !f ? <Skeleton className="h-24" /> : !d.emailConfigured ? <Notice title="Set up email first">Alerts are sent through your mail server.</Notice> : (
          <form onSubmit={save} className="space-y-5" noValidate>
            {error ? <ErrorBanner error={error} /> : null}
            {d.enabled && d.lastError && <Notice tone="danger" title="Alerts have a delivery problem">{d.lastError} Alerts that could not be sent are tried again.</Notice>}
            <Switch checked={f.enabled} disabled={!canWrite} onChange={(enabled) => setF({ ...f, enabled })} label="Send alerts by email" description={d.lastDeliveryAt ? `Last alert sent ${formatDateTime(d.lastDeliveryAt)}.` : undefined} />
            {f.enabled && <>
              <FieldGroup legend="Alert me about" error={errors.categories}>
                <div className="grid gap-3 sm:grid-cols-2">
                  {CATEGORIES.map((c) => <Checkbox key={c.key} checked={f.categories.includes(c.key)} disabled={!canWrite} label={c.label} description={c.key === 'backups' && !d.backupsMonitored ? 'Not monitored on this installation (DNB_BACKUP_MAX_AGE_HOURS).' : c.description}
                    onChange={(v) => setF({ ...f, categories: v ? [...f.categories, c.key] : f.categories.filter((x) => x !== c.key) })} />)}
                </div>
              </FieldGroup>
              <FieldGroup legend="Send to">
                <Checkbox checked={f.toAdmins} disabled={!canWrite} onChange={(toAdmins) => setF({ ...f, toAdmins })} label="All super admins and security admins" description={d.admins.length ? d.admins.join(', ') : 'There are none with an active account.'} />
              </FieldGroup>
              <Field label="Other addresses" error={extraError} hint="For example a security team mailbox. One per line, up to 10."><Textarea rows={2} value={f.extra} disabled={!canWrite} onChange={(e) => setF({ ...f, extra: e.target.value })} placeholder="security@example.com" /></Field>
            </>}
            {canWrite && <Button type="submit" loading={busy} disabled={!dirty}>Save alerts</Button>}
          </form>
        )}
      </CardBody>
    </Card>
  );
}
