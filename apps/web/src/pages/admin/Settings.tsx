import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Save } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { GLOSSARY, SENSITIVITY_TONE } from '../../lib/labels';
import { describeGuardrail, SENSITIVITY_INFO } from '../../lib/policyText';
import type { Onboarding, PostureProfile, SettingsResponse, Sensitivity } from '../../lib/types';
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Field, Input, Modal, Skeleton, Switch, Table, TBody, TD, TH, THead, TR, Term, useToast } from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import { EncryptionCard } from '../../components/EncryptionCard';
import { DomainsCard } from '../../components/DomainsCard';
import { ChatAlertsCard } from '../../components/ChatAlertsCard';
import { AlertsCard, EmailCard } from '../../components/EmailCard';
import { UpdatesCard } from '../../components/UpdatesCard';
import { EmergencyAccessCard } from '../../components/EmergencyAccessCard';

const OSES: { key: keyof PostureProfile['minOsVersions']; label: string }[] = [
  { key: 'macos', label: 'macOS' }, { key: 'windows', label: 'Windows' }, { key: 'ios', label: 'iOS' }, { key: 'android', label: 'Android' }, { key: 'linux', label: 'Linux' }, { key: 'chromeos', label: 'ChromeOS' },
];

interface Form { tenantName: string; enforceGuardrails: boolean; supportContact: string; localLoginEnabled: boolean; posture: PostureProfile }

export default function SettingsPage() {
  useDocumentTitle('Settings');
  const { can, refresh } = useSession();
  const toast = useToast();
  const q = useApiQuery<SettingsResponse>('/api/settings');
  const ob = useApiQuery<Onboarding>(can('onboarding:read') ? '/api/onboarding' : null);
  const canWrite = can('settings:write');
  const [form, setForm] = useState<Form | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const initial = useMemo<Form | null>(() => q.data ? {
    tenantName: q.data.tenant.name, enforceGuardrails: q.data.settings.enforceGuardrails, supportContact: q.data.settings.supportContact,
    localLoginEnabled: q.data.settings.localLoginEnabled,
    // "0" means "no minimum": shown as an empty field.
    posture: { ...structuredClone(q.data.settings.posture), minOsVersions: Object.fromEntries(Object.entries(q.data.settings.posture.minOsVersions).map(([k, v]) => [k, v === '0' ? '' : v])) },
  } : null, [q.data]);
  useEffect(() => { if (initial) setForm(structuredClone(initial)); }, [initial]);

  const changes = useMemo(() => {
    if (!form || !initial) return [] as string[];
    const out: string[] = [];
    if (form.tenantName.trim() !== initial.tenantName) out.push(`Organization name: "${initial.tenantName}" → "${form.tenantName.trim()}"`);
    if (form.enforceGuardrails !== initial.enforceGuardrails) out.push(`Sensitivity guardrails: ${form.enforceGuardrails ? 'enforced' : 'NOT enforced'}`);
    if (form.supportContact !== initial.supportContact) out.push(`Support contact: "${form.supportContact}"`);
    if (form.localLoginEnabled !== initial.localLoginEnabled) out.push(`Password sign-in: ${form.localLoginEnabled ? 'enabled' : 'disabled'}`);
    const p = form.posture; const i = initial.posture;
    for (const [k, label] of [['requireManaged', 'Require managed devices'], ['requireDiskEncryption', 'Require disk encryption'], ['requireEdr', 'Require EDR'], ['requireFirewall', 'Require firewall (advisory)'], ['requireDeviceCertificate', 'Require device certificate'], ['requireBrowserCertificate', 'Require browsers to present the device certificate']] as const) {
      if (!!p[k] !== !!i[k]) out.push(`${label}: ${p[k] ? 'on' : 'off'}`);
    }
    if (p.maxCheckinAgeMinutes !== i.maxCheckinAgeMinutes) out.push(`Max check-in age: ${i.maxCheckinAgeMinutes} → ${p.maxCheckinAgeMinutes} minutes`);
    for (const o of OSES) if ((p.minOsVersions[o.key] ?? '') !== (i.minOsVersions[o.key] ?? '')) out.push(`Minimum ${o.label}: ${i.minOsVersions[o.key] ?? '—'} → ${p.minOsVersions[o.key] || '—'}`);
    return out;
  }, [form, initial]);

  if (q.error && !q.data) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!form || !q.data) return <div className="space-y-4"><Skeleton className="h-10 w-60" /><Skeleton className="h-64" /></div>;
  const setP = (patch: Partial<PostureProfile>) => setForm({ ...form, posture: { ...form.posture, ...patch } });

  const validate = () => {
    const e: Record<string, string> = {};
    if (form.tenantName.trim().length < 2) e.tenantName = 'Enter at least 2 characters.';
    const age = form.posture.maxCheckinAgeMinutes;
    if (!Number.isInteger(age) || age < 5 || age > 43200) e.maxCheckinAgeMinutes = 'Between 5 and 43200 minutes (30 days).';
    for (const o of OSES) { const v = form.posture.minOsVersions[o.key]; if (v && !/^[0-9][0-9.]{0,20}$/.test(v)) e[`os_${o.key}`] = 'Use a version like 14.0'; }
    setErrors(e);
    return Object.keys(e).length === 0;
  };

  const save = async () => {
    setSaving(true); setError(null);
    let renamed = false;
    try {
      if (form.tenantName.trim() !== initial!.tenantName) {
        await http.put('/api/onboarding/organization', { name: form.tenantName.trim(), domain: ob.data?.organization?.domain ?? undefined });
        renamed = true;
      }
      // A cleared field is sent as "0" (no minimum). Omitting it would let the server fall back to the default.
      const minOsVersions = Object.fromEntries(OSES.map((o) => [o.key, form.posture.minOsVersions[o.key] || '0']));
      // The posture profile is sent only when it changed: a profile change re-checks every device.
      const postureChanged = JSON.stringify(form.posture) !== JSON.stringify(initial!.posture);
      await http.patch('/api/settings', {
        enforceGuardrails: form.enforceGuardrails, supportContact: form.supportContact, localLoginEnabled: form.localLoginEnabled,
        ...(postureChanged ? { posture: { ...form.posture, minOsVersions } } : {}),
      });
      toast.success('Settings saved', `${changes.length} change(s) applied and recorded in the audit log.`);
      setConfirm(false);
      await q.reload(); await refresh();
    } catch (e) {
      // Two separate writes: say exactly what was saved if only the first one went through.
      setError(renamed ? new Error(`The organization name was saved, but the other settings were not: ${(e as Error).message}`) : e);
      setConfirm(false);
      if (renamed) { await q.reload(); await refresh(); }
    } finally { setSaving(false); }
  };

  const ro = !canWrite;
  return (
    <div className="space-y-6">
      <PageHeader title="Settings" description="Tenant-wide security defaults."
        actions={canWrite && <Button onClick={() => { if (validate()) setConfirm(true); }} disabled={!changes.length} icon={<Save className="h-4 w-4" aria-hidden />}>Review & save{changes.length ? ` (${changes.length})` : ''}</Button>} />
      {ro && <Notice>Only super admins can change settings. You have read-only access.</Notice>}
      {error ? <ErrorBanner error={error} title="Settings were not saved" /> : null}

      <Card>
        <CardHeader title="Organization" />
        <CardBody className="grid gap-4 md:grid-cols-2">
          <Field label="Organization name" error={errors.tenantName}><Input value={form.tenantName} disabled={ro || !can('onboarding:write')} onChange={(e) => setForm({ ...form, tenantName: e.target.value })} /></Field>
          <Field label="Support contact" hint="Who to contact, e.g. “the IT help desk, ext. 4000”. Shown to users when access is denied."><Input value={form.supportContact} disabled={ro} maxLength={120} onChange={(e) => setForm({ ...form, supportContact: e.target.value })} /></Field>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={<Term tip={GLOSSARY.guardrails}>Sensitivity guardrails</Term>} description="Minimum requirements enforced for every app in a tier, on top of whatever policies allow." />
        <Table caption="Guardrails by sensitivity">
          <THead><tr><TH>Tier</TH><TH>Enforced requirements</TH></tr></THead>
          <TBody>
            {(['low', 'medium', 'high', 'critical'] as Sensitivity[]).map((t) => (
              <TR key={t}>
                <TD><Badge tone={SENSITIVITY_TONE[t]}>{SENSITIVITY_INFO[t]!.title}</Badge></TD>
                <TD>{describeGuardrail(q.data!.settings.guardrails[t]).join(' · ')}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
        <CardBody className="border-t border-slate-200 dark:border-slate-800">
          <Switch checked={form.enforceGuardrails} disabled={ro} onChange={(v) => setForm({ ...form, enforceGuardrails: v })} label="Enforce guardrails"
            description="Strongly recommended. When off, only individual policies decide access — a permissive policy could expose a critical app." />
          {!form.enforceGuardrails && <Notice tone="warning" className="mt-3" icon={<AlertTriangle className="h-4 w-4" />}>Guardrails are off. Critical apps no longer automatically require security keys and managed devices.</Notice>}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title={<>Device <Term tip={GLOSSARY.posture}>posture</Term> profile</>} description="What a device must satisfy to be considered healthy. Changes apply to access decisions immediately." />
        <CardBody className="space-y-5">
          <div className="grid gap-3 md:grid-cols-2">
            <Checkbox disabled={ro} checked={form.posture.requireManaged} onChange={(v) => setP({ requireManaged: v })} label="Require managed devices (MDM)" />
            <Checkbox disabled={ro} checked={form.posture.requireDiskEncryption} onChange={(v) => setP({ requireDiskEncryption: v })} label="Require disk encryption" />
            <Checkbox disabled={ro} checked={form.posture.requireEdr} onChange={(v) => setP({ requireEdr: v })} label="Require endpoint protection (EDR)" />
            <Checkbox disabled={ro} checked={form.posture.requireFirewall} onChange={(v) => setP({ requireFirewall: v })} label="Check firewall" description="Advisory: failures produce a warning, not a block." />
            <Checkbox disabled={ro} checked={!!form.posture.requireDeviceCertificate} onChange={(v) => setP({ requireDeviceCertificate: v })} label="Require a device certificate"
              description={<>Devices must enroll a certificate from the platform device CA (the agent does this automatically). With mTLS at your ingress, it must also be presented at check-in. <a className="link" href="/api/devices/ca.pem" download>Download the device CA</a></>} />
            <Checkbox disabled={ro || !q.data?.mtlsConfigured} checked={!!form.posture.requireBrowserCertificate} onChange={(v) => setP({ requireBrowserCertificate: v })} label="Require browsers to present the device certificate"
              description={q.data?.mtlsConfigured
                ? 'On app domains, the browser must prove (mutual TLS) that it runs on the device bound to the session. A copied device cookie or link on another computer is refused.'
                : 'Needs mutual TLS at your ingress (DNB_CLIENT_CERT_HEADER). Not configured on this deployment.'} />
          </div>
          <Field label="Maximum time since last check-in (minutes)" error={errors.maxCheckinAgeMinutes} className="max-w-xs">
            <Input type="number" min={5} max={43200} disabled={ro} value={form.posture.maxCheckinAgeMinutes} onChange={(e) => setP({ maxCheckinAgeMinutes: Number(e.target.value) })} />
          </Field>
          <div>
            <p className="text-sm font-medium">Minimum OS versions</p>
            <p className="text-xs text-slate-500">Leave empty or 0 for no minimum.</p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {OSES.map((o) => (
                <Field key={o.key} label={o.label} error={errors[`os_${o.key}`]}>
                  <Input disabled={ro} value={form.posture.minOsVersions[o.key] ?? ''} onChange={(e) => setP({ minOsVersions: { ...form.posture.minOsVersions, [o.key]: e.target.value } })} />
                </Field>
              ))}
            </div>
          </div>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Sign-in" />
        <CardBody className="space-y-4">
          <Switch checked={form.localLoginEnabled} disabled={ro} onChange={(v) => setForm({ ...form, localLoginEnabled: v })} label="Allow password sign-in (local accounts)"
            description="Turn off once everyone signs in through your identity provider." />
          {!form.localLoginEnabled && initial!.localLoginEnabled && <Notice tone="warning" icon={<AlertTriangle className="h-4 w-4" />} title="Risk of lock-out">Make sure an identity provider is enabled and tested, link your own account to it (<Link className="link" to="/portal/security">Security → Single sign-on</Link>; every administrator must do this), and create sealed emergency accounts below in case it ever goes down. Without an enabled provider and a linked super admin, this change is refused.</Notice>}
          <p className="text-xs text-slate-500">Session lifetime: {q.data.session.ttlMinutes} min · idle timeout: {q.data.session.idleMinutes} min · app session: {q.data.session.accessSessionMinutes} min (configured by environment).</p>
        </CardBody>
      </Card>

      <EmailCard />

      <AlertsCard />

      <ChatAlertsCard />

      <EmergencyAccessCard />

      <DomainsCard />

      <EncryptionCard />

      <UpdatesCard />

      <Modal open={confirm} onClose={() => setConfirm(false)} title="Confirm settings changes" description="These changes apply tenant-wide immediately."
        footer={<><Button variant="secondary" onClick={() => setConfirm(false)}>Cancel</Button><Button onClick={save} loading={saving}>Apply {changes.length} change{changes.length === 1 ? '' : 's'}</Button></>}>
        <ul className="list-disc space-y-1 pl-5 text-sm">{changes.map((c) => <li key={c}>{c}</li>)}</ul>
      </Modal>
    </div>
  );
}
