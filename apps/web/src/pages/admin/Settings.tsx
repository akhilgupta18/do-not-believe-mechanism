import { useLocation } from 'react-router-dom';
import { useUnsavedWarning } from '../../lib/unsaved';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Save } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { GLOSSARY, SENSITIVITY_TONE } from '../../lib/labels';
import { describeGuardrail, SENSITIVITY_INFO } from '../../lib/policyText';
import { DEFAULT_DEEPER } from '@dnb/policy';
import { formatDate } from '../../lib/format';
import type { Onboarding, PostureProfile, SettingsResponse, Sensitivity } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  Field,
  Input,
  Modal,
  Skeleton,
  Switch,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Term,
  useToast,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import { DeeperChecks, deeperChanges, deeperErrors, deeperToSave } from '../../components/DeeperChecks';
import { BadFilesCard, StartupApprovalsCard } from '../../components/DetectionCards';
import { EncryptionCard } from '../../components/EncryptionCard';
import { DomainsCard } from '../../components/DomainsCard';
import { ChatAlertsCard } from '../../components/ChatAlertsCard';
import { AlertsCard, EmailCard } from '../../components/EmailCard';
import { UpdatesCard } from '../../components/UpdatesCard';
import { EmergencyAccessCard } from '../../components/EmergencyAccessCard';

const OSES: { key: keyof PostureProfile['minOsVersions']; label: string }[] = [
  { key: 'macos', label: 'macOS' },
  { key: 'windows', label: 'Windows' },
  { key: 'ios', label: 'iOS' },
  { key: 'android', label: 'Android' },
  { key: 'linux', label: 'Linux' },
  { key: 'chromeos', label: 'ChromeOS' },
];

interface Form {
  tenantName: string;
  requestLog: boolean;
  requestLogDays: string;
  readAudit: boolean;
  fourEyes: boolean;
  unusualActivity: boolean;
  enforceGuardrails: boolean;
  supportContact: string;
  localLoginEnabled: boolean;
  recoveryCooloffHours: string;
  posture: PostureProfile;
}

/** Does DNB know where people sign in from? Rules about countries and unusual sign-ins need it; the operator sets it up. */
export function CountriesLine({ c }: { c: NonNullable<SettingsResponse['countries']> }) {
  if (!c.source)
    return (
      <p className="text-xs text-slate-500">
        Countries of visitors: not known, so rules about countries and sign-ins from a new country don't work. The
        operator can switch the lookup on (DNB_GEO_DB).
      </p>
    );
  if (c.source === 'proxy') return <p className="text-xs text-slate-500">Countries of visitors: from your proxy.</p>;
  return (
    <>
      {(c.old || c.error) && (
        <Notice
          tone="warning"
          title={c.name ? 'The file with the countries is not up to date' : 'Countries of visitors are not known yet'}
        >
          {c.error ? `It could not be read: ${c.error}` : 'No newer one came for three months.'}
        </Notice>
      )}
      {c.name && (
        <p className="text-xs text-slate-500">
          Countries of visitors: looked up in{' '}
          {/^DBIP/i.test(c.name) ? (
            <a className="link" href="https://db-ip.com" target="_blank" rel="noreferrer">
              IP Geolocation by DB-IP
            </a>
          ) : (
            c.name
          )}
          , made on {formatDate(c.builtAt!)}.
        </p>
      )}
    </>
  );
}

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

  const initial = useMemo<Form | null>(
    () =>
      q.data
        ? {
            tenantName: q.data.tenant.name,
            requestLog: !!q.data.settings.requestLog,
            requestLogDays: String(q.data.settings.requestLogDays ?? 30),
            readAudit: !!q.data.settings.readAudit,
            fourEyes: !!q.data.settings.fourEyes,
            unusualActivity: q.data.settings.unusualActivity ?? true,
            enforceGuardrails: q.data.settings.enforceGuardrails,
            supportContact: q.data.settings.supportContact,
            localLoginEnabled: q.data.settings.localLoginEnabled,
            recoveryCooloffHours: String(q.data.settings.recoveryCooloffHours ?? 24),
            // "0" means "no minimum": shown as an empty field.
            posture: {
              ...structuredClone(q.data.settings.posture),
              minOsVersions: Object.fromEntries(
                Object.entries(q.data.settings.posture.minOsVersions).map(([k, v]) => [k, v === '0' ? '' : v]),
              ),
              deeper: structuredClone({ ...DEFAULT_DEEPER, ...q.data.settings.posture.deeper }),
            },
          }
        : null,
    [q.data],
  );
  // Filled on the first load and after a complete save only: a reload after a half-failed save must not throw away
  // the edits that were not saved.
  const fill = useRef(true);
  useEffect(() => {
    if (initial && fill.current) {
      fill.current = false;
      setForm(structuredClone(initial));
    }
  }, [initial]);

  const changes = useMemo(() => {
    if (!form || !initial) return [] as string[];
    const out: string[] = [];
    if (form.tenantName.trim() !== initial.tenantName)
      out.push(`Organization name: "${initial.tenantName}" → "${form.tenantName.trim()}"`);
    if (form.requestLog !== initial.requestLog) out.push(`Log requests to apps: ${form.requestLog ? 'on' : 'off'}`);
    if (form.requestLog && form.requestLogDays !== initial.requestLogDays)
      out.push(`Keep requests: ${form.requestLogDays} days`);
    if (form.readAudit !== initial.readAudit)
      out.push(`Log who opens pages about people: ${form.readAudit ? 'on' : 'off'}`);
    if (form.unusualActivity !== initial.unusualActivity)
      out.push(`Notice unusual activity: ${form.unusualActivity ? 'on' : 'off'}`);
    if (form.fourEyes !== initial.fourEyes)
      out.push(`A second administrator approves risky changes: ${form.fourEyes ? 'on' : 'off'}`);
    if (form.enforceGuardrails !== initial.enforceGuardrails)
      out.push(`Sensitivity guardrails: ${form.enforceGuardrails ? 'enforced' : 'NOT enforced'}`);
    if (form.supportContact !== initial.supportContact) out.push(`Support contact: "${form.supportContact}"`);
    if (form.localLoginEnabled !== initial.localLoginEnabled)
      out.push(`Password sign-in: ${form.localLoginEnabled ? 'enabled' : 'disabled'}`);
    if (form.recoveryCooloffHours !== initial.recoveryCooloffHours)
      out.push(
        `Waiting period after a sign-in reset: ${initial.recoveryCooloffHours} → ${form.recoveryCooloffHours} hours`,
      );
    const p = form.posture;
    const i = initial.posture;
    for (const [k, label] of [
      ['requireManaged', 'Require managed devices'],
      ['requireDiskEncryption', 'Require disk encryption'],
      ['requireEdr', 'Require EDR'],
      ['requireFirewall', 'Require firewall (advisory)'],
      ['requireDeviceCertificate', 'Require device certificate'],
      ['requireBrowserCertificate', 'Require browsers to present the device certificate'],
    ] as const) {
      if (!!p[k] !== !!i[k]) out.push(`${label}: ${p[k] ? 'on' : 'off'}`);
    }
    if (p.maxCheckinAgeMinutes !== i.maxCheckinAgeMinutes)
      out.push(`Max check-in age: ${i.maxCheckinAgeMinutes} → ${p.maxCheckinAgeMinutes} minutes`);
    for (const o of OSES)
      if ((p.minOsVersions[o.key] ?? '') !== (i.minOsVersions[o.key] ?? ''))
        out.push(`Minimum ${o.label}: ${i.minOsVersions[o.key] ?? '—'} → ${p.minOsVersions[o.key] || '—'}`);
    out.push(...deeperChanges(deeperToSave(p.deeper!, i.deeper!), i.deeper!));
    return out;
  }, [form, initial]);

  useUnsavedWarning(canWrite && changes.length > 0);
  // A link to one card (#updates, #emergency-access): the cards are only here once the settings are.
  const { hash } = useLocation();
  const shown = !!form;
  useEffect(() => {
    if (shown && hash) document.getElementById(hash.slice(1))?.scrollIntoView?.();
  }, [shown, hash]);
  if (q.error && !q.data) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!form || !q.data)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-60" />
        <Skeleton className="h-64" />
      </div>
    );
  const setP = (patch: Partial<PostureProfile>) => setForm((f) => f && { ...f, posture: { ...f.posture, ...patch } });

  const validate = () => {
    const e: Record<string, string> = {};
    if (form.tenantName.trim().length < 2) e.tenantName = 'Enter at least 2 characters.';
    const age = form.posture.maxCheckinAgeMinutes;
    if (!Number.isInteger(age) || age < 5 || age > 43200)
      e.maxCheckinAgeMinutes = 'Between 5 and 43200 minutes (30 days).';
    const cool = Number(form.recoveryCooloffHours);
    if (form.requestLog && !(Number(form.requestLogDays) >= 1 && Number(form.requestLogDays) <= 365))
      e.requestLogDays = 'Whole days from 1 to 365.';
    if (form.recoveryCooloffHours.trim() === '' || !Number.isInteger(cool) || cool < 0 || cool > 168)
      e.recoveryCooloffHours = 'Whole hours from 0 to 168.';
    for (const o of OSES) {
      const v = form.posture.minOsVersions[o.key];
      if (v && !/^[0-9][0-9.]{0,20}$/.test(v)) e[`os_${o.key}`] = 'Use a version like 26.0';
    }
    Object.assign(e, deeperErrors(form.posture.deeper!));
    setErrors(e);
    return Object.keys(e).length === 0;
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    let renamed = false;
    try {
      if (form.tenantName.trim() !== initial!.tenantName) {
        await http.put('/api/onboarding/organization', {
          name: form.tenantName.trim(),
          ...(ob.data?.organization?.domain ? { domain: ob.data.organization.domain } : {}),
        });
        renamed = true;
      }
      // A cleared field is sent as "0" (no minimum). Omitting it would let the server fall back to the default.
      const minOsVersions = Object.fromEntries(OSES.map((o) => [o.key, form.posture.minOsVersions[o.key] || '0']));
      // The posture profile is sent only when it changed: a profile change re-checks every device.
      const deeper = deeperToSave(form.posture.deeper!, initial!.posture.deeper!);
      // Only what was changed here: everything else may have been changed by someone else since this page was opened.
      const differs = (x: unknown, y: unknown) => JSON.stringify(x) !== JSON.stringify(y);
      const was = initial!;
      const values = { ...form.posture, minOsVersions, deeper: (({ since: _s, ...d }) => d)(deeper) };
      const posture = Object.fromEntries(
        Object.entries(values).filter(([k]) =>
          differs(
            k === 'deeper' ? deeper : form.posture[k as keyof PostureProfile],
            was.posture[k as keyof PostureProfile],
          ),
        ),
      );
      // The checks and the versions are lists of their own: only the ones changed here, or a colleague's change would be undone.
      const part = (now: object, before: object) =>
        Object.fromEntries(Object.entries(now).filter(([k, v]) => differs(v, (before as Record<string, unknown>)[k])));
      if (posture.deeper) posture.deeper = part(values.deeper, was.posture.deeper!) as never;
      if (posture.minOsVersions)
        posture.minOsVersions = Object.fromEntries(
          OSES.filter(
            (o) => (form.posture.minOsVersions[o.key] ?? '') !== (was.posture.minOsVersions[o.key] ?? ''),
          ).map((o) => [o.key, minOsVersions[o.key]]),
        ) as never;
      const body = {
        ...(form.requestLog !== was.requestLog ? { requestLog: form.requestLog } : {}),
        // Switched off, the field isn't shown: whatever is left in it was not meant.
        ...(form.requestLog && form.requestLogDays !== was.requestLogDays
          ? { requestLogDays: Number(form.requestLogDays) }
          : {}),
        ...(form.readAudit !== was.readAudit ? { readAudit: form.readAudit } : {}),
        ...(form.unusualActivity !== was.unusualActivity ? { unusualActivity: form.unusualActivity } : {}),
        ...(form.fourEyes !== was.fourEyes ? { fourEyes: form.fourEyes } : {}),
        ...(form.enforceGuardrails !== was.enforceGuardrails ? { enforceGuardrails: form.enforceGuardrails } : {}),
        ...(form.supportContact !== was.supportContact ? { supportContact: form.supportContact } : {}),
        ...(form.localLoginEnabled !== was.localLoginEnabled ? { localLoginEnabled: form.localLoginEnabled } : {}),
        ...(form.recoveryCooloffHours !== was.recoveryCooloffHours
          ? { recoveryCooloffHours: Number(form.recoveryCooloffHours) }
          : {}),
        ...(Object.keys(posture).length ? { posture } : {}),
      };
      if (Object.keys(body).length) await http.patch('/api/settings', body);
      toast.success('Settings saved', `${changes.length} change(s) applied and recorded in the audit log.`);
      setConfirm(false);
      fill.current = true;
      await q.reload();
      await refresh();
    } catch (e) {
      if (isApiError(e)) setErrors(e.fields);
      // Two separate writes: say exactly what was saved if only the first one went through.
      setError(
        renamed
          ? new Error(`The organization name was saved, but the other settings were not: ${(e as Error).message}`)
          : e,
      );
      setConfirm(false);
      if (renamed) {
        await q.reload();
        await refresh();
      }
    } finally {
      setSaving(false);
    }
  };

  const ro = !canWrite;
  /** What the server refused where this page has no place for its message. */
  const unplaced = Object.entries(errors).filter(
    ([k]) => k.startsWith('posture.') || k === 'localLoginEnabled' || k === 'fourEyes',
  );
  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Tenant-wide security defaults."
        actions={
          canWrite && (
            <Button
              onClick={() => {
                if (validate()) setConfirm(true);
                else {
                  toast.error(new Error('Correct the marked fields first.'));
                  setTimeout(() => document.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), 0);
                }
              }}
              disabled={!changes.length}
              icon={<Save className="h-4 w-4" aria-hidden />}
            >
              Review & save{changes.length ? ` (${changes.length})` : ''}
            </Button>
          )
        }
      />
      {ro && <Notice>Only super admins can change settings. You have read-only access.</Notice>}
      {error ? <ErrorBanner error={error} title="Settings were not saved" /> : null}
      {error && unplaced.length > 0 ? (
        <ul className="list-disc space-y-1 pl-5 text-sm text-rose-700 dark:text-rose-400" aria-label="Problems">
          {unplaced.map(([k, m]) => (
            <li key={k}>{m}</li>
          ))}
        </ul>
      ) : null}

      <Card>
        <CardHeader title="Organization" />
        <CardBody className="grid gap-4 md:grid-cols-2">
          <Field label="Organization name" error={errors.tenantName ?? errors.name}>
            <Input
              maxLength={120}
              value={form.tenantName}
              disabled={ro || !can('onboarding:write')}
              onChange={(e) => setForm({ ...form, tenantName: e.target.value })}
            />
          </Field>
          <Field
            label="Support contact"
            hint="Who to contact, e.g. “the IT help desk, ext. 4000”. Shown to users when access is denied."
            error={errors.supportContact}
          >
            <Input
              value={form.supportContact}
              disabled={ro}
              maxLength={120}
              onChange={(e) => setForm({ ...form, supportContact: e.target.value })}
            />
          </Field>
          <Field
            label="Waiting period after a sign-in reset (hours)"
            hint="After someone's authenticator app or passkeys are reset or recovered, apps marked high or critical stay closed to them for this long. 0 turns it off; at most 168 (a week)."
            error={errors.recoveryCooloffHours}
          >
            <Input
              type="number"
              min={0}
              max={168}
              value={form.recoveryCooloffHours}
              disabled={ro}
              onChange={(e) => setForm({ ...form, recoveryCooloffHours: e.target.value })}
            />
          </Field>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Second administrator" />
        <CardBody>
          <Switch
            checked={form.fourEyes}
            disabled={ro}
            onChange={(v) => setForm({ ...form, fourEyes: v })}
            label="A second administrator approves risky changes"
            description="Deleting a policy, changing one that blocks or limits access, making someone an administrator or enabling an administrator's account again, changing which identity provider DNB trusts, and loosening a protection then wait under Approvals until another administrator agrees. The whole list is in the guide to roles. Needs two super admins; three are better."
          />
        </CardBody>
      </Card>

      <Card>
        <CardHeader
          title={<Term tip={GLOSSARY.guardrails}>Sensitivity guardrails</Term>}
          description="Minimum requirements enforced for every app in a tier, on top of whatever policies allow."
        />
        <Table caption="Guardrails by sensitivity">
          <THead>
            <tr>
              <TH>Tier</TH>
              <TH>Enforced requirements</TH>
            </tr>
          </THead>
          <TBody>
            {(['low', 'medium', 'high', 'critical'] as Sensitivity[]).map((t) => (
              <TR key={t}>
                <TD>
                  <Badge tone={SENSITIVITY_TONE[t]}>{SENSITIVITY_INFO[t]!.title}</Badge>
                </TD>
                <TD>{describeGuardrail(q.data!.settings.guardrails[t]).join(' · ')}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
        <CardBody className="border-t border-slate-200 dark:border-slate-800">
          <Switch
            checked={form.enforceGuardrails}
            disabled={ro}
            onChange={(v) => setForm({ ...form, enforceGuardrails: v })}
            label="Enforce guardrails"
            description="Strongly recommended. When off, only individual policies decide access — a permissive policy could expose a critical app."
          />
          {!form.enforceGuardrails && (
            <Notice tone="warning" className="mt-3" icon={<AlertTriangle className="h-4 w-4" />}>
              Guardrails are off. Critical apps no longer automatically require security keys and managed devices.
            </Notice>
          )}
        </CardBody>
      </Card>

      <Card>
        <CardHeader
          title={
            <>
              Device <Term tip={GLOSSARY.posture}>posture</Term> profile
            </>
          }
          description="What a device must satisfy to be considered healthy. Changes apply to access decisions immediately."
        />
        <CardBody className="space-y-5">
          <div className="grid gap-3 md:grid-cols-2">
            <Checkbox
              disabled={ro}
              checked={form.posture.requireManaged}
              onChange={(v) => setP({ requireManaged: v })}
              label="Require managed devices (MDM)"
            />
            <Checkbox
              disabled={ro}
              checked={form.posture.requireDiskEncryption}
              onChange={(v) => setP({ requireDiskEncryption: v })}
              label="Require disk encryption"
            />
            <Checkbox
              disabled={ro}
              checked={form.posture.requireEdr}
              onChange={(v) => setP({ requireEdr: v })}
              label="Require endpoint protection (EDR)"
            />
            <Checkbox
              disabled={ro}
              checked={form.posture.requireFirewall}
              onChange={(v) => setP({ requireFirewall: v })}
              label="Check firewall"
              description="Advisory: failures produce a warning, not a block."
            />
            <Checkbox
              disabled={ro}
              checked={!!form.posture.requireDeviceCertificate}
              onChange={(v) => setP({ requireDeviceCertificate: v })}
              label="Require a device certificate"
              description={
                <>
                  Devices must enroll a certificate from the platform device CA (the agent does this automatically) and
                  have proved its key recently.{' '}
                  <a className="link" href="/api/devices/ca.pem" download>
                    Download the device CA
                  </a>
                </>
              }
            />
            <Checkbox
              disabled={ro || (!q.data?.mtlsConfigured && !form.posture.requireBrowserCertificate)}
              checked={!!form.posture.requireBrowserCertificate}
              onChange={(v) => setP({ requireBrowserCertificate: v })}
              label="Require browsers to present the device certificate"
              description={
                q.data?.mtlsConfigured
                  ? 'On app domains, the browser must prove (mutual TLS) that it runs on the device bound to the session. A copied device cookie or link on another computer is refused.'
                  : 'Needs mutual TLS at your ingress (DNB_CLIENT_CERT_HEADER). Not configured on this deployment.'
              }
            />
          </div>
          <Field
            label="Maximum time since last check-in (minutes)"
            error={errors.maxCheckinAgeMinutes}
            className="max-w-xs"
          >
            <Input
              type="number"
              min={5}
              max={43200}
              disabled={ro}
              value={form.posture.maxCheckinAgeMinutes}
              onChange={(e) => setP({ maxCheckinAgeMinutes: Number(e.target.value) })}
            />
          </Field>
          <div>
            <p className="text-sm font-medium">Minimum OS versions</p>
            <p className="text-xs text-slate-500">Leave empty or 0 for no minimum.</p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {OSES.map((o) => (
                <Field key={o.key} label={o.label} error={errors[`os_${o.key}`]}>
                  <Input
                    disabled={ro}
                    value={form.posture.minOsVersions[o.key] ?? ''}
                    onChange={(e) =>
                      setP({ minOsVersions: { ...form.posture.minOsVersions, [o.key]: e.target.value } })
                    }
                  />
                </Field>
              ))}
            </div>
          </div>
          <DeeperChecks
            value={form.posture.deeper!}
            onChange={(deeper) => setP({ deeper })}
            disabled={ro}
            errors={errors}
          />
        </CardBody>
      </Card>

      <BadFilesCard active={initial!.posture.deeper!.knownBadFiles.level !== 'off'} />

      <StartupApprovalsCard />

      <Card>
        <CardHeader
          title="What is logged"
          description="Sign-ins, decisions and changes are always in the audit log. These two say more about what people do. Tell them before you switch them on; in some countries the works council has to agree."
        />
        <CardBody className="space-y-4">
          <Switch
            checked={form.requestLog}
            disabled={ro}
            onChange={(v) => setForm({ ...form, requestLog: v })}
            label="Log every request people make to apps"
            description="Who, app, method, path, status, size and duration. Never what comes after the “?” of an address, and never what is sent or answered. See Audit log → Requests."
          />
          {form.requestLog && (
            <Field
              label="Keep requests for (days)"
              error={errors.requestLogDays}
              hint="1 to 365. Older ones are deleted."
            >
              <Input
                inputMode="numeric"
                className="max-w-32"
                disabled={ro}
                value={form.requestLogDays}
                onChange={(e) => setForm({ ...form, requestLogDays: e.target.value.replace(/\D/g, '').slice(0, 3) })}
              />
            </Field>
          )}
          <Switch
            checked={form.readAudit}
            disabled={ro}
            onChange={(v) => setForm({ ...form, readAudit: v })}
            label="Log who opens pages about people"
            description="Lists and pages of people, their devices and sessions, recordings, risk signals, access reviews, and searches in the logs. The same page again within five minutes counts once."
          />
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Sign-in" />
        <CardBody className="space-y-4">
          <Switch
            checked={form.localLoginEnabled}
            disabled={ro}
            onChange={(v) => setForm({ ...form, localLoginEnabled: v })}
            label="Allow password sign-in (local accounts)"
            description="Turn off once everyone signs in through your identity provider."
          />
          <Switch
            checked={form.unusualActivity}
            disabled={ro}
            onChange={(v) => setForm({ ...form, unusualActivity: v })}
            label="Notice unusual activity"
            description="Compares each sign-in with the person's last 90 days (country, browser, time of day), and what they take out of apps with their last 30 days. What doesn't fit raises a risk signal that ends by itself."
          />
          {q.data.countries && <CountriesLine c={q.data.countries} />}
          {!form.localLoginEnabled && initial!.localLoginEnabled && (
            <Notice tone="warning" icon={<AlertTriangle className="h-4 w-4" />} title="Risk of lock-out">
              Make sure an identity provider is enabled and tested, link your own account to it (
              <Link className="link" to="/portal/security">
                Security → Single sign-on
              </Link>
              ; every administrator must do this), and create sealed emergency accounts below in case it ever goes down.
              Without an enabled provider and a linked super admin, this change is refused.
            </Notice>
          )}
          <p className="text-xs text-slate-500">
            Session lifetime: {q.data.session.ttlMinutes} min · idle timeout: {q.data.session.idleMinutes} min · app
            session: {q.data.session.accessSessionMinutes} min (configured by environment).
          </p>
        </CardBody>
      </Card>

      <EmailCard />

      <AlertsCard />

      <ChatAlertsCard />

      <EmergencyAccessCard />

      <DomainsCard />

      <EncryptionCard />

      <UpdatesCard />

      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        title="Confirm settings changes"
        description="These changes apply tenant-wide immediately."
        footer={
          <>
            <Button variant="secondary" onClick={() => setConfirm(false)}>
              Cancel
            </Button>
            <Button onClick={save} loading={saving}>
              Apply {changes.length} change{changes.length === 1 ? '' : 's'}
            </Button>
          </>
        }
      >
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {changes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      </Modal>
    </div>
  );
}
