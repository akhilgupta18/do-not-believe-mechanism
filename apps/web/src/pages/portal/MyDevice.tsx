import { useEffect, useState, type FormEvent } from 'react';
import { Globe, Laptop, MonitorSmartphone, RefreshCw, ShieldOff, Trash2 } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { postureCheckLabel } from '../../lib/labels';
import { timeAgo } from '../../lib/format';
import type { DeviceRow, PostureResult } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Select,
  Skeleton,
  useToast,
} from '../../components/ui';
import { ErrorBanner, KeyValue, Notice, PostureBadge, PostureTerm } from '../../components/common';
import { CheckLine } from '../../components/DecisionDetails';
import { usePortal } from '../../layouts/PortalLayout';
import { AgentEnrollCard } from '../../components/AgentEnrollCard';

const OS_OPTIONS = [
  { value: 'macos', label: 'macOS' },
  { value: 'windows', label: 'Windows' },
  { value: 'linux', label: 'Linux' },
  { value: 'ios', label: 'iOS' },
  { value: 'android', label: 'Android' },
  { value: 'chromeos', label: 'ChromeOS' },
];
const OS_LABEL: Record<string, string> = Object.fromEntries(OS_OPTIONS.map((o) => [o.value, o.label]));
const COUNTRIES = [
  { value: '', label: 'Not simulated (real location)' },
  { value: 'US', label: 'United States (US)' },
  { value: 'DE', label: 'Germany (DE)' },
  { value: 'GB', label: 'United Kingdom (GB)' },
  { value: 'FR', label: 'France (FR)' },
  { value: 'BR', label: 'Brazil (BR)' },
  { value: 'KP', label: 'North Korea (KP) — embargoed' },
  { value: 'IR', label: 'Iran (IR) — embargoed' },
];

interface Facts {
  name: string;
  osType: string;
  osVersion: string;
  diskEncrypted: boolean;
  edrRunning: boolean;
  firewallEnabled: boolean;
  managed: boolean;
}
const guessOs = (): string => {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  if (/iPhone|iPad/.test(ua)) return 'ios'; // they say "like Mac OS X"
  if (/Mac OS X/.test(ua)) return 'macos';
  if (/Windows/.test(ua)) return 'windows';
  if (/Android/.test(ua)) return 'android';
  if (/CrOS/.test(ua)) return 'chromeos';
  return 'linux';
};

export function MyDevicePage() {
  useDocumentTitle('My device');
  const { session } = useSession();
  const demo = !!session?.demoMode;
  const { me } = usePortal();
  const toast = useToast();
  const devices = useApiQuery<{ items: DeviceRow[] }>('/api/portal/devices');
  const dev = me.data?.device ?? null;
  // "This browser": the server marks the device bound to this browser's own credential (claim link or
  // demo binding); the portal identity's device is the same fact from another endpoint.
  const current = devices.data?.items.find((d) => d.current || d.id === dev?.id) ?? null;

  const [facts, setFacts] = useState<Facts>({
    name: '',
    osType: guessOs(),
    osVersion: '',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
    managed: false,
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [removing, setRemoving] = useState<DeviceRow | null>(null);
  const [lost, setLost] = useState<DeviceRow | null>(null);
  const [country, setCountry] = useState('');

  useEffect(() => {
    if (current)
      setFacts({
        name: current.name,
        osType: current.os_type,
        osVersion: current.os_version,
        diskEncrypted: current.disk_encrypted,
        edrRunning: current.edr_running,
        firewallEnabled: current.firewall_enabled,
        managed: current.managed,
      });
    // Refill the form only when another device is chosen or it checks in again
  }, [current?.id, current?.last_checkin_at]);
  useEffect(() => {
    setCountry(me.data?.demoCountry ?? '');
  }, [me.data?.demoCountry]);

  const reloadAll = async () => {
    await Promise.all([me.reload(), devices.reload()]);
  };

  const validate = () => {
    const e: Record<string, string> = {};
    if (!current && !facts.name.trim()) e.name = 'Give this device a name, e.g. "Work laptop".';
    if (!/^[0-9][0-9A-Za-z.-]{0,30}$/.test(facts.osVersion.trim()))
      e.osVersion = 'Use a version like 26.1 or 10.0.22631.';
    setErrors(e);
    return Object.keys(e).length === 0;
  };

  const payload = () => ({
    osType: facts.osType,
    osVersion: facts.osVersion.trim(),
    diskEncrypted: facts.diskEncrypted,
    edrRunning: facts.edrRunning,
    firewallEnabled: facts.firewallEnabled,
    ...(demo ? { managed: facts.managed } : {}),
  });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!validate()) return;
    setBusy('submit');
    try {
      if (current) {
        const r = await http.post<PostureResult>(`/api/portal/devices/${current.id}/checkin`, payload());
        toast.success('Device facts reported', `Posture is now ${r.status}.`);
      } else {
        const r = await http.post<{ id: string; posture: PostureResult }>('/api/portal/devices', {
          name: facts.name.trim(),
          ownership: 'corporate',
          ...payload(),
        });
        toast.success('Device registered', `Posture: ${r.posture.status}.`);
      }
      await reloadAll();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(null);
    }
  };

  const recheck = async () => {
    if (!current) return;
    setBusy('recheck');
    try {
      const r = await http.post<PostureResult>(`/api/portal/devices/${current.id}/checkin`, {
        osType: current.os_type,
        osVersion: current.os_version,
        diskEncrypted: current.disk_encrypted,
        edrRunning: current.edr_running,
        firewallEnabled: current.firewall_enabled,
      });
      toast.success(
        'Posture re-checked',
        r.failed.length ? `${r.failed.length} check(s) still failing.` : 'All required checks pass.',
      );
      await reloadAll();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(null);
    }
  };

  const bindDemo = async (d: DeviceRow) => {
    setBusy(`use-${d.id}`);
    try {
      await http.post(`/api/portal/devices/${d.id}/use-demo`);
      toast.success(`This browser now acts as "${d.name}"`);
      await reloadAll();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(null);
    }
  };

  const setLocation = async (c: string) => {
    setCountry(c);
    try {
      await http.post('/api/portal/demo-location', { country: c || null });
      toast.success(c ? `Simulating a connection from ${c}` : 'Location simulation cleared');
      await me.reload();
    } catch (err) {
      toast.error(err);
    }
  };

  const checks = dev?.checks ?? [];
  const sortedChecks = [...checks].sort((a, b) => Number(a.passed) - Number(b.passed));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">My device</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Apps can require a registered device with a healthy security <PostureTerm />. Here's how this device measures
          up.
        </p>
      </div>
      {me.error ? <ErrorBanner error={me.error} onRetry={me.reload} /> : null}

      <Card>
        <CardHeader
          title="This device"
          description="The device bound to this browser."
          actions={
            current &&
            demo && (
              <Button
                variant="secondary"
                size="sm"
                onClick={recheck}
                loading={busy === 'recheck'}
                icon={<RefreshCw className="h-4 w-4" aria-hidden />}
              >
                Re-check posture
              </Button>
            )
          }
        />
        {me.loading && !me.data ? (
          <CardBody>
            <Skeleton className="h-24" />
          </CardBody>
        ) : !me.data ? null : !dev ? (
          <EmptyState
            icon={<Laptop className="h-6 w-6" />}
            title="This device isn't registered"
            description={
              me.data.guest?.restricted
                ? "You don't need to register one: as a guest you open apps in a protected view, from any computer."
                : demo
                  ? 'Register it with the device agent simulator below, or bind one of your seeded demo devices.'
                  : 'Install the device agent below. It registers this computer and links this browser to it.'
            }
          />
        ) : (
          <CardBody className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
            <div className="space-y-4">
              <div className="flex items-center gap-3">
                <span className="rounded-xl bg-slate-100 p-3 dark:bg-slate-800" aria-hidden>
                  <MonitorSmartphone className="h-6 w-6" />
                </span>
                <div>
                  <p className="font-semibold">{dev.name}</p>
                  <PostureBadge status={dev.posture} />
                </div>
              </div>
              <KeyValue
                items={[
                  ['Operating system', `${OS_LABEL[dev.osType] ?? dev.osType} ${dev.osVersion}`],
                  [
                    'Managed by IT',
                    dev.managed ? (
                      <Badge tone="success" dot>
                        Managed
                      </Badge>
                    ) : (
                      <Badge tone="warning" dot>
                        Not managed
                      </Badge>
                    ),
                  ],
                  ['Last check-in', timeAgo(dev.lastCheckinAt)],
                ]}
              />
            </div>
            <div>
              <h3 className="text-sm font-semibold">Security checks</h3>
              {!demo && (
                <p className="mt-1 text-xs text-slate-500">
                  Fixed something? The device agent re-checks every 5 minutes, or run{' '}
                  <code className="font-mono">dnb-agent checkin</code> on the device (Linux and macOS: with{' '}
                  <code className="font-mono">sudo</code>).
                </p>
              )}
              {sortedChecks.length === 0 ? (
                <p className="mt-2 text-sm text-slate-500">No checks recorded yet.</p>
              ) : (
                <ul className="divide-y divide-slate-100 dark:divide-slate-800" aria-label="Posture checks">
                  {sortedChecks.map((c) => (
                    <CheckLine
                      key={c.id}
                      passed={c.passed}
                      title={postureCheckLabel(c.id)}
                      message={c.message}
                      remediation={c.remediation}
                      severity={c.severity}
                    />
                  ))}
                </ul>
              )}
            </div>
          </CardBody>
        )}
      </Card>

      {demo && (
        <Card>
          <CardHeader
            title={demo ? 'Device agent simulator' : current ? 'Update device facts' : 'Register this device'}
            description={
              demo
                ? 'Demo mode: pretend to be the device agent and report security facts. In production these come from the real agent or MDM and cannot be self-reported.'
                : 'Report your device details so your administrator can verify it.'
            }
            actions={demo ? <Badge tone="warning">Simulator</Badge> : undefined}
          />
          <CardBody>
            <form onSubmit={submit} className="grid gap-4 md:grid-cols-2" noValidate>
              <Field
                label="Device name"
                required={!current}
                error={errors.name}
                hint={current ? 'Registered name (fixed).' : undefined}
              >
                <Input
                  value={facts.name}
                  onChange={(e) => setFacts({ ...facts, name: e.target.value })}
                  disabled={!!current}
                  placeholder="Work laptop"
                  maxLength={80}
                />
              </Field>
              <Field label="Operating system" error={errors.osType}>
                <Select
                  value={facts.osType}
                  onChange={(e) => setFacts({ ...facts, osType: e.target.value })}
                  options={OS_OPTIONS}
                />
              </Field>
              <Field
                label="OS version"
                required
                error={errors.osVersion}
                hint="e.g. 26.1 (macOS) or 10.0.22631 (Windows)"
              >
                <Input
                  value={facts.osVersion}
                  onChange={(e) => setFacts({ ...facts, osVersion: e.target.value })}
                  placeholder="26.1"
                />
              </Field>
              <div className="space-y-3 md:row-span-2">
                <Checkbox
                  checked={facts.diskEncrypted}
                  onChange={(v) => setFacts({ ...facts, diskEncrypted: v })}
                  label="Disk encryption on"
                  description="FileVault / BitLocker / LUKS"
                />
                <Checkbox
                  checked={facts.edrRunning}
                  onChange={(v) => setFacts({ ...facts, edrRunning: v })}
                  label="Endpoint protection (EDR) running"
                />
                <Checkbox
                  checked={facts.firewallEnabled}
                  onChange={(v) => setFacts({ ...facts, firewallEnabled: v })}
                  label="Firewall enabled"
                />
                {demo && (
                  <Checkbox
                    checked={facts.managed}
                    onChange={(v) => setFacts({ ...facts, managed: v })}
                    label="Managed by IT (simulated)"
                    description="Normally attested by MDM, never by the user."
                  />
                )}
              </div>
              <div className="flex items-end md:col-span-2">
                <Button type="submit" loading={busy === 'submit'}>
                  {current ? 'Report facts & re-check' : 'Register this device'}
                </Button>
              </div>
            </form>
          </CardBody>
        </Card>
      )}

      {!me.data?.guest?.restricted && (
        <AgentEnrollCard
          onEnrolled={() => {
            void me.reload();
            void devices.reload();
          }}
        />
      )}

      <Card>
        <CardHeader
          title="Your devices"
          description={
            demo
              ? 'Seeded demo devices can be bound to this browser to try different postures.'
              : 'Devices registered to your account.'
          }
        />
        {devices.loading && !devices.data ? (
          <CardBody>
            <Skeleton className="h-16" />
          </CardBody>
        ) : !devices.data ? (
          <CardBody>
            <ErrorBanner error={devices.error} onRetry={devices.reload} />
          </CardBody>
        ) : devices.data.items.length === 0 ? (
          <EmptyState
            icon={<Laptop className="h-6 w-6" />}
            title="No devices yet"
            description={
              demo
                ? 'Register this device above to get started.'
                : 'Install the device agent above to register this computer.'
            }
          />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {devices.data.items.map((d) => (
              <li key={d.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">
                    {d.name}{' '}
                    {d.current && (
                      <Badge tone="accent" className="ml-1">
                        This browser
                      </Badge>
                    )}
                  </p>
                  <p className="text-xs text-slate-500">
                    {OS_LABEL[d.os_type] ?? d.os_type} {d.os_version} · {d.managed ? 'managed' : 'unmanaged'} · checked
                    in {timeAgo(d.last_checkin_at)}
                  </p>
                </div>
                {d.lost_at ? (
                  <Badge tone="danger">Reported lost or stolen</Badge>
                ) : (
                  <PostureBadge status={d.posture_status} />
                )}
                {demo && !d.current && !d.lost_at && (
                  <Button size="sm" variant="secondary" onClick={() => bindDemo(d)} loading={busy === `use-${d.id}`}>
                    Use this demo device
                  </Button>
                )}
                {!d.lost_at && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setLost(d)}
                    aria-label={`Report ${d.name} lost or stolen`}
                    icon={<ShieldOff className="h-4 w-4" aria-hidden />}
                  >
                    Lost or stolen
                  </Button>
                )}
                {!d.lost_at && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setRemoving(d)}
                    aria-label={`Remove ${d.name}`}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  >
                    Remove
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>

      {demo && (
        <Card>
          <CardHeader
            title={
              <span className="inline-flex items-center gap-2">
                <Globe className="h-4 w-4" aria-hidden /> Simulate location
              </span>
            }
            description="Demo only: pretend your connection comes from another country to see location policies in action."
            actions={<Badge tone="warning">Demo</Badge>}
          />
          <CardBody className="max-w-md space-y-3">
            <Field label="Connect from">
              <Select value={country} onChange={(e) => void setLocation(e.target.value)} options={COUNTRIES} />
            </Field>
            {country === 'KP' || country === 'IR' ? (
              <Notice tone="warning">
                The seeded "Block embargoed locations" policy will deny every app from here.
              </Notice>
            ) : null}
          </CardBody>
        </Card>
      )}

      <ConfirmDialog
        open={!!lost}
        onClose={() => setLost(null)}
        title="Report this device lost or stolen?"
        confirmLabel="It's lost or stolen"
        description={
          lost
            ? `"${lost.name}" will be blocked for good: its certificate, device agent and browser binding stop working, apps opened on it close, and you are signed out everywhere except here. Tell your IT team too.`
            : undefined
        }
        onConfirm={async () => {
          try {
            await http.post(`/api/portal/devices/${lost!.id}/report-lost`);
            toast.success('Device blocked. You were signed out everywhere else.');
            await reloadAll();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title="Remove this device?"
        confirmLabel="Remove device"
        description={
          removing
            ? `"${removing.name}" will no longer be trusted. Apps that require a registered device will stop working on it.`
            : undefined
        }
        onConfirm={async () => {
          try {
            await http.del(`/api/portal/devices/${removing!.id}`);
            toast.success('Device removed');
            await reloadAll();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
