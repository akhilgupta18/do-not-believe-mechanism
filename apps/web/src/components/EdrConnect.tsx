import { useState, type FormEvent } from 'react';
import { http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { timeAgo } from '../lib/format';
import { Badge, Button, Field, Input, Modal, Select, Skeleton, useToast } from './ui';
import { ErrorBanner, Notice, SearchInput } from './common';

export interface Connection {
  id: string;
  name: string;
  provider: 'crowdstrike' | 'defender' | 'intune' | 'jamf';
  region: string | null;
}
export const PROVIDER = {
  crowdstrike: 'CrowdStrike Falcon',
  defender: 'Microsoft Defender',
  intune: 'Microsoft Intune',
  jamf: 'Jamf Pro',
} as const;
/** Device management: says whether a computer is the company's. The others say whether something is wrong with it. */
export const manages = (p: Connection['provider']) => p === 'intune' || p === 'jamf';
const EXAMPLE = { crowdstrike: 'Falcon', defender: 'Defender', intune: 'Intune', jamf: 'Jamf' } as const;
const RIGHTS: Record<Connection['provider'], [title: string, how: string]> = {
  crowdstrike: [
    'Scopes: Alerts (Read) and Hosts (Read)',
    'Create an API client under Support and resources → API clients and keys. Give it nothing else.',
  ],
  defender: [
    'Permissions: Alert.Read.All and Machine.Read.All',
    "Application permissions of WindowsDefenderATP on an app registration, with your administrator's consent. Give it nothing else.",
  ],
  intune: [
    'Permission: DeviceManagementManagedDevices.Read.All',
    "An application permission of Microsoft Graph on an app registration, with your administrator's consent. Give it nothing else.",
  ],
  jamf: [
    'Privilege: Read Computers',
    'Under Settings → API roles and clients, create a role with this one privilege and a client with this role.',
  ],
};
const CLOUDS = ['us-1', 'us-2', 'us-3', 'eu-1', 'us-gov-1', 'us-gov-2'].map((value) => ({
  value,
  label: value.toUpperCase(),
}));
const EMPTY = { name: '', provider: 'crowdstrike' as Connection['provider'], region: 'us-1', clientId: '', secret: '' };

/** Connect a service, or give a connection a new key (`renew`). */
export function ConnectModal({
  open,
  renew,
  onClose,
  onDone,
}: {
  open: boolean;
  renew?: Connection | null;
  onClose: () => void;
  onDone: (made: { id: string; computers: number; provider: Connection['provider'] } | null) => void;
}) {
  const toast = useToast();
  const [f, setF] = useState(EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const provider = renew?.provider ?? f.provider;
  const region = renew?.region ?? f.region;
  const falcon = provider === 'crowdstrike';
  const jamf = provider === 'jamf';
  const close = () => {
    setF(EMPTY);
    setErrors({});
    setProblem(null);
    onClose();
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrors({});
    setProblem(null);
    const key = { provider, region: region.trim(), clientId: f.clientId.trim(), secret: f.secret.trim() };
    try {
      onDone(
        renew
          ? (await http.put(`/api/integrations/${renew.id}/key`, key), null)
          : {
              ...(await http.post<{ id: string; computers: number }>('/api/integrations/connect', {
                name: f.name.trim(),
                key,
              })),
              provider,
            },
      );
      toast.success(renew ? 'New key saved' : 'Connected');
      close();
    } catch (err) {
      if (isApiError(err) && err.code === 'VALIDATION_FAILED') {
        setProblem(err.message);
        setErrors(Object.fromEntries(Object.entries(err.fields).map(([k, v]) => [k.replace(/^key\./, ''), v])));
      } else toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={close}
      title={renew ? `New key for ${renew.name}` : 'Connect a service'}
      description="DNB reads alerts and the list of computers. It changes nothing there. The key is tried before it is saved, and stored encrypted."
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="edr-connect"
            loading={busy}
            disabled={(!renew && !f.name.trim()) || !f.clientId.trim() || !f.secret.trim() || !region.trim()}
          >
            {renew ? 'Save key' : 'Connect'}
          </Button>
        </>
      }
    >
      <form id="edr-connect" onSubmit={save} className="space-y-4" noValidate>
        {!renew && (
          <>
            <Field label="Product">
              <Select
                value={provider}
                onChange={(e) => {
                  const p = e.target.value as Connection['provider'];
                  setF({ ...f, provider: p, region: p === 'crowdstrike' ? 'us-1' : '' });
                }}
                options={Object.entries(PROVIDER).map(([value, label]) => ({ value, label }))}
              />
            </Field>
            <Field label="Name" required error={errors.name}>
              <Input
                value={f.name}
                onChange={(e) => setF({ ...f, name: e.target.value })}
                placeholder={EXAMPLE[provider]}
                maxLength={80}
              />
            </Field>
            {falcon ? (
              <Field label="Cloud" hint="In the address of your Falcon console, or on the API client's page.">
                <Select value={region} onChange={(e) => setF({ ...f, region: e.target.value })} options={CLOUDS} />
              </Field>
            ) : jamf ? (
              <Field label="Jamf Pro server" required error={errors.region}>
                <Input
                  value={region}
                  onChange={(e) => setF({ ...f, region: e.target.value })}
                  placeholder="acme.jamfcloud.com"
                />
              </Field>
            ) : (
              <Field label="Entra tenant ID" required error={errors.region}>
                <Input
                  value={region}
                  onChange={(e) => setF({ ...f, region: e.target.value })}
                  className="font-mono text-xs"
                />
              </Field>
            )}
          </>
        )}
        <Field label={falcon || jamf ? 'Client ID' : 'Application (client) ID'} required error={errors.clientId}>
          <Input
            value={f.clientId}
            onChange={(e) => setF({ ...f, clientId: e.target.value })}
            autoComplete="off"
            className="font-mono text-xs"
          />
        </Field>
        <Field
          label="Client secret"
          required
          error={errors.secret && !problem?.endsWith(errors.secret) ? errors.secret : undefined}
        >
          <Input
            type="password"
            value={f.secret}
            onChange={(e) => setF({ ...f, secret: e.target.value })}
            autoComplete="new-password"
          />
        </Field>
        <Notice title={RIGHTS[provider][0]}>{RIGHTS[provider][1]}</Notice>
        {problem && (
          <Notice tone="danger" title="Not saved">
            {problem}
          </Notice>
        )}
      </form>
    </Modal>
  );
}

interface Host {
  host_id: string;
  hostname: string | null;
  serial_number: string | null;
  platform: string | null;
  last_seen_at: string | null;
  state: 'running' | 'off' | 'contained';
  managed?: boolean | null;
  compliant?: boolean | null;
  encrypted?: boolean | null;
  device_id: string | null;
  device_name?: string | null;
}
interface Device {
  id: string;
  name: string;
  user_email: string;
  linkedElsewhere: boolean;
  edr_host_id: string | null;
}
interface Suggestion {
  hostId: string;
  deviceId: string;
  by: string;
}
const STATE = {
  running: (
    <Badge tone="success" dot>
      Protected
    </Badge>
  ),
  off: (
    <Badge tone="danger" dot>
      Not working
    </Badge>
  ),
  contained: (
    <Badge tone="danger" dot>
      Cut off
    </Badge>
  ),
};
/** What device management says about it. */
const managedState = (h: Host) =>
  h.managed === false ? (
    <Badge tone="danger" dot>
      Not managed
    </Badge>
  ) : h.compliant === false ? (
    <Badge tone="danger" dot>
      Not compliant
    </Badge>
  ) : (
    <Badge tone="success" dot>
      Managed
    </Badge>
  );
const SHOWN = 100;

/** Which computer of the service is which device. DNB suggests; a person confirms. */
export function LinkComputers({
  connection,
  canWrite,
  onClose,
  onChange,
}: {
  connection: Connection;
  canWrite: boolean;
  onClose: () => void;
  onChange: () => void;
}) {
  const toast = useToast();
  const q = useApiQuery<{ hosts: Host[]; devices: Device[]; suggestions: Suggestion[] }>(
    `/api/integrations/${connection.id}/hosts`,
  );
  const [find, setFind] = useState('');
  const [busy, setBusy] = useState(false);
  const link = async (links: { deviceId: string; hostId: string | null }[]) => {
    setBusy(true);
    try {
      for (let i = 0; i < links.length; i += 1000)
        await http.post(`/api/integrations/${connection.id}/links`, { links: links.slice(i, i + 1000) });
      toast.success('Saved');
      onChange();
    } catch (e) {
      toast.error(e);
    } finally {
      await q.reload();
      setBusy(false);
    }
  };
  const d = q.data;
  const by = new Map(d?.suggestions.map((s) => [s.hostId, s]));
  const name = new Map(d?.devices.map((v) => [v.id, `${v.name} (${v.user_email})`]));
  const free = d?.devices.filter((v) => !v.edr_host_id && !v.linkedElsewhere) ?? [];
  const hosts = (d?.hosts ?? []).filter((h) =>
    `${h.hostname} ${h.serial_number} ${name.get(h.device_id ?? '') ?? ''}`
      .toLowerCase()
      .includes(find.trim().toLowerCase()),
  );
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={`Computers in ${connection.name}`}
      description={
        manages(connection.provider)
          ? "Linking says: this device is that company computer. It then counts as managed for as long as it is managed there. A computer's own name or serial number is not proof, so compare them with your list."
          : "Alerts and protection count for a device only once you say which computer it is. A computer's own name or serial number is not proof."
      }
      footer={<Button onClick={onClose}>Done</Button>}
    >
      {q.error ? (
        <ErrorBanner error={q.error} onRetry={q.reload} />
      ) : !d ? (
        <Skeleton className="h-40" />
      ) : (
        <div className="space-y-4">
          {canWrite && d.suggestions.length > 0 && (
            <Notice title={`${d.suggestions.length} probable match${d.suggestions.length === 1 ? '' : 'es'}`}>
              <p>
                Same serial number or name, and only one computer and one device each. Look through them below first.
              </p>
              <Button
                size="sm"
                className="mt-2"
                loading={busy}
                onClick={() => void link(d.suggestions.map(({ hostId, deviceId }) => ({ hostId, deviceId })))}
              >
                Confirm all {d.suggestions.length}
              </Button>
            </Notice>
          )}
          <SearchInput
            value={find}
            onChange={setFind}
            placeholder="Name, serial number or person"
            label="Search computers"
          />
          {!hosts.length && (
            <p className="text-sm text-slate-500">
              {d.hosts.length ? 'No computers match.' : 'The service lists no computers.'}
            </p>
          )}
          <ul className="divide-y divide-slate-200 dark:divide-slate-800" aria-label="Computers">
            {hosts.slice(0, SHOWN).map((h) => {
              const s = by.get(h.host_id);
              return (
                <li key={h.host_id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm">
                  <div className="min-w-0">
                    <p className="font-medium">
                      {h.hostname ?? h.host_id} {manages(connection.provider) ? managedState(h) : STATE[h.state]}
                    </p>
                    <p className="text-xs text-slate-500">
                      {[h.platform, h.serial_number, h.last_seen_at ? `seen ${timeAgo(h.last_seen_at)}` : null]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  </div>
                  {h.device_id ? (
                    <span className="flex items-center gap-2">
                      {name.get(h.device_id) ?? h.device_name ?? 'a device'}
                      {canWrite && (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => void link([{ deviceId: h.device_id!, hostId: null }])}
                        >
                          Unlink
                        </Button>
                      )}
                    </span>
                  ) : (
                    canWrite && (
                      <span className="flex items-center gap-2">
                        {s && (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            title={`Same ${s.by}`}
                            onClick={() => void link([{ deviceId: s.deviceId, hostId: h.host_id }])}
                          >
                            It's {name.get(s.deviceId)}
                          </Button>
                        )}
                        <Select
                          aria-label={`Device of ${h.hostname ?? h.host_id}`}
                          value=""
                          disabled={busy}
                          onChange={(e) => {
                            if (e.target.value) void link([{ deviceId: e.target.value, hostId: h.host_id }]);
                          }}
                          options={[
                            { value: '', label: 'Choose a device…' },
                            ...free.map((v) => ({ value: v.id, label: `${v.name} (${v.user_email})` })),
                          ]}
                        />
                      </span>
                    )
                  )}
                </li>
              );
            })}
          </ul>
          {hosts.length > SHOWN && (
            <p className="text-sm text-slate-500">
              {SHOWN} of {hosts.length} shown. Search for the others.
            </p>
          )}
        </div>
      )}
    </Modal>
  );
}
