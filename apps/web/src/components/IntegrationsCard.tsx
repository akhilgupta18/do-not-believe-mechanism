import { useState, type FormEvent } from 'react';
import { Plus, ShieldCheck, Trash2 } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { timeAgo } from '../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CodeBlock,
  ConfirmDialog,
  Field,
  Input,
  Modal,
  SecretField,
  Select,
  Skeleton,
  useToast,
} from './ui';
import { ErrorBanner, Notice } from './common';
import { ConnectModal, LinkComputers, PROVIDER, type Connection } from './EdrConnect';

interface Integration {
  id: string;
  name: string;
  kind: 'mdm' | 'edr' | 'generic';
  enabled: boolean;
  last_event_at: string | null;
  events_total: number;
  webhookUrl: string | null;
  provider?: 'webhook' | Connection['provider'];
  region?: string | null;
  hosts?: number;
  linked?: number;
  failures?: number;
  last_error?: string | null;
}
const KIND: Record<Integration['kind'], string> = {
  mdm: 'MDM (compliance)',
  edr: 'EDR (alerts & status)',
  generic: 'Generic',
};

const SAMPLE = `# Sign: X-DNB-Signature = v1=HMAC_SHA256(secret, "<unix-ts>.<raw body>")
BODY='{"events":[{"type":"device.compliance","device":{"serialNumber":"C02XYZ123"},"compliant":true,"managed":true}]}'
TS=$(date +%s)
SIG="v1=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.* //')"
curl -X POST "$WEBHOOK_URL" -H 'content-type: application/json' \\
  -H "x-dnb-timestamp: $TS" -H "x-dnb-signature: $SIG" -d "$BODY"`;

/** Devices → MDM / EDR signal integrations. */
export function IntegrationsCard({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const q = useApiQuery<{ items: Integration[] }>('/api/integrations');
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ name: '', kind: 'mdm' as Integration['kind'] });
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ webhookUrl: string; secret: string; allowedEvents: string[] } | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [renewing, setRenewing] = useState<Connection | null>(null);
  const [linking, setLinking] = useState<Connection | null>(null);
  const [syncing, setSyncing] = useState<string | null>(null);
  const sync = async (id: string) => {
    setSyncing(id);
    try {
      const r = await http.post<{ alerts: number; hosts: number | null }>(`/api/integrations/${id}/sync`);
      toast.success('Read', `${r.hosts ?? 0} computers${r.alerts ? `, ${r.alerts} new or changed alerts` : ''}.`);
    } catch (e) {
      toast.error(e);
    } finally {
      await q.reload();
      setSyncing(null);
    }
  };
  const [removing, setRemoving] = useState<Integration | null>(null);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return;
    setBusy(true);
    try {
      setCreated(await http.post('/api/integrations', { name: form.name.trim(), kind: form.kind }));
      setAdding(false);
      setForm({ name: '', kind: 'mdm' });
      await q.reload();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="MDM & EDR integrations"
        description="Connect CrowdStrike, Microsoft Defender, Intune or Jamf Pro directly, or let others send device compliance and alerts to a webhook. MDM verdicts are the authoritative 'managed' attestation; EDR alerts become risk signals that immediately restrict access."
        actions={
          canWrite && (
            <>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setConnecting(true)}
                icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
              >
                Connect a service
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setAdding(true)}
                icon={<Plus className="h-4 w-4" aria-hidden />}
              >
                Add integration
              </Button>
            </>
          )
        }
      />
      <CardBody>
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-16" />
        ) : q.data.items.length === 0 ? (
          <p className="text-sm text-slate-500">
            No integrations yet. Without one, device facts come only from the device agent.
          </p>
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {q.data.items.map((i) =>
              i.provider && i.provider !== 'webhook' ? (
                <li key={i.id} className="space-y-2 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {i.name} <Badge>{PROVIDER[i.provider]}</Badge>{' '}
                        {i.failures ? (
                          <Badge tone="danger" dot>
                            Can't be read
                          </Badge>
                        ) : (
                          <Badge tone="success" dot>
                            Connected
                          </Badge>
                        )}
                      </p>
                      <p className="text-xs text-slate-500">
                        {i.linked} of {i.hosts} computers linked to a device
                        {i.last_event_at ? ` · read ${timeAgo(i.last_event_at)}` : ''}
                      </p>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      <Button
                        variant={i.linked ? 'ghost' : 'secondary'}
                        size="sm"
                        onClick={() => setLinking(i as Connection)}
                      >
                        Link computers
                      </Button>
                      {canWrite && (
                        <>
                          <Button variant="ghost" size="sm" loading={syncing === i.id} onClick={() => void sync(i.id)}>
                            Read now
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => setRenewing(i as Connection)}>
                            New key
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => setRemoving(i)}
                            icon={<Trash2 className="h-4 w-4" aria-hidden />}
                          >
                            Delete
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                  {i.last_error && (
                    <Notice tone="danger" title="DNB hears nothing new">
                      {i.last_error} What it said before still counts.
                    </Notice>
                  )}
                </li>
              ) : (
                <li key={i.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      {i.name} <Badge>{KIND[i.kind]}</Badge>{' '}
                      {i.last_event_at ? (
                        <Badge tone="success" dot>
                          Receiving
                        </Badge>
                      ) : (
                        <Badge dot>No events yet</Badge>
                      )}
                    </p>
                    <p className="truncate font-mono text-xs text-slate-500">{i.webhookUrl}</p>
                    <p className="text-xs text-slate-500">
                      {i.events_total} event(s) applied{i.last_event_at ? ` · last ${timeAgo(i.last_event_at)}` : ''}
                    </p>
                  </div>
                  {canWrite && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setRemoving(i)}
                      icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    >
                      Delete
                    </Button>
                  )}
                </li>
              ),
            )}
          </ul>
        )}
      </CardBody>

      <ConnectModal
        open={connecting || !!renewing}
        renew={renewing}
        onClose={() => {
          setConnecting(false);
          setRenewing(null);
        }}
        onDone={(made) => {
          void q.reload();
          if (made) setLinking({ id: made.id, name: 'the new connection', provider: made.provider, region: null });
        }}
      />
      {linking && (
        <LinkComputers connection={linking} canWrite={canWrite} onClose={() => setLinking(null)} onChange={q.reload} />
      )}

      <Modal
        open={adding}
        onClose={() => setAdding(false)}
        size="sm"
        title="Add an integration"
        description="Each integration gets its own webhook URL and signing secret."
        footer={
          <>
            <Button variant="secondary" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button type="submit" form="add-intg" loading={busy} disabled={!form.name.trim()}>
              Create
            </Button>
          </>
        }
      >
        <form id="add-intg" onSubmit={add} className="space-y-4">
          <Field label="Name" required>
            <Input
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="Intune"
              maxLength={80}
              autoFocus
            />
          </Field>
          <Field label="Type" hint="Limits which events the integration may send.">
            <Select
              value={form.kind}
              onChange={(e) => setForm({ ...form, kind: e.target.value as Integration['kind'] })}
              options={Object.entries(KIND).map(([value, label]) => ({ value, label }))}
            />
          </Field>
        </form>
      </Modal>

      <Modal
        open={!!created}
        shownOnce
        onClose={() => setCreated(null)}
        size="lg"
        title="Integration created: copy the secret now"
        description="The secret is shown only once. Configure your MDM/EDR (or a small relay such as a Logic App or Lambda) to POST signed events."
        footer={<Button onClick={() => setCreated(null)}>I've copied it</Button>}
      >
        {created && (
          <div className="space-y-4">
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">Webhook URL</p>
              <SecretField value={created.webhookUrl} label="Webhook URL" />
            </div>
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">Signing secret</p>
              <SecretField value={created.secret} label="Signing secret" />
            </div>
            <Notice title="Allowed events">
              {created.allowedEvents.join(', ')}. Requests older than 5 minutes are rejected.
            </Notice>
            <CodeBlock code={SAMPLE} label="Example (bash)" />
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Delete "${removing?.name}"?`}
        confirmLabel="Delete integration"
        description={`DNB hears nothing more from it. What it reported about devices no longer counts: computers it called non-compliant may get access again. ${removing?.provider ? 'Its open risk signals are closed, too, and no longer restrict anyone.' : 'Risk signals it raised stay open until somebody resolves them.'}`}
        onConfirm={async () => {
          try {
            const r = await http.del<{ devices: number; stillManaged: number }>(`/api/integrations/${removing!.id}`);
            toast.success(
              'Integration deleted',
              r.devices
                ? `What it reported about ${r.devices} device(s) no longer counts.${r.stillManaged ? ` ${r.stillManaged} of them stay marked as managed: check them under Devices if its secret leaked.` : ''}`
                : undefined,
            );
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
