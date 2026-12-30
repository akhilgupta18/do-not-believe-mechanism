import { useState, type FormEvent } from 'react';
import { MessageSquare, Pencil, Plus, Send, Trash2 } from 'lucide-react';
import { changedMeanwhile, http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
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
  Modal,
  Select,
  Skeleton,
  Switch,
  useToast,
} from './ui';
import { ErrorBanner, FieldGroup, Notice } from './common';
import { CATEGORIES } from './EmailCard';

type Kind = 'slack' | 'teams';
interface Channel {
  seen?: string;
  id: string;
  kind: Kind;
  name: string;
  host: string;
  enabled: boolean;
  categories: string[];
  lastDeliveryAt: string | null;
  lastError: string | null;
}
const PRODUCT: Record<Kind, string> = { slack: 'Slack', teams: 'Microsoft Teams' };
const HOW: Record<Kind, string> = {
  slack:
    'In Slack: create an app (api.slack.com/apps), turn on Incoming Webhooks, add one for the channel and copy its URL.',
  teams:
    "In Teams: open the channel's menu, choose Workflows, pick the template that posts to a channel when a webhook request is received, and copy its URL.",
};
const ALL = CATEGORIES.map((c) => c.key);

/** Settings → Alerts in Slack and Teams: channels that get the same alerts through an incoming webhook. */
export function ChatAlertsCard() {
  const { can, session } = useSession();
  const canWrite = can('settings:write') && !session?.user?.breakGlass;
  const toast = useToast();
  const q = useApiQuery<{ items: Channel[] }>('/api/settings/alert-channels');
  const [editing, setEditing] = useState<Channel | 'new' | null>(null);
  const [removing, setRemoving] = useState<Channel | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<{ id: string; ok: boolean; message: string } | null>(null);

  const test = async (c: Channel) => {
    setBusy(c.id);
    setResult(null);
    try {
      setResult({
        id: c.id,
        ...(await http.post<{ ok: boolean; message: string }>(`/api/settings/alert-channels/${c.id}/test`)),
      });
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const toggle = async (c: Channel, enabled: boolean) => {
    try {
      await http.patch(`/api/settings/alert-channels/${c.id}`, { enabled });
      toast.success(enabled ? `Alerts to ${c.name} are on` : `Alerts to ${c.name} are paused`);
      await q.reload();
    } catch (e) {
      toast.error(e);
    }
  };

  return (
    <Card id="alert-channels">
      <CardHeader
        title="Alerts in Slack and Teams"
        description="Post the same alerts to a channel. Works with or without email."
        actions={
          canWrite && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setEditing('new')}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              Add channel
            </Button>
          )
        }
      />
      <CardBody>
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-16" />
        ) : q.data.items.length === 0 ? (
          <EmptyState
            icon={<MessageSquare className="h-5 w-5" aria-hidden />}
            title="No channels yet"
            description={
              canWrite
                ? 'Add a Slack or Teams channel with its webhook URL.'
                : 'A super admin can add a Slack or Teams channel.'
            }
          />
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {q.data.items.map((c) => (
              <li key={c.id} className="space-y-3 py-4 first:pt-0 last:pb-0" data-testid={`channel-${c.name}`}>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                      {c.name} <Badge tone="neutral">{PRODUCT[c.kind]}</Badge>
                      {c.enabled && c.lastError && <Badge tone="danger">Not working</Badge>}
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      {c.categories.length === ALL.length
                        ? 'All alerts'
                        : CATEGORIES.filter((k) => c.categories.includes(k.key))
                            .map((k) => k.label)
                            .join(', ')}{' '}
                      · {c.host}
                      {c.lastDeliveryAt ? ` · last alert ${formatDateTime(c.lastDeliveryAt)}` : ''}
                    </p>
                  </div>
                  {canWrite ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={busy === c.id}
                        onClick={() => test(c)}
                        icon={<Send className="h-4 w-4" aria-hidden />}
                      >
                        Send test
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Edit ${c.name}`}
                        onClick={() => setEditing(c)}
                        icon={<Pencil className="h-4 w-4" aria-hidden />}
                      >
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Remove ${c.name}`}
                        onClick={() => setRemoving(c)}
                        icon={<Trash2 className="h-4 w-4" aria-hidden />}
                      >
                        Remove
                      </Button>
                    </div>
                  ) : (
                    !c.enabled && <Badge tone="warning">Paused</Badge>
                  )}
                </div>
                {canWrite && (
                  <Switch checked={c.enabled} onChange={(v) => void toggle(c, v)} label={`Send alerts to ${c.name}`} />
                )}
                {result?.id === c.id ? (
                  <Notice
                    tone={result.ok ? 'success' : 'danger'}
                    title={result.ok ? 'Test message sent' : 'The test message was not sent'}
                  >
                    {result.message}
                  </Notice>
                ) : (
                  c.enabled &&
                  c.lastError && (
                    <Notice tone="danger" title="The last alert was not sent">
                      {c.lastError} It is tried again.
                    </Notice>
                  )
                )}
              </li>
            ))}
          </ul>
        )}
      </CardBody>
      {editing && (
        <ChannelModal
          channel={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            setResult(null);
            await q.reload();
          }}
        />
      )}
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.name}?`}
        confirmLabel="Remove channel"
        description="No more alerts are posted there, and the saved webhook is deleted. Also delete the webhook in Slack or Teams if nothing else uses it."
        onConfirm={async () => {
          try {
            await http.del(`/api/settings/alert-channels/${removing!.id}`);
            toast.success('Channel removed');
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

function ChannelModal({
  channel: c,
  onClose,
  onSaved,
}: {
  channel: Channel | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const toast = useToast();
  const [kind, setKind] = useState<Kind>(c?.kind ?? 'slack');
  const [name, setName] = useState(c?.name ?? '');
  const [url, setUrl] = useState('');
  const [categories, setCategories] = useState<string[]>(c?.categories ?? ALL);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const save = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setErrors({});
    setError(null);
    try {
      if (c)
        await http.patch(`/api/settings/alert-channels/${c.id}`, {
          seen: c.seen,
          ...(name.trim() !== c.name ? { name: name.trim() } : {}),
          url: url.trim() || undefined,
          ...([...categories].sort((a, b) => a.localeCompare(b)).join() !==
          [...c.categories].sort((a, b) => a.localeCompare(b)).join()
            ? { categories }
            : {}),
        });
      else await http.post('/api/settings/alert-channels', { kind, name: name.trim(), url: url.trim(), categories });
      toast.success(c ? 'Channel saved' : 'Channel added', 'Send a test message to check it.');
      await onSaved();
    } catch (e) {
      if (changedMeanwhile(e)) {
        toast.error(e);
        await onSaved();
        return;
      } // opened again, it shows what is there now
      if (isApiError(e) && Object.keys(e.fields).length) setErrors(e.fields);
      else setError(e);
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={c ? `Edit ${c.name}` : 'Add a Slack or Teams channel'}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="alert-channel"
            loading={busy}
            disabled={!name.trim() || (!c && !url.trim()) || categories.length === 0}
          >
            {c ? 'Save' : 'Add channel'}
          </Button>
        </>
      }
    >
      <form id="alert-channel" onSubmit={save} className="space-y-4" noValidate>
        {error ? <ErrorBanner error={error} /> : null}
        {!c && (
          <Field label="Where">
            <Select
              value={kind}
              onChange={(e) => setKind(e.target.value as Kind)}
              options={[
                { value: 'slack', label: PRODUCT.slack },
                { value: 'teams', label: PRODUCT.teams },
              ]}
            />
          </Field>
        )}
        <Field label="Name" required error={errors.name} hint="How it appears here, for example the channel's name.">
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="#security-alerts" />
        </Field>
        <Field
          label="Webhook URL"
          required={!c}
          error={errors.url}
          hint={
            c
              ? 'Saved. Leave empty to keep it.'
              : `${HOW[kind]} Treat it like a password: whoever has it can post there.`
          }
        >
          <Input
            type="password"
            autoComplete="off"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            maxLength={2000}
            placeholder="https://"
          />
        </Field>
        <FieldGroup legend="Alert about" error={errors.categories}>
          <div className="grid gap-3 sm:grid-cols-2">
            {CATEGORIES.map((k) => (
              <Checkbox
                key={k.key}
                checked={categories.includes(k.key)}
                label={k.label}
                onChange={(v) => setCategories(v ? [...categories, k.key] : categories.filter((x) => x !== k.key))}
              />
            ))}
          </div>
        </FieldGroup>
      </form>
    </Modal>
  );
}
