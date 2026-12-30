import { useState } from 'react';
import { Clock } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import type { PortalApp } from '../lib/types';
import { Badge, Button, Card, CardHeader, ConfirmDialog, Field, Modal, Select, Textarea, useToast } from './ui';
import { DURATIONS, durationLabel, type AccessRequest } from '../lib/accessRequests';

/** Ask for an app for a while, with a reason (apps that take requests), or how to ask otherwise. */
export function RequestAccessModal({
  app,
  supportContact,
  onClose,
  onDone,
}: {
  app: PortalApp | null;
  supportContact?: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const toast = useToast();
  const [reason, setReason] = useState('');
  const [minutes, setMinutes] = useState('');
  const [readOnly, setReadOnly] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  if (!app) return null;
  const max = app.requests?.maxMinutes ?? 0;
  const offered = DURATIONS.filter((m) => m <= max);
  const chosen = Number(minutes || offered.find((m) => m === 240) || offered.at(-1) || 60);
  if (!app.requests) {
    return (
      <Modal
        open
        onClose={onClose}
        title={`Request access to ${app.name}`}
        footer={<Button onClick={onClose}>Got it</Button>}
      >
        <div className="space-y-3 text-sm text-slate-700 dark:text-slate-300">
          <p>
            You aren't covered by any access policy for this app yet, and it doesn't take requests here. Access is
            managed by the application owner and your security team.
          </p>
          <p className="font-medium">
            To ask for access, contact the app owner or {supportContact || 'your IT help desk'} and include:
          </p>
          <ul className="list-disc space-y-1 pl-5">
            <li>
              The app name: <strong>{app.name}</strong> ({app.alias})
            </li>
            <li>Why you need access and for how long</li>
            <li>Your team or manager</li>
          </ul>
          <p className="text-xs text-slate-500">
            Once a policy covers you, the app will appear in "My apps" automatically.
          </p>
        </div>
      </Modal>
    );
  }
  if (app.request?.status === 'pending') {
    return (
      <Modal
        open
        onClose={onClose}
        title={`Your request for ${app.name}`}
        footer={<Button onClick={onClose}>Close</Button>}
      >
        <p className="text-sm">
          You asked for {durationLabel(app.request.minutes)}. The app's owner or a security admin decides; you get an
          email when they do, if email is set up.
        </p>
      </Modal>
    );
  }
  const submit = async () => {
    if (reason.trim().length < 5) {
      setError('Say why you need access (at least a few words).');
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await http.post(`/api/portal/apps/${app.id}/requests`, { reason: reason.trim(), minutes: chosen, readOnly });
      toast.success('Request sent', `The owner of ${app.name} or a security admin decides.`);
      onDone();
    } catch (e) {
      if (isApiError(e)) setError(e.fields.reason ?? e.fields.minutes);
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={`Ask for ${app.name}`}
      description="For a while, with a reason. Access ends by itself; your device and sign-in still need to meet the app's requirements."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} loading={busy}>
            Send request
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field
          label="Why do you need it?"
          required
          error={error}
          hint="e.g. Incident #123: checking the production logs"
        >
          <Textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={3} />
        </Field>
        <Field label="For how long">
          <Select
            value={String(chosen)}
            onChange={(e) => setMinutes(e.target.value)}
            options={offered.map((m) => ({ value: String(m), label: durationLabel(m) }))}
          />
        </Field>
        {app.appType === 'web' && (
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} /> Read-only is
            enough
          </label>
        )}
      </div>
    </Modal>
  );
}

/** My open requests and temporary access, with a way to withdraw or end them. */
export function MyRequests({ reloadApps }: { reloadApps: () => void }) {
  const toast = useToast();
  const q = useApiQuery<{ items: AccessRequest[] }>('/api/portal/requests');
  const [ending, setEnding] = useState<AccessRequest | null>(null);
  const open = (q.data?.items ?? []).filter((r) => r.status === 'pending' || r.status === 'approved');
  const recent = (q.data?.items ?? []).filter((r) => r.status === 'denied').slice(0, 3);
  if (!open.length && !recent.length) return null;
  return (
    <Card>
      <CardHeader title="My access requests" />
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {[...open, ...recent].map((r) => (
          <li key={r.id} className="flex flex-wrap items-center gap-3 px-5 py-3 text-sm">
            <Clock className="h-4 w-4 text-slate-400" aria-hidden />
            <span className="font-medium">{r.application.name}</span>
            <Badge tone={r.status === 'approved' ? 'success' : r.status === 'pending' ? 'warning' : 'danger'}>
              {r.status === 'approved' ? 'Active' : r.status === 'pending' ? 'Waiting' : 'Not approved'}
            </Badge>
            <span className="text-slate-500">
              {r.status === 'approved' && r.expiresAt
                ? `until ${formatDateTime(r.expiresAt)}`
                : r.status === 'pending'
                  ? `${durationLabel(r.minutes)}, asked ${timeAgo(r.createdAt)}`
                  : (r.note ?? '')}
            </span>
            {r.status !== 'denied' && (
              <Button size="sm" variant="secondary" className="ml-auto" onClick={() => setEnding(r)}>
                {r.status === 'pending' ? 'Withdraw' : 'End now'}
              </Button>
            )}
          </li>
        ))}
      </ul>
      <ConfirmDialog
        open={!!ending}
        onClose={() => setEnding(null)}
        title={ending?.status === 'pending' ? 'Withdraw this request?' : 'End your temporary access now?'}
        confirmLabel={ending?.status === 'pending' ? 'Withdraw' : 'End now'}
        onConfirm={async () => {
          try {
            await http.post(`/api/portal/requests/${ending!.id}/withdraw`);
            toast.success('Done');
            await q.reload();
            reloadApps();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
