import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Plus, ShieldAlert } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { timeAgo } from '../../lib/format';
import type { RiskSignal } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  SkeletonRows,
  Tabs,
  Textarea,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader } from '../../components/common';
import { UserSelect } from '../../components/UserPicker';

const SEV_TONE = { low: 'neutral', medium: 'warning', high: 'danger', critical: 'danger' } as const;

function RaiseModal({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [f, setF] = useState({ userId: '', kind: 'suspicious_activity', severity: 'medium', description: '' });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!f.userId) errs.userId = 'Choose the affected user.';
    if (!/^[a-z_]{2,40}$/.test(f.kind)) errs.kind = 'Use lowercase letters and underscores, e.g. leaked_credentials.';
    if (!f.description.trim()) errs.description = 'Describe what happened.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      await http.post('/api/risk-signals', {
        userId: f.userId,
        kind: f.kind,
        severity: f.severity,
        description: f.description.trim(),
        source: 'manual',
      });
      toast.success('Risk signal raised', "It immediately raises the user's risk score for access decisions.");
      setF({ userId: '', kind: 'suspicious_activity', severity: 'medium', description: '' });
      onDone();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Raise a risk signal"
      description="Signals raise the user's risk score, which policies and guardrails use to deny risky access."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="risk-form" loading={busy}>
            Raise signal
          </Button>
        </>
      }
    >
      <form id="risk-form" onSubmit={submit} className="space-y-4" noValidate>
        <Field label="User" required error={errors.userId}>
          <UserSelect
            guests
            value={f.userId}
            onChange={(userId) => setF({ ...f, userId })}
            placeholder="Choose a user…"
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Kind" required error={errors.kind}>
            <Input value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} />
          </Field>
          <Field label="Severity">
            <Select
              value={f.severity}
              onChange={(e) => setF({ ...f, severity: e.target.value })}
              options={['low', 'medium', 'high', 'critical'].map((v) => ({
                value: v,
                label: v[0]!.toUpperCase() + v.slice(1),
              }))}
            />
          </Field>
        </div>
        <Field label="Description" required error={errors.description}>
          <Textarea
            value={f.description}
            onChange={(e) => setF({ ...f, description: e.target.value })}
            maxLength={500}
            rows={3}
          />
        </Field>
      </form>
    </Modal>
  );
}

export default function RiskPage() {
  useDocumentTitle('Risk signals');
  const { can } = useSession();
  const toast = useToast();
  const [status, setStatus] = useState('open');
  const list = useApiQuery<{ items: RiskSignal[]; truncated?: boolean }>('/api/risk-signals', { status });
  const [raise, setRaise] = useState(false);
  const [resolve, setResolve] = useState<RiskSignal | null>(null);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk signals"
        description="Signals from integrations, the platform and analysts. Open signals increase a user's risk score in every access decision."
        actions={
          can('risk:write') && (
            <Button onClick={() => setRaise(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
              Raise signal
            </Button>
          )
        }
      />
      <Card>
        <div className="px-4 pt-3">
          <Tabs
            idBase="risk"
            value={status}
            onChange={setStatus}
            tabs={[
              { id: 'open', label: 'Open' },
              { id: 'resolved', label: 'Resolved' },
            ]}
            className="border-b-0"
          />
        </div>
        <div
          className="border-t border-slate-200 dark:border-slate-800"
          role="tabpanel"
          aria-labelledby={`risk-tab-${status}`}
        >
          {list.error ? (
            <div className="p-4">
              <ErrorBanner error={list.error} onRetry={list.reload} />
            </div>
          ) : null}
          {list.data?.truncated && (
            <p className="px-5 pt-4 text-sm text-slate-500 dark:text-slate-400">Showing the latest 200.</p>
          )}
          {list.loading && !list.data ? (
            <SkeletonRows cols={4} />
          ) : !list.data ? null : list.data.items.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert className="h-6 w-6" />}
              title={status === 'open' ? 'No open risk signals' : 'No resolved signals yet'}
              description={
                status === 'open'
                  ? 'Nothing needs your attention right now.'
                  : 'Resolved signals are kept here for reference.'
              }
            />
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {list.data!.items.map((r) => (
                <li key={r.id} className="flex flex-wrap items-start gap-4 px-5 py-4">
                  <Badge tone={SEV_TONE[r.severity]} dot>
                    {r.severity}
                  </Badge>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">{r.kind.replace(/_/g, ' ')}</p>
                    <p className="text-sm text-slate-600 dark:text-slate-400">{r.description}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {r.user_id && r.user_kind === 'break_glass' ? (
                        <Link to="/admin/settings" className="hover:underline">
                          {r.user_email} (emergency account)
                        </Link>
                      ) : r.user_id ? (
                        <Link to={`/admin/users/${r.user_id}`} className="hover:underline">
                          {r.user_email}
                        </Link>
                      ) : (
                        r.device_name
                      )}{' '}
                      · source {r.source} · raised {timeAgo(r.created_at)}
                      {r.resolved_at ? ` · resolved ${timeAgo(r.resolved_at)}` : ''}
                    </p>
                  </div>
                  {r.status === 'open' && can('risk:write') && (
                    <Button size="sm" variant="secondary" onClick={() => setResolve(r)}>
                      Resolve
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>
      <RaiseModal
        open={raise}
        onClose={() => setRaise(false)}
        onDone={() => {
          setRaise(false);
          void list.reload();
        }}
      />
      <ConfirmDialog
        open={!!resolve}
        onClose={() => setResolve(null)}
        tone="primary"
        title="Resolve this signal?"
        confirmLabel="Resolve"
        description="The user's risk score drops accordingly at their next request."
        reasonLabel="Resolution note (optional)"
        reasonPlaceholder="e.g. confirmed travel with the user"
        onConfirm={async ({ text }) => {
          try {
            await http.post(`/api/risk-signals/${resolve!.id}/resolve`, { note: text.trim() });
            toast.success('Signal resolved');
            await list.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
