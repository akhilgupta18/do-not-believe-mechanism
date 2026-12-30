import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Clock } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Field,
  Modal,
  Select,
  SkeletonRows,
  Tabs,
  Textarea,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader } from '../../components/common';
import { DURATIONS, durationLabel, type AccessRequest } from '../../lib/accessRequests';

const STATUS_TONE: Record<string, 'warning' | 'success' | 'neutral' | 'danger'> = {
  pending: 'warning',
  approved: 'success',
  denied: 'danger',
  cancelled: 'neutral',
  expired: 'neutral',
  ended: 'neutral',
};

function ApproveModal({ r, onClose, onDone }: { r: AccessRequest | null; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [minutes, setMinutes] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  if (!r) return null;
  const chosen = Number(minutes || r.minutes);
  const submit = async () => {
    setBusy(true);
    try {
      const done = await http.post<{ minutes?: number }>(`/api/access-requests/${r.id}/approve`, {
        minutes: chosen,
        ...(note.trim() ? { note: note.trim() } : {}),
      });
      toast.success(
        'Approved',
        `${r.user.email} can open ${r.application.name} for ${durationLabel(done?.minutes ?? chosen)}.${done?.minutes && done.minutes < chosen ? ' That is the most you can approve for this app.' : ''}`,
      );
      onDone();
    } catch (e) {
      toast.error(e);
      if (isApiError(e) && e.code === 'CONFLICT') onDone();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={`Approve ${r.application.name} for ${r.user.email}?`}
      description="Access ends by itself. The app's own requirements still apply."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={submit} loading={busy}>
            Approve
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm">
          <span className="font-medium">Reason:</span> {r.reason}
        </p>
        <p className="text-sm">
          <span className="font-medium">They still need to come:</span>{' '}
          {r.requirements?.length
            ? r.requirements.join('; or ')
            : "the way the organization asks for apps like this one (the app's own rules ask for nothing more)"}
          .
        </p>
        <Field label="For how long" hint="At most what was asked for.">
          <Select
            value={String(chosen)}
            onChange={(e) => setMinutes(e.target.value)}
            options={DURATIONS.filter((m) => m <= r.minutes).map((m) => ({
              value: String(m),
              label: durationLabel(m),
            }))}
          />
        </Field>
        <Field label="Note to the person (optional)">
          <Textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} rows={2} />
        </Field>
      </div>
    </Modal>
  );
}

export default function AccessRequestsPage() {
  useDocumentTitle('Access requests');
  const toast = useToast();
  const [params] = useSearchParams();
  const [status, setStatus] = useState('pending');
  const [focus, setFocus] = useState(params.get('id'));
  const { canAny } = useSession();
  const decides = canAny('policies:write', 'apps:write:owned');
  const list = useApiQuery<{ items: AccessRequest[]; truncated?: boolean }>(
    '/api/access-requests',
    focus ? { id: focus } : { status },
  );
  const [approve, setApprove] = useState<AccessRequest | null>(null);
  const [deny, setDeny] = useState<AccessRequest | null>(null);
  const [end, setEnd] = useState<AccessRequest | null>(null);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Access requests"
        description="People ask for an app for a while, with a reason. You decide as the app's owner or a security admin; access ends by itself and everything is in the audit log."
      />
      <Card>
        <div className="px-4 pt-3">
          <Tabs
            idBase="areq"
            value={focus ? '' : status}
            onChange={(s) => {
              setFocus(null);
              setStatus(s);
            }}
            tabs={[
              { id: 'pending', label: 'Waiting' },
              { id: 'approved', label: 'Active' },
              { id: 'closed', label: 'Closed' },
            ]}
            className="border-b-0"
          />
        </div>
        <div
          className="border-t border-slate-200 dark:border-slate-800"
          role="tabpanel"
          aria-labelledby={`areq-tab-${status}`}
        >
          {list.error ? (
            <div className="p-4">
              <ErrorBanner error={list.error} onRetry={list.reload} />
            </div>
          ) : null}
          {focus && (
            <p className="flex flex-wrap items-center gap-2 px-5 pt-4 text-sm">
              The request from your link.{' '}
              <button type="button" className="link" onClick={() => setFocus(null)}>
                Show waiting requests
              </button>
            </p>
          )}
          {list.data?.truncated && <p className="px-5 pt-4 text-sm text-slate-500">Showing the latest 200.</p>}
          {list.error && !list.data ? null : list.loading && !list.data ? (
            <SkeletonRows cols={4} />
          ) : (list.data?.items.length ?? 0) === 0 ? (
            <EmptyState
              icon={<Clock className="h-6 w-6" />}
              title={
                focus
                  ? "This request can't be shown"
                  : status === 'pending'
                    ? 'No requests waiting'
                    : status === 'approved'
                      ? 'No temporary access right now'
                      : 'Nothing here yet'
              }
              description={
                focus
                  ? "It doesn't exist any more, or it is not yours to decide."
                  : status === 'pending'
                    ? 'People ask from the portal, for apps that take requests (app page → Access requests).'
                    : 'Decided requests are kept here.'
              }
            />
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {list.data!.items.map((r) => (
                <li
                  key={r.id}
                  className={`flex flex-wrap items-start gap-4 px-5 py-4 ${focus === r.id ? 'bg-indigo-50/60 dark:bg-indigo-500/10' : ''}`}
                >
                  <Badge tone={STATUS_TONE[r.status] ?? 'neutral'} dot>
                    {r.status}
                  </Badge>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">
                      {r.user.displayName ?? r.user.email} → {r.application.name}
                    </p>
                    <p className="text-sm text-slate-600 dark:text-slate-400">{r.reason}</p>
                    <p className="mt-1 text-xs text-slate-500">
                      {r.user.email} · {durationLabel(r.minutes)}
                      {r.readOnly ? ' · read-only' : ''} · asked {timeAgo(r.createdAt)}
                      {r.decidedBy ? ` · ${r.status === 'denied' ? 'denied' : 'approved'} by ${r.decidedBy}` : ''}
                      {r.status === 'approved' && r.expiresAt ? ` · ends ${formatDateTime(r.expiresAt)}` : ''}
                      {r.note ? ` · note: ${r.note}` : ''}
                    </p>
                  </div>
                  {r.status === 'pending' && !r.mine && decides && (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => setApprove(r)}>
                        Approve
                      </Button>
                      <Button size="sm" variant="secondary" onClick={() => setDeny(r)}>
                        Deny
                      </Button>
                    </div>
                  )}
                  {r.status === 'pending' && r.mine && (
                    <span className="text-xs text-slate-500">Your own request: another approver decides.</span>
                  )}
                  {r.status === 'approved' && decides && (
                    <Button size="sm" variant="secondary" onClick={() => setEnd(r)}>
                      End now
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>
      <ApproveModal
        key={approve?.id}
        r={approve}
        onClose={() => setApprove(null)}
        onDone={() => {
          setApprove(null);
          void list.reload();
        }}
      />
      <ConfirmDialog
        open={!!deny}
        onClose={() => setDeny(null)}
        title="Deny this request?"
        confirmLabel="Deny"
        reasonLabel="Note to the person (optional)"
        reasonPlaceholder="e.g. use the read-only report instead"
        onConfirm={async ({ text }) => {
          try {
            await http.post(`/api/access-requests/${deny!.id}/deny`, text.trim() ? { note: text.trim() } : {});
            toast.success('Request denied');
            await list.reload();
          } catch (e) {
            toast.error(e);
            await list.reload();
            if (!isApiError(e) || e.code !== 'CONFLICT') throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!end}
        onClose={() => setEnd(null)}
        title="End this temporary access now?"
        confirmLabel="End now"
        description="Their open sessions of the app end too."
        onConfirm={async () => {
          try {
            await http.post(`/api/access-requests/${end!.id}/end`);
            toast.success('Access ended');
            await list.reload();
          } catch (e) {
            toast.error(e);
            await list.reload();
            if (!isApiError(e) || e.status !== 404) throw e;
          }
        }}
      />
    </div>
  );
}
