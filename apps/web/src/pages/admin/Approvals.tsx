import { useState } from 'react';
import { CheckCheck } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import { Badge, Button, Card, ConfirmDialog, EmptyState, SkeletonRows, Tabs, useToast } from '../../components/ui';
import { ErrorBanner, PageHeader } from '../../components/common';

export interface Approval {
  id: string;
  status: string;
  summary: string;
  changes: string[];
  superOnly: boolean;
  requestedBy: string;
  sourceIp: string | null;
  createdAt: string;
  expiresAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  note: string | null;
  mine: boolean;
  canDecide: boolean;
}
const STATUS: Record<string, { label: string; tone: 'warning' | 'success' | 'neutral' | 'danger' }> = {
  pending: { label: 'waiting', tone: 'warning' },
  running: { label: 'being made', tone: 'warning' },
  done: { label: 'made', tone: 'success' },
  failed: { label: 'could not be made', tone: 'danger' },
  rejected: { label: 'refused', tone: 'danger' },
  cancelled: { label: 'withdrawn', tone: 'neutral' },
  expired: { label: 'too old', tone: 'neutral' },
};

export default function ApprovalsPage() {
  useDocumentTitle('Approvals');
  const toast = useToast();
  const [status, setStatus] = useState('pending');
  const list = useApiQuery<{ items: Approval[]; truncated: boolean }>('/api/approvals', { status });
  const [approve, setApprove] = useState<Approval | null>(null);
  const [reject, setReject] = useState<Approval | null>(null);
  /** Whatever came of it, the list shows it: an approved change that could not be made is closed too. */
  const decide = async (x: Approval, how: 'approve' | 'reject' | 'withdraw', said: string, body: object = {}) => {
    try {
      await http.post(`/api/approvals/${x.id}/${how}`, body);
      toast.success(said, x.summary);
    } catch (e) {
      toast.error(e);
      // Decided already, by this click or by somebody else: there is nothing left to ask.
      if (!(isApiError(e) && e.code === 'CONFLICT')) throw e;
    } finally {
      await list.reload();
    }
  };
  const items = list.data?.items ?? [];
  return (
    <div className="space-y-6">
      <PageHeader
        title="Approvals"
        description="Risky changes by one administrator wait here until another one approves them. Switch this on or off in Settings."
      />
      <Card>
        <div className="px-4 pt-3">
          <Tabs
            idBase="approvals"
            value={status}
            onChange={setStatus}
            tabs={[
              { id: 'pending', label: 'Waiting' },
              { id: 'closed', label: 'Decided' },
            ]}
            className="border-b-0"
          />
        </div>
        <div
          className="border-t border-slate-200 dark:border-slate-800"
          role="tabpanel"
          aria-labelledby={`approvals-tab-${status}`}
        >
          {list.error ? (
            <div className="p-4">
              <ErrorBanner error={list.error} onRetry={list.reload} />
            </div>
          ) : null}
          {list.data?.truncated && <p className="px-5 pt-4 text-sm text-slate-500">Showing the latest 200.</p>}
          {list.loading && !list.data ? (
            <SkeletonRows cols={3} />
          ) : items.length === 0 && !list.error ? (
            <EmptyState
              icon={<CheckCheck className="h-6 w-6" />}
              title={status === 'pending' ? 'Nothing waiting' : 'Nothing decided yet'}
              description="Changes such as deleting a policy or making someone an administrator show up here."
            />
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {items.map((x) => (
                <li key={x.id} className="flex flex-wrap items-start gap-4 px-5 py-4">
                  <Badge tone={STATUS[x.status]?.tone ?? 'neutral'} dot>
                    {STATUS[x.status]?.label ?? x.status}
                  </Badge>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium wrap-break-word">{x.summary}</p>
                    {x.changes.length > 0 && (
                      <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm wrap-break-word text-slate-600 dark:text-slate-400">
                        {x.changes.map((c) => (
                          <li key={c}>{c}</li>
                        ))}
                      </ul>
                    )}
                    <p className="mt-1 text-xs text-slate-500">
                      Asked by {x.requestedBy} {timeAgo(x.createdAt)}
                      {x.sourceIp ? ` from ${x.sourceIp}` : ''}
                      {x.status === 'pending' ? ` · ends ${formatDateTime(x.expiresAt)}` : ''}
                      {x.decidedBy && !['cancelled'].includes(x.status)
                        ? ` · ${x.status === 'rejected' ? 'refused' : 'approved'} by ${x.decidedBy}`
                        : ''}
                      {x.note ? ` · ${x.note}` : ''}
                    </p>
                  </div>
                  {x.canDecide && (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => setApprove(x)}>
                        Approve
                      </Button>
                      <Button size="sm" variant="secondary" onClick={() => setReject(x)}>
                        Refuse
                      </Button>
                    </div>
                  )}
                  {x.status === 'pending' && x.mine && (
                    <div className="flex items-center gap-3">
                      <span className="text-xs text-slate-500">
                        Your own request: {x.superOnly ? 'another super admin' : 'another administrator'} decides.
                      </span>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => void decide(x, 'withdraw', 'Request withdrawn').catch(() => undefined)}
                      >
                        Withdraw
                      </Button>
                    </div>
                  )}
                  {x.status === 'pending' && !x.mine && !x.canDecide && (
                    <span className="text-xs text-slate-500">
                      {x.superOnly ? 'A super admin decides.' : 'Another administrator decides.'}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>
      <ConfirmDialog
        open={!!approve}
        onClose={() => setApprove(null)}
        title="Approve this change?"
        confirmLabel="Approve"
        description={
          approve
            ? `${approve.summary}. ${approve.requestedBy} asked for it. It is made at once. If you didn't expect it, ask them first, by phone or in person.`
            : ''
        }
        onConfirm={() => decide(approve!, 'approve', 'Approved: the change was made')}
      />
      <ConfirmDialog
        open={!!reject}
        onClose={() => setReject(null)}
        title="Refuse this change?"
        confirmLabel="Refuse"
        reasonLabel="Note (optional)"
        reasonPlaceholder="e.g. we still need this policy"
        onConfirm={({ text }) => decide(reject!, 'reject', 'Change refused', text.trim() ? { note: text.trim() } : {})}
      />
    </div>
  );
}
