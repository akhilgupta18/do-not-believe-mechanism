import { useState } from 'react';
import { useParams } from 'react-router-dom';
import { Download } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDate, timeAgo } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Modal,
  SkeletonRows,
  Tabs,
  useToast,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import type { AccessReview } from './AccessReviews';

interface Item {
  id: string;
  application_id: string;
  app_name: string;
  user_id: string;
  user_email: string;
  user_name: string;
  via: string[];
  last_used_at: string | null;
  reviewer: string | null;
  decision: 'keep' | 'remove' | null;
  decided_by: string | null;
  note: string | null;
  outcome: string | null;
  canDecide: boolean;
}
const OUTCOME: Record<string, { label: string; tone: 'success' | 'danger' | 'neutral' }> = {
  kept: { label: 'still needed', tone: 'success' },
  removed: { label: 'removed', tone: 'danger' },
  removed_unanswered: { label: 'removed, nobody answered', tone: 'danger' },
  kept_unanswered: { label: 'kept, nobody answered', tone: 'neutral' },
  gone: { label: 'had ended already', tone: 'neutral' },
};
const RECENT_DAYS = 90;
const recent = (i: Item) => !!i.last_used_at && Date.now() - Date.parse(i.last_used_at) < RECENT_DAYS * 864e5;

export default function AccessReviewPage() {
  useDocumentTitle('Access review');
  const { id } = useParams();
  const toast = useToast();
  const { can, canAny } = useSession();
  const [state, setState] = useState('open');
  const [busy, setBusy] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Item | null>(null);
  const [ending, setEnding] = useState(false);
  const q = useApiQuery<AccessReview & { items: Item[]; truncated: boolean }>(`/api/access-reviews/${id}`, { state });
  if (q.error && !q.data) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  const r = q.data;
  if (!r) return <SkeletonRows rows={6} />;
  const answer = async (key: string, decision: 'keep' | 'remove', items: Item[], note?: string) => {
    setBusy(key);
    try {
      for (let i = 0; i < items.length; i += 200)
        await http.post(`/api/access-reviews/${id}/decisions`, {
          decision,
          items: items.slice(i, i + 200).map((x) => x.id),
          ...(note ? { note } : {}),
        });
      toast.success(decision === 'keep' ? 'Confirmed' : 'Access removed');
    } finally {
      setBusy(null);
      await q.reload();
    }
  };
  const quiet = (p: Promise<unknown>) => void p.catch((e) => toast.error(e));
  const end = async (unanswered: 'remove' | 'keep') => {
    setBusy(unanswered);
    try {
      await http.post(`/api/access-reviews/${id}/close`, { unanswered });
      toast.success('Review ended');
      setEnding(false);
      setState('all');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const byApp = new Map<string, Item[]>();
  for (const i of r.items) byApp.set(i.application_id, [...(byApp.get(i.application_id) ?? []), i]);
  const apps = [...byApp.values()];
  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/access-reviews', label: 'Access reviews' }}
        title={r.name}
        description={
          r.status === 'open'
            ? `Answer by ${formatDate(r.due_at)}. ${r.unanswered === 'remove' ? 'Access nobody confirms by then is removed.' : 'Access nobody confirms stays, and the report says so.'}`
            : `Closed ${timeAgo(r.closed_at)}.`
        }
        actions={
          <>
            {canAny('policies:write', 'requests:read') && (
              <a
                href={`/api/access-reviews/${id}/export`}
                download
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 text-sm font-medium shadow-xs hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"
              >
                <Download className="h-4 w-4" aria-hidden />
                Export CSV
              </a>
            )}
            {r.status === 'open' && can('policies:write') && (
              <Button variant="secondary" onClick={() => setEnding(true)}>
                End now
              </Button>
            )}
          </>
        }
      />
      <p className="text-sm text-slate-600 dark:text-slate-400">
        {r.total - r.open} of {r.total} answered · {r.keep} still needed · {r.remove} removed
        {r.removed_unanswered ? ` · ${r.removed_unanswered} removed because nobody answered` : ''}
      </p>
      <Tabs
        idBase="review"
        value={state}
        onChange={setState}
        tabs={[
          { id: 'open', label: 'To answer' },
          { id: 'answered', label: 'Answered' },
          { id: 'all', label: 'All' },
        ]}
      />
      {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}
      {r.truncated && (
        <Notice>
          These are the first 500.{' '}
          {r.status === 'open' && state === 'open'
            ? 'Answer them to see the next ones.'
            : 'Export the review as CSV to see all of them.'}
        </Notice>
      )}
      {!apps.length && (
        <Card>
          <EmptyState
            title={
              state !== 'open'
                ? 'Nothing here'
                : r.status === 'open'
                  ? 'Everything is answered'
                  : 'This review has ended'
            }
            description={
              state !== 'open'
                ? ''
                : r.status === 'open'
                  ? 'Thank you. You can still change answers until the review ends.'
                  : 'What became of each question is under All.'
            }
          />
        </Card>
      )}
      {apps.map((list) => {
        const open = list.filter((i) => i.canDecide && !i.decision && recent(i));
        return (
          <Card key={list[0]!.application_id}>
            <CardHeader
              title={list[0]!.app_name}
              description={`${list.length} ${list.length === 1 ? 'person' : 'people'}`}
              actions={
                open.length > 1 && (
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={busy === list[0]!.application_id}
                    onClick={() => quiet(answer(list[0]!.application_id, 'keep', open))}
                  >
                    Confirm the {open.length} who used it in the last {RECENT_DAYS} days
                  </Button>
                )
              }
            />
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {list.map((i) => (
                <li key={i.id} className="flex flex-wrap items-center gap-4 px-5 py-3">
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">
                      {i.user_name} <span className="text-sm font-normal text-slate-500">{i.user_email}</span>
                    </p>
                    <p className="text-xs text-slate-500">
                      {i.last_used_at ? `Last used ${timeAgo(i.last_used_at)}` : <strong>Never used</strong>} · through{' '}
                      {i.via.join(', ')}
                      {i.decided_by
                        ? ` · answered by ${i.decided_by}`
                        : i.reviewer
                          ? ` · asked: ${i.reviewer}`
                          : ' · asked: security admins'}
                      {i.note ? ` · ${i.note}` : ''}
                    </p>
                  </div>
                  {i.outcome ? (
                    <Badge tone={OUTCOME[i.outcome]?.tone ?? 'neutral'}>{OUTCOME[i.outcome]?.label ?? i.outcome}</Badge>
                  ) : i.decision ? (
                    <Badge tone={i.decision === 'keep' ? 'success' : 'danger'}>
                      {i.decision === 'keep' ? 'still needed' : 'removed'}
                    </Badge>
                  ) : null}
                  {i.canDecide && (
                    <div className="flex gap-2">
                      {i.decision !== 'keep' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={busy === `k${i.id}`}
                          aria-label={`${i.user_name} still needs ${i.app_name}`}
                          onClick={() => quiet(answer(`k${i.id}`, 'keep', [i]))}
                        >
                          {i.decision ? 'Give back' : 'Still needed'}
                        </Button>
                      )}
                      {i.decision !== 'remove' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          aria-label={`Remove ${i.user_name} from ${i.app_name}`}
                          onClick={() => setRemoving(i)}
                        >
                          Remove
                        </Button>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        );
      })}
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.user_name}'s access to ${removing?.app_name}?`}
        confirmLabel="Remove access"
        reasonLabel="Note (optional)"
        reasonPlaceholder="e.g. moved to another team"
        description="It ends now, and so do their open sessions of the app. Their groups stay as they are. If the app takes access requests, they can ask for temporary access (guests can't)."
        onConfirm={async ({ text }) => {
          try {
            await answer('remove', 'remove', [removing!], text.trim() || undefined);
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <Modal
        open={ending}
        onClose={() => setEnding(false)}
        title="End this review now?"
        description={`${r.open} ${r.open === 1 ? 'question has' : 'questions have'} no answer yet. What happens to that access?`}
        footer={
          <>
            <Button variant="secondary" onClick={() => setEnding(false)}>
              Cancel
            </Button>
            <Button variant="secondary" loading={busy === 'keep'} onClick={() => void end('keep')}>
              End, keep it
            </Button>
            <Button variant="danger" loading={busy === 'remove'} onClick={() => void end('remove')}>
              End, remove it
            </Button>
          </>
        }
      >
        <p className="text-sm">Answers given so far count as they are.</p>
      </Modal>
    </div>
  );
}
