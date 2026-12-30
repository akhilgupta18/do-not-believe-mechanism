import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ClipboardCheck, Plus } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDate, timeAgo } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  SkeletonRows,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader } from '../../components/common';

export interface AccessReview {
  /** Taken away at the deadline. */ removed_unanswered?: number;
  id: string;
  name: string;
  status: 'open' | 'closed';
  unanswered: 'remove' | 'keep';
  created_at: string;
  due_at: string;
  closed_at: string | null;
  created_by: string | null;
  total: number;
  open: number;
  keep: number;
  remove: number;
  mine: number;
}
interface Schedule {
  everyMonths: number;
  days: number;
  unanswered: 'remove' | 'keep';
  sensitivities: string[];
  nextAt: string | null;
}
const LEVELS = ['critical', 'high', 'medium', 'low'];
export const UNANSWERED = [
  { value: 'remove', label: 'Remove access nobody confirmed' },
  { value: 'keep', label: 'Keep it, only report' },
];

function Levels({
  value,
  onChange,
  disabled,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  disabled?: boolean;
}) {
  return (
    <fieldset className="flex flex-wrap gap-4">
      <legend className="mb-2 text-sm font-medium">Apps with this sensitivity</legend>
      {LEVELS.map((l) => (
        <Checkbox
          key={l}
          disabled={disabled}
          label={l[0]!.toUpperCase() + l.slice(1)}
          checked={value.includes(l)}
          onChange={(on) => onChange(on ? [...value, l] : value.filter((x) => x !== l))}
        />
      ))}
    </fieldset>
  );
}

function StartModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToast();
  const nav = useNavigate();
  const [f, setF] = useState({ name: '', days: '14', unanswered: 'remove', levels: ['critical', 'high'] });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const days = Number(f.days);
    const errs: Record<string, string> = {};
    if (!f.name.trim()) errs.name = 'Enter a name.';
    if (!Number.isInteger(days) || days < 1 || days > 90) errs.days = 'From 1 to 90 days.';
    if (!f.levels.length) errs.scope = 'Choose at least one.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      const r = await http.post<{ id: string; questions: number }>('/api/access-reviews', {
        name: f.name.trim(),
        days,
        unanswered: f.unanswered,
        scope: { sensitivities: f.levels },
      });
      toast.success(
        'Review started',
        `${r.questions} questions. Owners were told by email, if a mail server is set up.`,
      );
      void nav(`/admin/access-reviews/${r.id}`);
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
      title="Start an access review"
      description="Owners are asked who still needs their apps. You answer for apps without an owner."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="start-review" loading={busy}>
            Start
          </Button>
        </>
      }
    >
      <form id="start-review" onSubmit={submit} className="space-y-4" noValidate>
        <Field label="Name" required error={errors.name}>
          <Input
            value={f.name}
            maxLength={120}
            placeholder="e.g. First quarter"
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </Field>
        <Levels value={f.levels} onChange={(levels) => setF({ ...f, levels })} />
        {errors.scope && (
          <p role="alert" className="text-sm text-rose-700 dark:text-rose-400">
            {errors.scope}
          </p>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Days to answer" error={errors.days}>
            <Input
              type="number"
              min={1}
              max={90}
              value={f.days}
              onChange={(e) => setF({ ...f, days: e.target.value })}
            />
          </Field>
          <Field label="At the deadline">
            <Select
              value={f.unanswered}
              onChange={(e) => setF({ ...f, unanswered: e.target.value })}
              options={UNANSWERED}
            />
          </Field>
        </div>
      </form>
    </Modal>
  );
}

function ScheduleCard({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const q = useApiQuery<Schedule>('/api/access-reviews/schedule');
  const [draft, setDraft] = useState<Schedule | null>(null);
  const [busy, setBusy] = useState(false);
  const s = draft ?? q.data;
  if (q.error) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!s) return null;
  const set = (x: Partial<Schedule>) => setDraft({ ...s, ...x });
  const save = async () => {
    setBusy(true);
    try {
      await http.put('/api/access-reviews/schedule', {
        everyMonths: s.everyMonths,
        days: s.days,
        unanswered: s.unanswered,
        sensitivities: s.sensitivities,
      });
      toast.success('Saved');
      await q.reload();
      setDraft(null);
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Repeat"
        description={
          q.data?.nextAt ? `The next one starts on ${formatDate(q.data.nextAt)}.` : 'Reviews start only by hand.'
        }
        actions={
          draft && (
            <Button size="sm" loading={busy} disabled={!s.sensitivities.length} onClick={() => void save()}>
              Save
            </Button>
          )
        }
      />
      <CardBody className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="How often">
            <Select
              disabled={!canWrite}
              value={String(s.everyMonths)}
              onChange={(e) => set({ everyMonths: Number(e.target.value) })}
              options={[
                { value: '0', label: 'Never' },
                { value: '1', label: 'Every month' },
                { value: '3', label: 'Every 3 months' },
                { value: '6', label: 'Every 6 months' },
                { value: '12', label: 'Every year' },
              ]}
            />
          </Field>
          <Field label="Days to answer each time">
            <Input
              type="number"
              min={1}
              max={90}
              disabled={!canWrite}
              value={s.days}
              onChange={(e) => set({ days: Number(e.target.value) })}
            />
          </Field>
          <Field label="At each deadline">
            <Select
              disabled={!canWrite}
              value={s.unanswered}
              onChange={(e) => set({ unanswered: e.target.value as Schedule['unanswered'] })}
              options={UNANSWERED}
            />
          </Field>
        </div>
        <Levels value={s.sensitivities} disabled={!canWrite} onChange={(sensitivities) => set({ sensitivities })} />
      </CardBody>
    </Card>
  );
}

export default function AccessReviewsPage() {
  useDocumentTitle('Access reviews');
  const { can, canAny } = useSession();
  const [starting, setStarting] = useState(false);
  const q = useApiQuery<{ items: AccessReview[] }>('/api/access-reviews');
  const items = q.data?.items ?? [];
  return (
    <div className="space-y-6">
      <PageHeader
        title="Access reviews"
        description="Who still needs which app? Owners answer for their apps. What they refuse ends at once; what nobody confirms ends at the deadline."
        actions={
          can('policies:write') && (
            <Button onClick={() => setStarting(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
              Start a review
            </Button>
          )
        }
      />
      <Card>
        {q.error ? (
          <div className="p-4">
            <ErrorBanner error={q.error} onRetry={q.reload} />
          </div>
        ) : null}
        {q.loading && !q.data ? (
          <SkeletonRows cols={3} />
        ) : items.length === 0 && !q.error ? (
          <EmptyState
            icon={<ClipboardCheck className="h-6 w-6" />}
            title="No reviews yet"
            description={
              can('policies:write')
                ? 'Start one to clean up access people no longer need, and to have the answers as evidence for an audit.'
                : 'You see a review here when it has questions for you.'
            }
          />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {items.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-4 px-5 py-4">
                <Badge tone={r.status === 'open' ? 'warning' : 'neutral'} dot>
                  {r.status}
                </Badge>
                <div className="min-w-0 flex-1">
                  <p className="font-medium">
                    <Link className="link" to={`/admin/access-reviews/${r.id}`}>
                      {r.name}
                    </Link>
                  </p>
                  <p className="text-sm text-slate-600 dark:text-slate-400">
                    {r.total - r.open} of {r.total} answered · {r.keep} still needed · {r.remove} removed
                    {r.removed_unanswered ? ` · ${r.removed_unanswered} removed because nobody answered` : ''}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    Started {timeAgo(r.created_at)}
                    {r.created_by ? ` by ${r.created_by}` : ' by the schedule'} ·{' '}
                    {r.status === 'open' ? `answer by ${formatDate(r.due_at)}` : `closed ${timeAgo(r.closed_at)}`}
                  </p>
                </div>
                {r.status === 'open' && r.mine > 0 && <Badge tone="accent">{r.mine} for you</Badge>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {canAny('policies:write', 'requests:read') && <ScheduleCard canWrite={can('settings:write')} />}
      {starting && <StartModal open onClose={() => setStarting(false)} />}
    </div>
  );
}
