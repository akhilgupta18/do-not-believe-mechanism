import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, CircleAlert, CircleX, Mail, ShieldCheck } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDate, formatDateTime } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  Modal,
  Select,
  SkeletonRows,
  Switch,
  useToast,
} from '../../components/ui';
import { PAGE, Pager } from '../../components/Pager';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';

interface Check {
  key: string;
  title: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  nextStep?: string;
  href?: string;
  weight: number;
  credit: number;
}
interface Score {
  score: number;
  grade: string;
  checks: Check[];
  computedAt: string;
}
interface Pack {
  id: string;
  name: string;
  description: string;
  recommendedFor: string;
  changes: { setting: string; from: string; to: string }[];
  warnings: string[];
  applied: boolean;
}
interface Schedule {
  enabled: boolean;
  weekday: number;
  hourUtc: number;
}
interface Reports {
  schedule: Schedule;
  emailConfigured: boolean;
  total: number;
  items: {
    id: string;
    periodStart: string;
    periodEnd: string;
    sentAt: string;
    recipients: number;
    error: string | null;
    score: number | null;
  }[];
}

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const ICON = {
  pass: <CheckCircle2 className="h-5 w-5 text-emerald-600" aria-label="Passes" />,
  warn: <CircleAlert className="h-5 w-5 text-amber-500" aria-label="Could be better" />,
  fail: <CircleX className="h-5 w-5 text-red-600" aria-label="Needs attention" />,
};
const GRADE_TONE = { A: 'success', B: 'success', C: 'warning', D: 'danger', F: 'danger' } as const;

/** The next moment of a weekly UTC schedule, as a Date (shown in the reader's own time zone). */
export function nextRun(s: Pick<Schedule, 'weekday' | 'hourUtc'>, now = new Date()): Date {
  const t = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), s.hourUtc));
  t.setUTCDate(t.getUTCDate() + ((s.weekday - t.getUTCDay() + 7) % 7));
  if (t <= now) t.setUTCDate(t.getUTCDate() + 7);
  return t;
}
/** The server keeps a UTC weekday and hour: the one that falls on this weekday here. */
export function localToUtc(weekday: number, hourUtc: number, now = new Date()): Pick<Schedule, 'weekday' | 'hourUtc'> {
  const utcDay = DAYS.findIndex((_, d) => nextRun({ weekday: d, hourUtc }, now).getDay() === weekday);
  return { weekday: Math.max(0, utcDay), hourUtc };
}
/** The hours to choose from: whole UTC hours, as the clock here shows them (09:30 in India, 09:00 in most places). */
export function hoursHere(weekday: number, now = new Date()): { value: string; label: string }[] {
  return Array.from({ length: 24 }, (_, h) => {
    const t = nextRun({ weekday, hourUtc: h }, now);
    return {
      value: String(h),
      label: `${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}`,
    };
  }).sort((a, b) => a.label.localeCompare(b.label));
}

/** One past report, in the words of the email. */
function ReportView({ report, onClose }: { report: Reports['items'][number]; onClose: () => void }) {
  const q = useApiQuery<{ sections: { title: string; detail: string }[] }>(`/api/security/reports/${report.id}`);
  return (
    <Modal
      open
      onClose={onClose}
      title="Weekly report"
      description={`${formatDate(report.periodStart)} – ${formatDate(report.periodEnd)}`}
    >
      {q.error ? (
        <ErrorBanner error={q.error} onRetry={q.reload} />
      ) : !q.data ? (
        <SkeletonRows cols={1} />
      ) : (
        <dl className="space-y-3 text-sm">
          {q.data.sections.map((s) => (
            <div key={s.title}>
              <dt className="font-medium">{s.title}</dt>
              <dd className="text-slate-600 dark:text-slate-400">{s.detail}</dd>
            </div>
          ))}
        </dl>
      )}
    </Modal>
  );
}

function ReportCard({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const [page, setPage] = useState(0);
  const q = useApiQuery<Reports>('/api/security/reports', { limit: PAGE, offset: page * PAGE });
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<Reports['items'][number] | null>(null);
  if (q.error)
    return (
      <Card>
        <div className="p-4">
          <ErrorBanner error={q.error} onRetry={q.reload} />
        </div>
      </Card>
    );
  if (!q.data)
    return (
      <Card>
        <SkeletonRows cols={3} />
      </Card>
    );
  const s = q.data.schedule;
  const next = nextRun(s);
  const save = async (patch: Partial<{ enabled: boolean; weekday: number; hourUtc: number }>) => {
    const utc =
      patch.weekday !== undefined || patch.hourUtc !== undefined
        ? localToUtc(patch.weekday ?? next.getDay(), patch.hourUtc ?? s.hourUtc)
        : { weekday: s.weekday, hourUtc: s.hourUtc };
    try {
      await http.put('/api/security/reports/schedule', { enabled: patch.enabled ?? s.enabled, ...utc });
      await q.reload();
    } catch (e) {
      toast.error(e);
    }
  };
  const sendNow = async () => {
    setBusy(true);
    try {
      const r = await http.post<{ ok: boolean; recipients: number; error: string | null }>(
        '/api/security/reports/send-now',
      );
      if (r.ok) toast.success('Report sent', `To ${r.recipients} administrator${r.recipients === 1 ? '' : 's'}.`);
      else toast.error(new Error(r.error ?? 'Try again later.'), 'The report could not be sent');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Weekly report"
        description="Every week the administrators get the score and next steps, device compliance, people at risk, unused apps and accounts, temporary access and what AI agents did."
        actions={
          canWrite && (
            <Button
              size="sm"
              variant="secondary"
              icon={<Mail className="h-4 w-4" aria-hidden />}
              loading={busy}
              onClick={sendNow}
              disabled={!q.data.emailConfigured}
            >
              Send now
            </Button>
          )
        }
      />
      <div className="space-y-4 px-5 py-4">
        {!q.data.emailConfigured && (
          <Notice tone="warning">
            Email isn't set up, so reports are kept here but not sent. Set it up under{' '}
            <Link className="underline" to="/admin/settings">
              Settings → Email
            </Link>
            .
          </Notice>
        )}
        <div className="flex flex-wrap items-end gap-4">
          <Switch
            checked={s.enabled}
            disabled={!canWrite}
            onChange={(v) => void save({ enabled: v })}
            label="Send the weekly report"
          />
          <label className="text-sm">
            Day
            <Select
              aria-label="Day"
              className="mt-1"
              disabled={!canWrite || !s.enabled}
              value={String(next.getDay())}
              onChange={(e) => void save({ weekday: Number(e.target.value) })}
              options={DAYS.map((d, i) => ({ value: String(i), label: d }))}
            />
          </label>
          <label className="text-sm">
            Time
            <Select
              aria-label="Time"
              className="mt-1"
              disabled={!canWrite || !s.enabled}
              value={String(s.hourUtc)}
              onChange={(e) => void save({ hourUtc: Number(e.target.value) })}
              options={hoursHere(s.weekday)}
            />
          </label>
        </div>
        {s.enabled && (
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Next report: {formatDateTime(next)} (your time; {DAYS[s.weekday]} {String(s.hourUtc).padStart(2, '0')}:00
            UTC).
          </p>
        )}
        {q.data.items.length > 0 && (
          <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">
            {q.data.items.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-3 py-2">
                <span className="font-medium">
                  {formatDate(r.periodStart)} – {formatDate(r.periodEnd)}
                </span>
                {r.score !== null && <Badge tone="neutral">{r.score}/100</Badge>}
                <span className="text-slate-500">
                  {r.error ? `Not sent: ${r.error}` : `Sent to ${r.recipients} on ${formatDateTime(r.sentAt)}`}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  aria-label={`View the report of ${formatDate(r.periodStart)} – ${formatDate(r.periodEnd)}`}
                  onClick={() => setOpen(r)}
                >
                  View
                </Button>
              </li>
            ))}
          </ul>
        )}
        <Pager page={page} total={q.data.total} onPage={setPage} busy={q.loading} />
      </div>
      {open && <ReportView report={open} onClose={() => setOpen(null)} />}
    </Card>
  );
}

export default function SecurityScorePage() {
  useDocumentTitle('Security score');
  const { can } = useSession();
  const toast = useToast();
  const score = useApiQuery<Score>('/api/security/score');
  const packs = useApiQuery<{ items: Pack[] }>('/api/security/packs');
  const [apply, setApply] = useState<Pack | null>(null);
  const canWrite = can('settings:write');
  return (
    <div className="space-y-6">
      <PageHeader
        title="Security score"
        description="How well your organization is protected, from what is really set up, and the next step for each gap."
      />
      <Card>
        {score.error ? (
          <div className="p-4">
            <ErrorBanner error={score.error} onRetry={score.reload} />
          </div>
        ) : !score.data ? (
          <SkeletonRows cols={3} />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-6 border-b border-slate-200 px-5 py-5 dark:border-slate-800">
              <div aria-label={`Score ${score.data.score} of 100`}>
                <span className="text-4xl font-semibold">{score.data.score}</span>
                <span className="text-slate-500"> / 100</span>
              </div>
              <Badge tone={GRADE_TONE[score.data.grade as keyof typeof GRADE_TONE] ?? 'neutral'}>
                Grade {score.data.grade}
              </Badge>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                {score.data.checks.filter((c) => c.status === 'pass').length} of {score.data.checks.length} checks pass.
                The ones with the most to gain come first.
              </p>
            </div>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {score.data.checks.map((c) => (
                <li key={c.key} className="flex items-start gap-3 px-5 py-3">
                  {ICON[c.status]}
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">{c.title}</p>
                    <p className="text-sm text-slate-600 dark:text-slate-400">{c.detail}</p>
                    {c.nextStep && (
                      <p className="mt-1 text-sm">
                        {c.nextStep}
                        {c.href && (
                          <>
                            {' '}
                            <Link to={c.href} className="text-indigo-600 hover:underline dark:text-indigo-400">
                              Go there
                            </Link>
                          </>
                        )}
                      </p>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Security packs"
          description="Ready-made requirements, applied in one click. A pack only adds requirements: wherever your settings are already stricter, they stay as they are. Nobody gets access they didn't have."
        />
        {packs.error ? (
          <div className="p-4">
            <ErrorBanner error={packs.error} onRetry={packs.reload} />
          </div>
        ) : !packs.data ? (
          <SkeletonRows cols={2} />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {packs.data.items.map((p) => (
              <li key={p.id} className="space-y-2 px-5 py-4">
                <div className="flex flex-wrap items-center gap-3">
                  <ShieldCheck className="h-5 w-5 text-indigo-600" aria-hidden />
                  <p className="font-medium">{p.name}</p>
                  {p.applied ? (
                    <Badge tone="success">In place</Badge>
                  ) : !p.changes.length ? (
                    <Badge tone="warning">One part is missing</Badge>
                  ) : (
                    <Badge tone="neutral">
                      {p.changes.length} change{p.changes.length === 1 ? '' : 's'}
                    </Badge>
                  )}
                  <span className="text-xs text-slate-500">{p.recommendedFor}</span>
                  {p.changes.length > 0 && canWrite && (
                    <Button size="sm" className="ml-auto" onClick={() => setApply(p)}>
                      Review and apply
                    </Button>
                  )}
                </div>
                <p className="text-sm text-slate-600 dark:text-slate-400">{p.description}</p>
                {!p.applied && !p.changes.length && p.warnings.map((w) => <Notice key={w} tone="warning" title={w} />)}
              </li>
            ))}
          </ul>
        )}
      </Card>

      <ReportCard canWrite={canWrite} />

      <ConfirmDialog
        open={!!apply}
        onClose={() => setApply(null)}
        tone="primary"
        title={`Apply ${apply?.name ?? ''}?`}
        confirmLabel="Apply"
        onConfirm={async () => {
          try {
            await http.post(`/api/security/packs/${apply!.id}/apply`);
            toast.success('Pack applied', apply!.name);
            await Promise.all([packs.reload(), score.reload()]);
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
        description="These settings change:"
      >
        {apply && (
          <div className="space-y-3 text-sm">
            <ul className="list-disc space-y-1 pl-5">
              {apply.changes.map((c) => (
                <li key={c.setting}>
                  <span className="font-medium">{c.setting}</span>: {c.from} → {c.to}
                </li>
              ))}
            </ul>
            {apply.warnings.map((w) => (
              <Notice key={w} tone="warning">
                {w}
              </Notice>
            ))}
            <p>It takes effect at each person's next request. Settings shows the guardrails that result.</p>
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
