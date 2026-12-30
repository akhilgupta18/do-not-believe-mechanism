import { Link } from 'react-router-dom';
import { Activity, AppWindow, ArrowRight, ListChecks, ShieldAlert, ShieldCheck, Users } from 'lucide-react';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { useSession } from '../../lib/session';
import { auditActionLabel, CONNECTOR_STATUS_LABEL, GLOSSARY, POSTURE_LABEL, reasonLabel } from '../../lib/labels';
import { formatHour, timeAgo } from '../../lib/format';
import type { BackupStatus, Onboarding, Overview as OverviewData } from '../../lib/types';
import {
  ButtonLink,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ProgressBar,
  Skeleton,
  StatCard,
  Term,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader, StaleNote, ResultBadge } from '../../components/common';
import { UpdateNotice } from '../../components/UpdatesCard';

const POSTURE_COLORS: Record<string, string> = {
  healthy: 'bg-emerald-500',
  warning: 'bg-amber-500',
  blocked: 'bg-rose-500',
  unknown: 'bg-slate-400',
};
const CONN_COLORS: Record<string, string> = {
  healthy: 'bg-emerald-500',
  degraded: 'bg-amber-500',
  offline: 'bg-rose-500',
  pending: 'bg-sky-500',
};

function StackedBar({
  counts,
  colors,
  labels,
  label,
}: {
  counts: Record<string, number>;
  colors: Record<string, string>;
  labels: Record<string, string>;
  label: string;
}) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const keys = Object.keys(colors).filter((k) => counts[k]);
  return (
    <div>
      <div
        className="flex h-3 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800"
        role="img"
        aria-label={`${label}: ${keys.map((k) => `${counts[k]} ${labels[k] ?? k}`).join(', ') || 'none'}`}
      >
        {keys.map((k) => (
          <div key={k} className={colors[k]} style={{ width: `${(counts[k]! / total) * 100}%` }} />
        ))}
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
        {Object.keys(colors).map((k) => (
          <li key={k} className="inline-flex items-center gap-1.5">
            <span className={`h-2 w-2 rounded-full ${colors[k]}`} aria-hidden />
            {labels[k] ?? k}:{' '}
            <span className="font-semibold tabular-nums text-slate-900 dark:text-slate-100">{counts[k] ?? 0}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Allowed vs denied decisions per hour for the last 24h, as an inline SVG (no chart library). */
export function DecisionsChart({
  decisions,
  now = Date.now(),
}: {
  decisions: OverviewData['decisions'];
  now?: number;
}) {
  const hourMs = 3600_000;
  const end = Math.floor(now / hourMs) * hourMs;
  const byHour = new Map(decisions.map((d) => [Math.floor(new Date(d.hour).getTime() / hourMs) * hourMs, d]));
  const buckets = Array.from({ length: 24 }, (_, i) => {
    const t = end - (23 - i) * hourMs;
    const d = byHour.get(t);
    return { t, allowed: d?.allowed ?? 0, denied: d?.denied ?? 0 };
  });
  // Round the scale up to an even number so the 0 / half / max gridlines get distinct whole-number labels.
  const peak = Math.max(0, ...buckets.map((b) => Math.max(b.allowed, b.denied)));
  const max = Math.max(2, Math.ceil(peak / 2) * 2);
  const totalA = buckets.reduce((s, b) => s + b.allowed, 0);
  const totalD = buckets.reduce((s, b) => s + b.denied, 0);
  const W = 720;
  const H = 180;
  const pad = 24;
  const bw = (W - pad) / 24;
  const y = (v: number) => H - 20 - (v / max) * (H - 36);
  return (
    <figure>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-48 w-full"
        role="img"
        aria-label={`Access decisions in the last 24 hours: ${totalA} allowed, ${totalD} denied or challenged.`}
      >
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line
              x1={pad}
              x2={W}
              y1={y(max * f)}
              y2={y(max * f)}
              className="stroke-slate-200 dark:stroke-slate-800"
              strokeDasharray={f ? '3 3' : undefined}
            />
            <text x={0} y={y(max * f) + 4} className="fill-slate-400 text-[10px]">
              {Math.round(max * f)}
            </text>
          </g>
        ))}
        {buckets.map((b, i) => {
          const x = pad + i * bw;
          const w = Math.max(2, bw / 2 - 2);
          return (
            <g key={b.t}>
              <title>{`${formatHour(b.t)}: ${b.allowed} allowed, ${b.denied} denied`}</title>
              <rect
                x={x + 1}
                y={y(b.allowed)}
                width={w}
                height={H - 20 - y(b.allowed)}
                rx={1.5}
                className="fill-emerald-500"
              />
              <rect
                x={x + 1 + w + 1}
                y={y(b.denied)}
                width={w}
                height={H - 20 - y(b.denied)}
                rx={1.5}
                className="fill-rose-500"
              />
              {i % 4 === 0 && (
                <text x={x} y={H - 4} className="fill-slate-400 text-[10px]">
                  {formatHour(b.t)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="mt-2 flex flex-wrap gap-4 text-xs text-slate-600 dark:text-slate-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-emerald-500" aria-hidden />
          Allowed ({totalA})
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-xs bg-rose-500" aria-hidden />
          Denied or challenged ({totalD})
        </span>
      </figcaption>
    </figure>
  );
}

export default function Overview() {
  useDocumentTitle('Overview');
  const { can, session } = useSession();
  const q = useApiQuery<OverviewData>('/api/overview', undefined, { pollMs: 30_000 });
  const ob = useApiQuery<Onboarding>(can('onboarding:read') ? '/api/onboarding' : null);
  const d = q.data;
  const maxDen = Math.max(1, ...(d?.topDenials.map((t) => t.n) ?? [1]));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Overview"
        description={`Security posture and activity for ${session?.tenant?.name ?? 'your organization'}.`}
      />
      <StaleNote since={q.staleSince} />
      {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}

      {ob.data && ob.data.percent < 100 && (
        <Card className="border-indigo-200 dark:border-indigo-500/30">
          <CardBody className="flex flex-wrap items-center gap-4">
            <span
              className="rounded-xl bg-indigo-50 p-2.5 text-indigo-600 dark:bg-indigo-500/10 dark:text-indigo-300"
              aria-hidden
            >
              <ListChecks className="h-5 w-5" />
            </span>
            <div className="min-w-48 flex-1">
              <p className="font-semibold">
                Finish setting up — {ob.data.completed} of {ob.data.total} steps done
              </p>
              <div className="mt-2 max-w-md">
                <ProgressBar value={ob.data.percent} label="Onboarding progress" />
              </div>
            </div>
            <ButtonLink to="/admin/onboarding" icon={<ArrowRight className="h-4 w-4" aria-hidden />}>
              Continue setup
            </ButtonLink>
          </CardBody>
        </Card>
      )}

      {d?.updates && <UpdateNotice s={d.updates} />}
      {d?.backup && <BackupNotice s={d.backup} />}

      {d && d.unhealthyApps.length > 0 && (
        <Notice
          tone="warning"
          icon={<ShieldAlert className="h-5 w-5" />}
          title={`${d.unhealthyApps.length} published app${d.unhealthyApps.length === 1 ? ' has' : 's have'} no healthy connector`}
        >
          <p>
            Users can't reach these apps until a connector in their group is online:{' '}
            {d.unhealthyApps.map((a, i) => (
              <span key={a.id}>
                {i > 0 && ', '}
                <Link className="link" to={`/admin/apps/${a.id}`}>
                  {a.name}
                </Link>
              </span>
            ))}
            .
          </p>
          <p>
            <Link className="link" to="/admin/connectors">
              Deploy or check connectors →
            </Link>
          </p>
        </Notice>
      )}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
        {!d ? (
          Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-28 rounded-xl" />)
        ) : (
          <>
            <StatCard label="Active users" value={d.counts.users} icon={<Users className="h-4 w-4" />} />
            <StatCard
              label="Published apps"
              value={d.counts.published}
              hint={`${d.counts.apps} registered`}
              icon={<AppWindow className="h-4 w-4" />}
            />
            <StatCard label="Active policies" value={d.counts.policies} icon={<ShieldCheck className="h-4 w-4" />} />
            <StatCard label="Active sessions" value={d.counts.activeSessions} icon={<Activity className="h-4 w-4" />} />
            <StatCard
              label="Open risks"
              value={d.counts.openRisks}
              tone={d.counts.openRisks ? 'warning' : undefined}
              icon={<ShieldAlert className="h-4 w-4" />}
              hint={
                <Link to="/admin/risk" className="link">
                  Review
                </Link>
              }
            />
          </>
        )}
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Access decisions"
            description="Allowed vs denied per hour, last 24 hours."
            actions={
              <Link to="/admin/audit" className="link text-sm">
                Audit log
              </Link>
            }
          />
          <CardBody>{d ? <DecisionsChart decisions={d.decisions} /> : <Skeleton className="h-48" />}</CardBody>
        </Card>
        <Card>
          <CardHeader title="Top denial reasons" description="Last 7 days." />
          <CardBody>
            {!d ? (
              <Skeleton className="h-40" />
            ) : d.topDenials.length === 0 ? (
              <p className="text-sm text-slate-500">No denials in the last 7 days.</p>
            ) : (
              <ul className="space-y-3">
                {d.topDenials.map((t) => (
                  <li key={t.code ?? 'x'}>
                    <div className="flex justify-between gap-2 text-sm">
                      <span>{reasonLabel(t.code)}</span>
                      <span className="font-semibold tabular-nums">{t.n}</span>
                    </div>
                    <div className="mt-1 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800">
                      <div className="h-full rounded-full bg-rose-500" style={{ width: `${(t.n / maxDen) * 100}%` }} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardBody>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader
            title="Connector health"
            actions={
              <Link to="/admin/connectors" className="link text-sm">
                Manage
              </Link>
            }
          />
          <CardBody>
            {d ? (
              Object.keys(d.connectors).length ? (
                <StackedBar
                  counts={d.connectors}
                  colors={CONN_COLORS}
                  labels={CONNECTOR_STATUS_LABEL}
                  label="Connectors"
                />
              ) : (
                <EmptyState
                  className="py-4"
                  title="No connectors yet"
                  description="Deploy a connector to connect private applications."
                  action={
                    <ButtonLink size="sm" to="/admin/connectors">
                      Deploy connector
                    </ButtonLink>
                  }
                />
              )
            ) : (
              <Skeleton className="h-16" />
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader
            title={
              <>
                Device <Term tip={GLOSSARY.posture}>posture</Term>
              </>
            }
            actions={
              <Link to="/admin/devices" className="link text-sm">
                Devices
              </Link>
            }
          />
          <CardBody>
            {d ? (
              <StackedBar counts={d.devices} colors={POSTURE_COLORS} labels={POSTURE_LABEL} label="Device posture" />
            ) : (
              <Skeleton className="h-16" />
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader
            title="Recent activity"
            actions={
              <Link to="/admin/audit" className="link text-sm">
                View all
              </Link>
            }
          />
          {!d ? (
            <CardBody>
              <Skeleton className="h-40" />
            </CardBody>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {d.recent.map((r) => (
                <li key={r.id} className="flex items-start gap-2 px-5 py-2.5">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{auditActionLabel(r.action)}</p>
                    <p className="truncate text-xs text-slate-500">
                      {r.actor_label ?? 'system'}
                      {r.target_label ? ` → ${r.target_label}` : ''} · {timeAgo(r.occurred_at)}
                    </p>
                  </div>
                  <ResultBadge result={r.result} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}

/** Shown to super admins when backups are monitored and something is wrong; nothing when they are healthy. */
export function BackupNotice({ s }: { s: BackupStatus }) {
  const failed = s.lastRun && !s.lastRun.ok;
  if (!s.stale && !failed) return null;
  const help = (
    <p>
      Check the backup logs (<code>docker compose logs backup</code>, or the <code>dnb-backup</code> CronJob's jobs on
      Kubernetes) and see “Backup and restore” in docs/operations.md.
    </p>
  );
  if (!s.lastSuccessAt) {
    return (
      <Notice tone="danger" icon={<ShieldAlert className="h-5 w-5" />} title="No database backup has completed yet">
        <p>
          If this server's disk fails, every user, app, policy and audit record is lost. Set up backups: run{' '}
          <code>docker compose run --rm backup keygen</code>, put the public key in <code>.env</code> as{' '}
          <code>BACKUP_AGE_RECIPIENTS</code> and keep the private key offline.
        </p>
        {failed && (
          <p>
            Last attempt {timeAgo(s.lastRun!.finishedAt)} failed: <code>{s.lastRun!.error}</code>
          </p>
        )}
        {help}
      </Notice>
    );
  }
  return (
    <Notice
      tone={s.stale ? 'danger' : 'warning'}
      icon={<ShieldAlert className="h-5 w-5" />}
      title={
        s.stale
          ? `The last successful database backup was ${timeAgo(s.lastSuccessAt)}`
          : 'The latest database backup failed'
      }
    >
      {failed && (
        <p>
          Failed {timeAgo(s.lastRun!.finishedAt)}: <code>{s.lastRun!.error}</code>
        </p>
      )}
      {s.stale && <p>Backups are expected at least every {s.maxAgeHours} hours.</p>}
      {help}
    </Notice>
  );
}
