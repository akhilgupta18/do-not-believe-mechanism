import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { MonitorSmartphone } from 'lucide-react';
import { useApiQuery, useDebounced, useDocumentTitle } from '../../lib/hooks';
import { GLOSSARY, POSTURE_LABEL, postureCheckLabel } from '../../lib/labels';
import { timeAgo } from '../../lib/format';
import type { DeviceRow, PostureStatus } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Select,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Term,
  cx,
} from '../../components/ui';
import { PAGE, Pager } from '../../components/Pager';
import { ErrorBanner, PageHeader, PostureBadge, SearchInput } from '../../components/common';
import { IntegrationsCard } from '../../components/IntegrationsCard';
import { useSession } from '../../lib/session';

const CHIPS: { value: '' | PostureStatus; label: string }[] = [
  { value: '', label: 'All' },
  { value: 'healthy', label: POSTURE_LABEL.healthy },
  { value: 'warning', label: POSTURE_LABEL.warning },
  { value: 'blocked', label: POSTURE_LABEL.blocked },
  { value: 'unknown', label: POSTURE_LABEL.unknown },
];

export default function DevicesPage() {
  const { can } = useSession();
  useDocumentTitle('Devices');
  const [posture, setPosture] = useState<'' | PostureStatus>('');
  const [managed, setManaged] = useState('');
  const [q, setQ] = useState('');
  const dq = useDebounced(q);
  const [page, setPage] = useState(0);
  useEffect(() => {
    setPage(0);
  }, [posture, managed, dq]);
  const data = useApiQuery<{ items: DeviceRow[]; total: number; summary: Record<string, number> }>('/api/devices', {
    posture: posture || undefined,
    managed: managed || undefined,
    q: dq || undefined,
    limit: PAGE,
    offset: page * PAGE,
  });
  useEffect(() => {
    if (page > 0 && data.data?.items.length === 0 && data.data.total > 0) setPage((p) => p - 1);
  }, [data.data, page]);
  const summary = data.data?.summary ?? {};
  const total = Object.values(summary).reduce((a, b) => a + b, 0);
  const filtered = !!(posture || managed || dq);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Devices"
        description={
          <>
            Every registered device and its security <Term tip={GLOSSARY.posture}>posture</Term>. Policies can require
            healthy or managed devices.
          </>
        }
      />
      <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by posture">
        {CHIPS.map((c) => {
          const n = c.value ? (summary[c.value] ?? 0) : total;
          const on = posture === c.value;
          return (
            <button
              key={c.value || 'all'}
              type="button"
              aria-pressed={on}
              onClick={() => setPosture(c.value)}
              className={cx(
                'inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm font-medium transition-colors',
                on
                  ? 'border-indigo-600 bg-indigo-600 text-white dark:border-indigo-500 dark:bg-indigo-500'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800',
              )}
            >
              {c.label}
              <span
                className={cx(
                  'rounded-full px-1.5 text-xs tabular-nums',
                  on ? 'bg-white/20' : 'bg-slate-100 dark:bg-slate-800',
                )}
              >
                {n}
              </span>
            </button>
          );
        })}
      </div>
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search device or owner"
            label="Search devices"
            className="w-full sm:w-72"
          />
          <Select
            aria-label="Managed"
            value={managed}
            onChange={(e) => setManaged(e.target.value)}
            className="w-44"
            options={[
              { value: '', label: 'Managed & unmanaged' },
              { value: 'true', label: 'Managed only' },
              { value: 'false', label: 'Unmanaged only' },
            ]}
          />
        </div>
        {data.error ? (
          <div className="p-4">
            <ErrorBanner error={data.error} onRetry={data.reload} />
          </div>
        ) : null}
        {data.error && !data.data ? null : data.loading && !data.data ? (
          <SkeletonRows cols={5} />
        ) : (data.data?.items.length ?? 0) === 0 ? (
          <EmptyState
            icon={<MonitorSmartphone className="h-6 w-6" />}
            title={filtered ? 'No devices match' : 'No devices registered yet'}
            description={
              filtered
                ? 'Try different filters.'
                : 'Users register devices from the portal\'s "My device" page. They\'ll appear here with their posture.'
            }
            action={
              filtered && (
                <Button
                  variant="secondary"
                  onClick={() => {
                    setPosture('');
                    setManaged('');
                    setQ('');
                  }}
                >
                  Clear filters
                </Button>
              )
            }
          />
        ) : (
          <Table caption="Devices">
            <THead>
              <tr>
                <TH>Device</TH>
                <TH>Owner</TH>
                <TH>OS</TH>
                <TH>Managed</TH>
                <TH>Posture</TH>
                <TH>Failing checks</TH>
                <TH>Last check-in</TH>
              </tr>
            </THead>
            <TBody>
              {data.data!.items.map((d) => (
                <TR key={d.id}>
                  <TD>
                    <Link
                      to={`/admin/devices/${d.id}`}
                      className="font-medium text-slate-900 hover:text-indigo-700 dark:text-slate-100 dark:hover:text-indigo-300"
                    >
                      {d.name}
                    </Link>
                    <p className="text-xs text-slate-500">{d.ownership}</p>
                  </TD>
                  <TD>
                    {d.user_id ? (
                      <Link to={`/admin/users/${d.user_id}`} className="hover:underline">
                        {d.user_name}
                      </Link>
                    ) : (
                      '—'
                    )}
                    <p className="text-xs text-slate-500">{d.user_email}</p>
                  </TD>
                  <TD className="whitespace-nowrap">
                    {d.os_type} {d.os_version}
                  </TD>
                  <TD>{d.managed ? <Badge tone="success">Managed</Badge> : <Badge tone="warning">Unmanaged</Badge>}</TD>
                  <TD>
                    {d.lost_at ? (
                      <Badge tone="danger">Lost or stolen</Badge>
                    ) : (
                      <PostureBadge status={d.posture_status} />
                    )}
                  </TD>
                  <TD className="max-w-xs text-xs text-slate-600 dark:text-slate-400">
                    {d.failed_checks?.length ? d.failed_checks.map(postureCheckLabel).join(', ') : '—'}
                  </TD>
                  <TD className="whitespace-nowrap text-slate-500">{timeAgo(d.last_checkin_at)}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
        <Pager page={page} total={data.data?.total ?? 0} onPage={setPage} busy={data.loading} />
      </Card>
      <IntegrationsCard canWrite={can('devices:write')} />
    </div>
  );
}
