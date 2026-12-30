import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AppWindow, Plus } from 'lucide-react';
import { useSession } from '../../lib/session';
import { useApiQuery, useDebounced, useDocumentTitle } from '../../lib/hooks';
import { APP_TYPE_LABEL, SENSITIVITY_LABEL } from '../../lib/labels';
import type { AppRow } from '../../lib/types';
import {
  Button,
  ButtonLink,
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
} from '../../components/ui';
import { usePaged } from '../../components/Pager';
import {
  AppHealthBadge,
  AppStatusBadge,
  ErrorBanner,
  PageHeader,
  SearchInput,
  SensitivityBadge,
} from '../../components/common';

export default function AppsPage() {
  const { canAny, isAppOwnerOnly } = useSession();
  useDocumentTitle(isAppOwnerOnly ? 'My applications' : 'Applications');
  const [q, setQ] = useState('');
  const [type, setType] = useState('');
  const [sensitivity, setSensitivity] = useState('');
  const [status, setStatus] = useState('');
  const [health, setHealth] = useState('');
  const dq = useDebounced(q);
  const apps = useApiQuery<{ items: AppRow[] }>('/api/apps', {
    q: dq || undefined,
    type: type || undefined,
    sensitivity: sensitivity || undefined,
    status: status || undefined,
  });
  const items = useMemo(
    () =>
      (apps.data?.items ?? []).filter((a) => {
        if (!health) return true;
        if (health === 'no_connector') return a.healthy_connectors === 0;
        if (health === 'healthy') return a.health_status === 'healthy' && (a.healthy_connectors ?? 0) > 0;
        if (health === 'unreachable') return a.health_status === 'unreachable';
        return !a.health_status || a.health_status === 'unknown';
      }),
    [apps.data, health],
  );
  const { shown, pager } = usePaged(items, [dq, type, sensitivity, status, health].join('|'));
  const filtered = !!(dq || type || sensitivity || status || health);
  const canCreate = canAny('apps:write', 'apps:write:owned');
  const clear = () => {
    setQ('');
    setType('');
    setSensitivity('');
    setStatus('');
    setHealth('');
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title={isAppOwnerOnly ? 'My applications' : 'Applications'}
        description={
          isAppOwnerOnly
            ? 'Apps you own: check health, see who has access, review access logs and request policy changes.'
            : 'Private applications published through your connectors.'
        }
        actions={
          canCreate && (
            <ButtonLink to="/admin/apps/new" icon={<Plus className="h-4 w-4" aria-hidden />}>
              Register application
            </ButtonLink>
          )
        }
      />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search name, alias or host"
            label="Search applications"
            className="w-full sm:w-72"
          />
          <Select
            aria-label="Type"
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="w-40"
            options={[
              { value: '', label: 'All types' },
              ...Object.entries(APP_TYPE_LABEL).map(([value, label]) => ({ value, label })),
            ]}
          />
          <Select
            aria-label="Sensitivity"
            value={sensitivity}
            onChange={(e) => setSensitivity(e.target.value)}
            className="w-44"
            options={[
              { value: '', label: 'All sensitivities' },
              ...Object.entries(SENSITIVITY_LABEL).map(([value, label]) => ({ value, label })),
            ]}
          />
          <Select
            aria-label="Status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="w-40"
            options={[
              { value: '', label: 'All statuses' },
              { value: 'draft', label: 'Draft' },
              { value: 'published', label: 'Published' },
              { value: 'decommissioned', label: 'Decommissioned' },
            ]}
          />
          <Select
            aria-label="Health"
            value={health}
            onChange={(e) => setHealth(e.target.value)}
            className="w-44"
            options={[
              { value: '', label: 'Any health' },
              { value: 'healthy', label: 'Reachable' },
              { value: 'unreachable', label: 'Unreachable' },
              { value: 'no_connector', label: 'No healthy connector' },
              { value: 'untested', label: 'Not tested' },
            ]}
          />
        </div>
        {apps.error ? (
          <div className="p-4">
            <ErrorBanner error={apps.error} onRetry={apps.reload} />
          </div>
        ) : null}
        {apps.error && !apps.data ? null : apps.loading && !apps.data ? (
          <SkeletonRows cols={5} />
        ) : items.length === 0 ? (
          <EmptyState
            icon={<AppWindow className="h-6 w-6" />}
            title={
              filtered
                ? 'No applications match'
                : isAppOwnerOnly
                  ? "You don't own any applications yet"
                  : 'No applications yet'
            }
            description={
              filtered
                ? 'Try clearing the filters.'
                : 'Register a private app, connect it through a connector and decide who can reach it.'
            }
            action={
              filtered ? (
                <Button variant="secondary" onClick={clear}>
                  Clear filters
                </Button>
              ) : (
                canCreate && <ButtonLink to="/admin/apps/new">Register application</ButtonLink>
              )
            }
          />
        ) : (
          <Table caption="Applications">
            <THead>
              <tr>
                <TH>Application</TH>
                <TH>Type</TH>
                <TH>Sensitivity</TH>
                <TH>Status</TH>
                <TH>Health</TH>
                <TH>Connector group</TH>
                <TH>Owner</TH>
              </tr>
            </THead>
            <TBody>
              {shown.map((a) => (
                <TR key={a.id}>
                  <TD>
                    <Link to={`/admin/apps/${a.id}`} className="flex items-center gap-3">
                      <span
                        className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-lg dark:bg-slate-800"
                        aria-hidden
                      >
                        {a.icon || '🔒'}
                      </span>
                      <span className="min-w-0">
                        <span className="block font-medium text-slate-900 hover:text-indigo-700 dark:text-slate-100">
                          {a.name}
                        </span>
                        <span className="block font-mono text-xs text-slate-500">{a.public_alias}</span>
                      </span>
                    </Link>
                  </TD>
                  <TD className="whitespace-nowrap">{APP_TYPE_LABEL[a.app_type]}</TD>
                  <TD>
                    <SensitivityBadge value={a.sensitivity} />
                  </TD>
                  <TD>
                    <AppStatusBadge status={a.status} />
                  </TD>
                  <TD>
                    <AppHealthBadge
                      health={a.health_status}
                      healthyConnectors={a.connector_group_id ? a.healthy_connectors : undefined}
                    />
                  </TD>
                  <TD className="whitespace-nowrap">
                    {a.connector_group_name ?? <span className="text-slate-500 dark:text-slate-400">None</span>}
                  </TD>
                  <TD className="whitespace-nowrap text-slate-500">{a.owner_name ?? '—'}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
        {pager}
      </Card>
    </div>
  );
}
