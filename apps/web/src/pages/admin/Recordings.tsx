import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Clapperboard } from 'lucide-react';
import { http } from '../../lib/api';
import { useApiQuery, useDebounced, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { RecordingRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader, StaleNote, SearchInput } from '../../components/common';

export const KIND: Record<RecordingRow['kind'], string> = {
  ssh: 'SSH',
  postgres: 'PostgreSQL',
  mysql: 'MySQL',
  kubernetes: 'Kubernetes',
};
interface Page {
  items: RecordingRow[];
  more: boolean;
}

export default function RecordingsPage() {
  useDocumentTitle('Recordings');
  const toast = useToast();
  const [q, setQ] = useState('');
  const dq = useDebounced(q.trim(), 300);
  const [busy, setBusy] = useState(false);
  // People wait for a watcher: new sessions show without a reload, but not while older ones are on the page.
  const [longer, setLonger] = useState(false);
  useEffect(() => setLonger(false), [dq]);
  const list = useApiQuery<Page>('/api/recordings', { q: dq || undefined }, { pollMs: longer ? undefined : 10_000 });
  const items = list.data?.items ?? [];
  const older = async () => {
    setBusy(true);
    try {
      const p = await http.get<Page>('/api/recordings', { q: dq || undefined, before: items.at(-1)!.started_at });
      list.setData((d) => ({ items: [...(d?.items ?? []), ...p.items], more: p.more }));
      setLonger(true);
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-6">
      <PageHeader
        title="Recordings"
        description="SSH and database sessions, and terminals in Kubernetes, of apps that DNB signs in to. Opening one is noted in the audit log."
      />
      <StaleNote since={list.staleSince} />
      <Card>
        <div className="border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search person, app or login"
            label="Search recordings"
            className="w-full sm:w-72"
          />
        </div>
        {list.error ? (
          <div className="p-4">
            <ErrorBanner error={list.error} onRetry={list.reload} />
          </div>
        ) : null}
        {list.loading && !list.data ? (
          <SkeletonRows cols={5} />
        ) : !list.data ? null : items.length === 0 ? (
          <EmptyState
            icon={<Clapperboard className="h-6 w-6" />}
            title={dq ? 'No recordings match' : 'No recordings yet'}
            description={
              dq
                ? 'No recording matches this search.'
                : 'Open an SSH, database or Kubernetes app and set up "Sign-in by DNB" to record its sessions.'
            }
          />
        ) : (
          <Table caption="Recordings">
            <THead>
              <tr>
                <TH>Who</TH>
                <TH>Application</TH>
                <TH>Kind</TH>
                <TH>Started</TH>
                <TH>State</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </tr>
            </THead>
            <TBody>
              {items.map((r) => (
                <TR key={r.id}>
                  <TD>
                    <span className="font-medium">{r.actor_label}</span>
                    {r.actor_type === 'agent' && <Badge className="ml-1">AI agent</Badge>}
                  </TD>
                  <TD>
                    <Link to={`/admin/apps/${r.app_id}`} className="hover:underline">
                      {r.app_name}
                    </Link>
                  </TD>
                  <TD>
                    {KIND[r.kind]}
                    <p className="font-mono text-xs text-slate-500">{r.login}</p>
                  </TD>
                  <TD className="whitespace-nowrap text-slate-500" title={formatDateTime(r.started_at)}>
                    {timeAgo(r.started_at)}
                  </TD>
                  <TD>
                    <span className="flex flex-wrap gap-1">
                      {r.ended_at ? (
                        <Badge>Ended</Badge>
                      ) : r.waiting ? (
                        <Badge tone="warning" dot>
                          Waits for somebody to watch
                        </Badge>
                      ) : (
                        <Badge tone="success" dot>
                          Running
                        </Badge>
                      )}
                      {r.incomplete && <Badge tone="warning">Incomplete</Badge>}
                    </span>
                  </TD>
                  <TD className="text-right">
                    <Link
                      className="link text-sm"
                      to={`/admin/recordings/${r.id}`}
                      aria-label={`${r.ended_at ? 'Open the recording of' : 'Watch'} ${r.actor_label} on ${r.app_name}`}
                    >
                      {r.ended_at ? 'Open' : 'Watch'}
                    </Link>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
        {list.data?.more && (
          <div className="border-t border-slate-200 p-4 dark:border-slate-800">
            <Button variant="secondary" size="sm" loading={busy} onClick={() => void older()}>
              Show older ones
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
