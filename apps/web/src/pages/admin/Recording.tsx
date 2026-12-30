import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { api, http } from '../../lib/api';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { useSession } from '../../lib/session';
import { formatDateTime } from '../../lib/format';
import type { RecordedEvent, RecordingRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Skeleton,
  useToast,
} from '../../components/ui';
import { ErrorBanner, KeyValue, Notice, PageHeader } from '../../components/common';
import { KIND } from './Recordings';

const TerminalReplay = lazy(() => import('../../components/TerminalReplay'));
interface Part {
  recording: RecordingRow;
  events: RecordedEvent[];
  next: number | null;
  upTo: number;
}
/** The recording is written every 2 seconds. */
const LIVE_MS = 2000;

export const clock = (ms: number) => {
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

export default function RecordingPage() {
  const { id = '' } = useParams();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const q = useApiQuery<Part>(`/api/recordings/${id}`);
  useDocumentTitle('Recording');
  const { session, can } = useSession();
  const user = session?.user;
  const [stopping, setStopping] = useState(false);
  const [lost, setLost] = useState(false);
  const running = !!q.data && q.data.recording.ended_at === null;
  const from = useRef(0);
  from.current = q.data?.upTo ?? 0;
  const { setData } = q;
  useEffect(() => {
    if (!running) return;
    let timer: ReturnType<typeof setTimeout>;
    let gone = false;
    const look = async () => {
      try {
        const at = from.current;
        const p = await api<Part>(`/api/recordings/${id}`, { query: { from: at }, background: true });
        if (gone) return;
        setLost(false);
        setData((d) => (d && d.upTo === at ? { ...p, events: [...d.events, ...p.events] } : d));
      } catch {
        if (!gone) setLost(true);
      }
      if (!gone) timer = setTimeout(() => void look(), LIVE_MS);
    };
    timer = setTimeout(() => void look(), LIVE_MS);
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [running, id, setData]);
  if (q.error && !q.data) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!q.data)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-80" />
        <Skeleton className="h-64" />
      </div>
    );
  const { recording: r, events, next } = q.data;
  const more = async () => {
    setBusy(true);
    try {
      const p = await http.get<Part>(`/api/recordings/${id}`, { from: next! });
      q.setData((d) => ({ ...p, events: [...(d?.events ?? []), ...p.events] }));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  const watch = async () => {
    setBusy(true);
    try {
      await http.post(`/api/recordings/${id}/watch`);
      q.setData((d) => (d ? { ...d, recording: { ...d.recording, waiting: false, watched_by: user?.email } } : d));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  const channels = [...new Set(events.filter((e) => e.k === 'start' && e.c).map((e) => e.c!))];
  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/recordings', label: 'Recordings' }}
        title={`${r.actor_label} on ${r.app_name}`}
        actions={
          running && (
            <>
              <Badge tone={r.waiting ? 'warning' : 'success'} dot>
                {r.waiting ? 'Waiting' : 'Live'}
              </Badge>
              {can('sessions:write') && (
                <Button variant="danger" onClick={() => setStopping(true)}>
                  End session
                </Button>
              )}
            </>
          )
        }
      />
      {lost && running && (
        <Notice tone="warning" title="The connection to DNB is interrupted">
          This page keeps trying.
          {r.watched_by === user?.email
            ? ' If it takes longer than about a minute, the session ends, because nobody watches it.'
            : ''}
        </Notice>
      )}
      {r.waiting && running && (
        <Notice tone="info" title="This session waits for somebody to watch it">
          {r.actor_id === user?.id ? (
            'Somebody else has to watch your session.'
          ) : !can('sessions:write') ? (
            'A security admin can let it start.'
          ) : (
            <>
              <p>It starts when you say so, and ends when you close this page.</p>
              <Button className="mt-3" loading={busy} onClick={() => void watch()}>
                Let it start, and watch
              </Button>
            </>
          )}
        </Notice>
      )}
      {running && !r.waiting && r.watched_by && (
        <Notice tone="info">
          {r.watched_by === user?.email
            ? 'You watch this session: it ends when you close this page, and when you are signed out because you did nothing in DNB for a while. Click here now and then.'
            : `${r.watched_by} watches this session.`}
        </Notice>
      )}
      {r.incomplete && (
        <Notice tone="warning" title="This recording is incomplete">
          {r.end_reason === 'interrupted'
            ? 'DNB stopped while the session was running: the last seconds may be missing.'
            : 'Part of a large copy was left out, or the session was ended because it could not be recorded.'}
        </Notice>
      )}
      <Card>
        <CardBody>
          <KeyValue
            items={[
              ['Kind', KIND[r.kind]],
              [
                { ssh: 'Signed in as', kubernetes: 'Pod', postgres: 'Database', mysql: 'Database' }[r.kind],
                r.login || '—',
              ],
              ['Started', formatDateTime(r.started_at)],
              ['Ended', r.ended_at ? `${formatDateTime(r.ended_at)} (${r.end_reason ?? ''})` : 'Still running'],
            ]}
          />
        </CardBody>
      </Card>
      {events.length === 0 && !r.waiting && (
        <EmptyState
          title={running ? 'Nothing yet' : 'Nothing was recorded'}
          description={
            running ? 'What happens shows here after about 2 seconds.' : 'The session ended before anything happened.'
          }
        />
      )}
      {(r.kind === 'postgres' || r.kind === 'mysql') && events.length > 0 && <Statements events={events} />}
      {channels.map((c) => (
        <Channel key={c} events={events.filter((e) => e.c === c)} live={running} />
      ))}
      {events
        .filter((e) => e.k === 'problem')
        .map((e) => (
          <Notice key={e.t} tone="danger" title="DNB could not sign in">
            {e.message}
          </Notice>
        ))}
      {next !== null && !running && (
        <Button variant="secondary" loading={busy} onClick={() => void more()}>
          Load the next part
        </Button>
      )}
      <ConfirmDialog
        open={stopping}
        onClose={() => setStopping(false)}
        title={`End the session of ${r.actor_label}?`}
        confirmLabel="End session"
        reasonLabel="Reason (optional)"
        description={
          r.actor_type === 'agent'
            ? 'The connection closes at once. The agent can connect again: switch it off to keep it out.'
            : 'The connection closes at once. They can open the app again if their access allows it.'
        }
        onConfirm={async ({ text }) => {
          try {
            await http.post(`/api/recordings/${id}/stop`, text.trim() ? { reason: text.trim() } : {});
            toast.success('The session was ended');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}

function Statements({ events }: { events: RecordedEvent[] }) {
  return (
    <Card>
      <CardHeader title="Statements" description="Values given to prepared statements and results are not recorded." />
      <ol className="divide-y divide-slate-100 dark:divide-slate-800">
        {events
          .filter((e) => ['query', 'prepare', 'run', 'done', 'error'].includes(e.k))
          .map((e, i) => (
            <li key={i} className="flex gap-4 px-5 py-2 text-sm">
              <span className="w-12 shrink-0 text-right font-mono text-xs leading-5 text-slate-500">{clock(e.t)}</span>
              {e.k === 'query' || e.k === 'prepare' ? (
                <div className="min-w-0 flex-1">
                  {e.k === 'prepare' && (
                    <p className="text-xs text-slate-500">Prepared{e.name ? ` as ${e.name}` : ''}</p>
                  )}
                  <pre className="whitespace-pre-wrap break-words font-mono">{e.sql}</pre>
                </div>
              ) : e.k === 'run' ? (
                <span className="text-slate-500">Ran {e.name || 'the prepared statement'}</span>
              ) : e.k === 'done' ? (
                <span className="text-slate-500">{e.tag}</span>
              ) : (
                <span className="text-red-700 dark:text-red-400">{e.message}</span>
              )}
            </li>
          ))}
      </ol>
    </Card>
  );
}

const DIRECTION: Record<string, string> = { in: 'Input', out: 'Output', err: 'Errors' };
function Channel({ events, live }: { events: RecordedEvent[]; live: boolean }) {
  const start = events.find((e) => e.k === 'start')!;
  const exit = events.find((e) => e.k === 'exit');
  const end = events.find((e) => e.k === 'end');
  const terminal = start.cols !== undefined;
  const title = start.kind === 'shell' ? 'Terminal' : start.kind === 'subsystem' ? 'File transfer (SFTP)' : 'Command';
  return (
    <Card>
      <CardHeader
        title={title}
        description={start.kind === 'exec' ? <code className="break-all font-mono">{start.command}</code> : undefined}
        actions={
          exit && (
            <Badge tone={exit.code === 0 ? 'success' : 'neutral'}>
              {exit.signal ? `Ended by ${exit.signal}` : `Exit code ${exit.code ?? '—'}`}
            </Badge>
          )
        }
      />
      <CardBody className="space-y-4">
        {events
          .filter((e) => e.k === 'refused')
          .map((e) => (
            <Notice key={e.t} tone="warning">
              {e.message}
            </Notice>
          ))}
        {start.kind === 'subsystem' ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">
            File names and contents are not recorded.
            {end ? ` ${end.bytesIn ?? 0} bytes sent, ${end.bytesOut ?? 0} bytes received.` : ''}
          </p>
        ) : terminal ? (
          <Suspense fallback={<Skeleton className="h-64" />}>
            <TerminalReplay events={events} live={live} />
          </Suspense>
        ) : (
          ['in', 'out', 'err'].map((k) => {
            const text = events
              .filter((e) => e.k === k)
              .map((e) => e.d)
              .join('');
            const cut = events.some((e) => e.k === 'cut' && e.of === k);
            return text || cut ? (
              <div key={k}>
                <p className="mb-1 text-sm font-medium">{DIRECTION[k]}</p>
                <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-100">
                  {text}
                </pre>
                {cut && <p className="mt-1 text-xs text-slate-500">Only the first part was recorded.</p>}
              </div>
            ) : null;
          })
        )}
      </CardBody>
    </Card>
  );
}
