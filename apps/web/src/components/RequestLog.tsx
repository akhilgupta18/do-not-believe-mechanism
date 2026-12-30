import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, ListTree } from 'lucide-react';
import { http, withQuery } from '../lib/api';
import { useApiQuery, useDebounced } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
import { useSession } from '../lib/session';
import { Badge, Button, Card, EmptyState, Input, Select, SkeletonRows, useToast } from './ui';
import { ErrorBanner, Notice, SearchInput } from './common';

export interface RequestLine {
  seq: string;
  at: string;
  user_id: string;
  email: string;
  app_id: string;
  app_name: string;
  source_ip: string | null;
  method: string;
  path: string;
  status: number;
  bytes: string | number;
  ms: number;
  request_id: string;
}
interface Answer {
  on: boolean;
  days: number;
  items: RequestLine[];
  nextCursor: number | null;
}
const size = (n: number) =>
  n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
const tone = (s: number) =>
  (s >= 500 ? 'danger' : s >= 400 ? 'warning' : 'success') as 'danger' | 'warning' | 'success';
const STATUS = [
  { value: '', label: 'Every status' },
  { value: '2', label: '2xx: worked' },
  { value: '3', label: '3xx: sent elsewhere' },
  { value: '4', label: '4xx: refused or not found' },
  { value: '5', label: '5xx: the app failed' },
];
/** A day as the person means it, in their own time zone. */
const day = (d: string, end = false) =>
  /^\d{4}-\d\d-\d\d$/.test(d) ? new Date(`${d}T${end ? '23:59:59.999' : '00:00:00'}`).toISOString() : undefined;

/** Audit log → Requests: what people requested from apps, line by line. */
export function RequestLog() {
  const toast = useToast();
  const { can } = useSession();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const search = {
    q: useDebounced(q, 300) || undefined,
    status: status || undefined,
    from: day(from),
    to: day(to, true),
  };
  const key = JSON.stringify(search);
  const first = useApiQuery<Answer>('/api/request-log', { ...search, limit: 100 });
  // More of the same search; another search starts over.
  const [more, setMore] = useState<{ key: string; items: RequestLine[]; next: number | null }>();
  const [busy, setBusy] = useState(false);
  const extra = more?.key === key ? more : undefined;
  const next = extra ? extra.next : (first.data?.nextCursor ?? null);
  const items = [...(first.data?.items ?? []), ...(extra?.items ?? [])];
  const load = async () => {
    setBusy(true);
    try {
      const r = await http.get<Answer>('/api/request-log', { ...search, limit: 100, before: next });
      setMore({ key, items: [...(extra?.items ?? []), ...r.items], next: r.nextCursor });
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-4">
      {first.data && !first.data.on && (
        <Notice title="Requests are not being logged">
          {items.length ? 'What was logged before stays until its time is over. ' : ''}
          {can('settings:write') ? (
            <>
              Switch it on under{' '}
              <Link className="link" to="/admin/settings">
                Settings → What is logged
              </Link>
              .
            </>
          ) : (
            'A super admin can switch it on in Settings.'
          )}
        </Notice>
      )}
      <Card>
        <div className="grid gap-3 border-b border-slate-200 p-4 dark:border-slate-800 md:grid-cols-2 xl:grid-cols-5">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Part of a path, email or reference"
            label="Search requests"
          />
          <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} options={STATUS} />
          <Input type="date" value={from} onChange={(e) => setFrom(e.target.value)} aria-label="From date" />
          <Input type="date" value={to} onChange={(e) => setTo(e.target.value)} aria-label="To date" />
          <a
            href={withQuery('/api/request-log/export', search)}
            download
            className="inline-flex h-9 items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 text-sm font-medium hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"
          >
            <Download className="h-4 w-4" aria-hidden />
            Export
          </a>
        </div>
        {first.error ? (
          <div className="p-4">
            <ErrorBanner error={first.error} onRetry={first.reload} />
          </div>
        ) : !first.data ? (
          <SkeletonRows rows={8} />
        ) : !items.length ? (
          <EmptyState
            icon={<ListTree className="h-6 w-6" />}
            title="No requests"
            description={
              q || status || from || to
                ? 'None match these filters.'
                : first.data.on
                  ? 'None yet. They appear about a second after they are made.'
                  : 'Nothing was logged.'
            }
          />
        ) : (
          <>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800" aria-label="Requests">
              {items.map((r) => (
                <li
                  key={r.seq}
                  className="grid gap-x-3 gap-y-1 px-5 py-2.5 text-sm md:grid-cols-[10rem_12rem_1fr_auto]"
                >
                  <span className="text-slate-500">{formatDateTime(r.at)}</span>
                  <span className="truncate" title={r.email}>
                    {r.email}
                  </span>
                  <span className="min-w-0">
                    <span className="font-medium">{r.app_name}</span>{' '}
                    <span className="break-all font-mono text-xs">
                      {r.method} {r.path}
                    </span>
                  </span>
                  <span
                    className="flex items-center gap-2 text-xs text-slate-500"
                    title={`${r.request_id}${r.source_ip ? ` · ${r.source_ip}` : ''}`}
                  >
                    <Badge tone={tone(r.status)}>{r.status}</Badge>
                    {size(Number(r.bytes))} · {r.ms.toLocaleString()} ms
                  </span>
                </li>
              ))}
            </ul>
            <div className="flex items-center justify-between border-t border-slate-200 px-5 py-3 text-sm text-slate-500 dark:border-slate-800">
              <span>
                {items.length} requests shown · kept for {first.data.days} days
              </span>
              {next ? (
                <Button variant="secondary" size="sm" loading={busy} onClick={() => void load()}>
                  Load more
                </Button>
              ) : (
                <span>End of log</span>
              )}
            </div>
          </>
        )}
      </Card>
    </div>
  );
}
