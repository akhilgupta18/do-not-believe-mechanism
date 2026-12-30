import { useState } from 'react';
import { MonitorSmartphone } from 'lucide-react';
import { http } from '../lib/api';
import { formatDateTime, timeAgo } from '../lib/format';
import { useApiQuery } from '../lib/hooks';
import { ErrorBanner } from './common';
import { Badge, Button, Card, CardBody, CardHeader, Skeleton, useToast } from './ui';

interface SignIn {
  id: string;
  ip: string | null;
  user_agent: string | null;
  created_at: string;
  last_seen_at: string;
  current: boolean;
}
/** "Firefox on Windows": enough to recognize one's own. The whole text is in the tooltip. */
export function browserOf(agent: string | null): string {
  const s = agent ?? '';
  const name = [
    ['Edge', /Edg/],
    ['Opera', /OPR\//],
    ['Firefox', /Firefox|FxiOS/],
    ['Chrome', /Chrome|CriOS/],
    ['Safari', /Safari/],
  ].find(([, re]) => (re as RegExp).test(s))?.[0];
  const os = [
    ['iPhone or iPad', /iPhone|iPad/],
    ['Android', /Android/],
    ['Windows', /Windows/],
    ['Mac', /Mac OS/],
    ['Linux', /Linux/],
  ].find(([, re]) => (re as RegExp).test(s))?.[0];
  return `${(name as string) ?? 'A browser'}${os ? ` on ${os as string}` : ''}`;
}

/** Portal → Security: where this person is signed in, and an end to what they don't recognize. */
export function SignInsCard() {
  const q = useApiQuery<{ items: SignIn[] }>('/api/portal/sign-ins');
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const end = async (id?: string) => {
    setBusy(id ?? 'all');
    try {
      const r = await http.post<{ ended: number }>('/api/portal/sign-ins/end', id ? { id } : {});
      toast.success(r.ended === 1 ? 'Signed out there' : `Signed out in ${r.ended} other places`);
    } catch (e) {
      toast.error(e, 'Not signed out');
    } finally {
      setBusy(null);
      await q.reload();
    }
  };
  const items = q.data?.items ?? [];
  const others = items.filter((s) => !s.current).length;
  return (
    <Card>
      <CardHeader
        title="Where you are signed in"
        description="You don't recognize one? End it, then change your password and tell your IT team."
        actions={
          others > 1 ? (
            <Button size="sm" variant="secondary" loading={busy === 'all'} onClick={() => void end()}>
              Sign out everywhere else
            </Button>
          ) : undefined
        }
      />
      <CardBody>
        {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : !q.data && <Skeleton className="h-12" />}
        <ul className="divide-y divide-slate-100 dark:divide-slate-800">
          {items.map((s) => (
            <li key={s.id} className="flex items-center gap-3 py-3">
              <MonitorSmartphone className="h-5 w-5 shrink-0 text-slate-400" aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-slate-900 dark:text-white" title={s.user_agent ?? undefined}>
                  {browserOf(s.user_agent)} {s.current && <Badge tone="success">This one</Badge>}
                </p>
                <p className="text-xs text-slate-500" title={formatDateTime(s.last_seen_at)}>
                  {s.ip ? `From ${s.ip}, ` : ''}since {formatDateTime(s.created_at)}, last used{' '}
                  {timeAgo(s.last_seen_at)}
                </p>
              </div>
              {!s.current && (
                <Button
                  size="sm"
                  variant="ghost"
                  loading={busy === s.id}
                  onClick={() => void end(s.id)}
                  aria-label={`Sign out ${browserOf(s.user_agent)}`}
                >
                  Sign out
                </Button>
              )}
            </li>
          ))}
        </ul>
      </CardBody>
    </Card>
  );
}
