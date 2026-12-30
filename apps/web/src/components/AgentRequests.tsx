import { useState } from 'react';
import { Bot } from 'lucide-react';
import { http } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { timeAgo } from '../lib/format';
import { Button, Card, CardHeader, useToast } from './ui';

interface Waiting {
  id: string;
  agent: string;
  app: string;
  what: string;
  created_at: string;
  expires_at: string;
  request: { what: string; headers: Record<string, string>; body: string } | null;
}

/**
 * JSON is easier to check when it is laid out, but only if that shows everything: of `{"to":"eve","to":"bob"}` a parser keeps one,
 * and perhaps not the one the app takes; long numbers change; `\\u202e` would turn into the character itself. Then, and for
 * anything that isn't JSON, exactly what is sent.
 */
export const laidOut = (body: string) => {
  try {
    const v = JSON.parse(body) as unknown;
    return JSON.stringify(v) === body.replace(/("(?:[^"\\]|\\.)*")|\s+/g, '$1') ? JSON.stringify(v, null, 2) : body;
  } catch {
    return body;
  }
};

/** On every page of the portal: changes AI agents want to make in this person's name. The whole request, as plain text. */
export function AgentRequests() {
  const { session } = useSession();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const q = useApiQuery<{ items: Waiting[] }>(session?.user ? '/api/portal/agent-approvals' : null, undefined, {
    pollMs: 5000,
  });
  if (!q.data?.items?.length) return null;
  const answer = async (w: Waiting, how: 'approve' | 'deny') => {
    setBusy(w.id + how);
    try {
      await http.post(`/api/portal/agent-approvals/${w.id}/${how}`);
      toast.success(how === 'approve' ? 'Approved, once' : 'Refused', `${w.agent} · ${w.app}`);
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
      await q.reload();
    }
  };
  return (
    <div className="mb-6 space-y-4" role="region" aria-label="AI agents waiting for you">
      {q.data.items.map((w) => (
        <Card key={w.id} className="border-amber-300 dark:border-amber-500/40">
          <CardHeader
            title={
              <span className="flex items-center gap-2">
                <Bot className="h-5 w-5" aria-hidden />
                {w.agent} wants to change something in {w.app} for you
              </span>
            }
            description={`Asked ${timeAgo(w.created_at)}. Approve it only if you asked for this and it says what you expect.`}
          />
          <div className="space-y-3 px-5 pb-5">
            <p className="break-all font-mono text-sm">{w.request?.what ?? w.what}</p>
            {w.request && Object.keys(w.request.headers).length > 0 && (
              <pre className="whitespace-pre-wrap break-all text-xs text-slate-600 dark:text-slate-400">
                {Object.entries(w.request.headers)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join('\n')}
              </pre>
            )}
            {w.request?.body ? (
              <pre className="whitespace-pre-wrap break-all rounded-lg bg-slate-50 p-3 text-xs dark:bg-slate-950">
                {laidOut(w.request.body)}
              </pre>
            ) : (
              <p className="text-sm text-slate-500">No content.</p>
            )}
            <div className="flex gap-2">
              <Button size="sm" loading={busy === `${w.id}approve`} onClick={() => void answer(w, 'approve')}>
                Approve this once
              </Button>
              <Button
                size="sm"
                variant="secondary"
                loading={busy === `${w.id}deny`}
                onClick={() => void answer(w, 'deny')}
              >
                Refuse
              </Button>
            </div>
          </div>
        </Card>
      ))}
    </div>
  );
}
