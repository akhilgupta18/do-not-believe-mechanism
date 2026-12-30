import { useState } from 'react';
import { http } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { timeAgo } from '../lib/format';
import { Button, Card, CardHeader, useToast } from './ui';

interface Removal {
  id: string;
  user_email: string;
  app_name: string;
  created_at: string;
  removed_by: string | null;
}
/** Access that a review took away, of one person or one app. Nothing at all while there is none. */
export function RemovedAccessCard({
  userId,
  appId,
  onChange,
}: {
  userId?: string;
  appId?: string;
  onChange?: () => void;
}) {
  const { can, canAny } = useSession();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const q = useApiQuery<{ items: Removal[] }>(
    canAny('policies:write', 'requests:read', 'apps:write:owned') ? '/api/access-removals' : null,
    { userId, appId },
  );
  if (!q.data?.items?.length) return null;
  const back = async (m: Removal) => {
    setBusy(m.id);
    try {
      await http.del(`/api/access-removals/${m.id}`);
      toast.success('Access given back');
      await q.reload();
      onChange?.();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Removed in access reviews"
        description="Groups and policies don't give this access any more, until you give it back."
      />
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {q.data.items.map((m) => (
          <li key={m.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
            <div className="min-w-0 flex-1">
              <span className="font-medium">{userId ? m.app_name : m.user_email}</span>
              <p className="text-xs text-slate-500">
                {timeAgo(m.created_at)} · {m.removed_by ? `by ${m.removed_by}` : 'nobody confirmed it'}
              </p>
            </div>
            {can('policies:write') && (
              <Button size="sm" variant="secondary" loading={busy === m.id} onClick={() => void back(m)}>
                Give back
              </Button>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}
