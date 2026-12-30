import { useState } from 'react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDate } from '../lib/format';
import { Badge, Button, Card, CardHeader, ConfirmDialog, useToast } from './ui';
import { GuestLinkModal, guestState, type Guest } from './GuestParts';

/** In the portal: the guests this person vouches for. Nothing at all for everyone else. */
export function MyGuests() {
  const toast = useToast();
  const q = useApiQuery<{ items: Guest[] }>('/api/portal/guests');
  const [busy, setBusy] = useState<string | null>(null);
  const [ending, setEnding] = useState<Guest | null>(null);
  const [link, setLink] = useState<{ inviteUrl: string; emailed: boolean } | null>(null);
  if (!q.data?.items?.length) return null;
  const act = async (g: Guest, what: 'confirm' | 'extend') => {
    setBusy(g.id);
    try {
      const r = await http.post<{ inviteUrl?: string | null; emailed?: boolean; expiresAt?: string }>(
        `/api/portal/guests/${g.id}/${what}`,
        what === 'extend' ? { days: 30 } : {},
      );
      if (r.inviteUrl) setLink({ inviteUrl: r.inviteUrl, emailed: !!r.emailed });
      else toast.success(what === 'extend' ? `Access lasts until ${formatDate(r.expiresAt)}` : 'Confirmed');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Guests you vouch for"
        description="Their access ends by itself. Extend it only while they need it."
      />
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {q.data.items.map((g) => {
          const s = guestState(g);
          return (
            <li key={g.id} className="flex flex-wrap items-center gap-4 px-5 py-3">
              <div className="min-w-0 flex-1">
                <p className="font-medium">
                  {g.display_name}{' '}
                  <span className="text-sm font-normal text-slate-500">
                    {g.company} · {g.email}
                  </span>
                </p>
                <p className="text-xs text-slate-500">
                  {g.applications.map((a) => a.name).join(', ') || 'No apps'} · {s.label === 'ended' ? 'ended' : 'ends'}{' '}
                  {formatDate(g.expires_at)}
                </p>
              </div>
              <Badge tone={s.tone}>{g.confirmed_at ? s.label : 'do you know them?'}</Badge>
              {s.label !== 'ended' && (
                <div className="flex gap-2">
                  {!g.confirmed_at ? (
                    <Button size="sm" loading={busy === g.id} onClick={() => void act(g, 'confirm')}>
                      Yes, I vouch for them
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="secondary"
                      aria-label={`Extend ${g.display_name} by 30 days`}
                      loading={busy === g.id}
                      onClick={() => void act(g, 'extend')}
                    >
                      Extend 30 days
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`End access of ${g.display_name}`}
                    onClick={() => setEnding(g)}
                  >
                    {g.confirmed_at ? 'End' : 'No'}
                  </Button>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      <GuestLinkModal link={link} onClose={() => setLink(null)} />
      <ConfirmDialog
        open={!!ending}
        onClose={() => setEnding(null)}
        title={`End the access of ${ending?.display_name}?`}
        confirmLabel="End access"
        description="At once. Only an administrator can renew it."
        onConfirm={async () => {
          try {
            await http.post(`/api/portal/guests/${ending!.id}/end`);
            toast.success('Access ended');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
