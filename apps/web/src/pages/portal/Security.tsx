import { useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Fingerprint, KeyRound, LogIn, Plus, Trash2 } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { addPasskey, passkeyErrorMessage, passkeysSupported } from '../../lib/passkeys';
import { formatDateTime, timeAgo } from '../../lib/format';
import { Badge, Button, Card, CardBody, CardHeader, ConfirmDialog, EmptyState, Field, Input, Skeleton, useToast } from '../../components/ui';
import { ErrorBanner, Notice } from '../../components/common';
import { AuthenticatorCard } from '../../components/AuthenticatorCard';
import { SsoLinkCard } from '../../components/SsoLinkCard';

interface Passkey { id: string; name: string; device_type: string | null; backed_up: boolean; created_at: string; last_used_at: string | null }

/** Portal → Security: passkeys (phishing-resistant sign-in) and authenticator-app MFA. */
export default function SecurityPage() {
  useDocumentTitle('Security');
  const { session, logout } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<{ items: Passkey[]; reauthMinutes: number }>('/api/auth/passkeys');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [needReauth, setNeedReauth] = useState(false);
  const [removing, setRemoving] = useState<Passkey | null>(null);
  const supported = passkeysSupported();
  const [params] = useSearchParams();
  const welcome = params.get('welcome') === '1';
  const strength = session?.user?.authStrength;

  const handle = (e: unknown) => {
    if (isApiError(e) && e.code === 'REAUTH_REQUIRED') { setNeedReauth(true); return; }
    toast.error(passkeyErrorMessage(e) ? new Error(passkeyErrorMessage(e)!) : e, 'Passkey not added');
  };

  const onAdd = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    try {
      const r = await addPasskey(name.trim() || 'Passkey');
      toast.success(`Passkey "${r.name}" added`, 'Next time, choose "Sign in with a passkey".');
      setName('');
      await q.reload();
    } catch (e) { handle(e); } finally { setBusy(false); }
  };

  const reauth = async () => { await logout(); nav('/login?next=/portal/security', { replace: true }); };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">Security</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Passkeys let you sign in with your fingerprint, face or device PIN. They can't be phished, and they unlock apps that need the strongest sign-in.</p>
      </div>

      {welcome && (
        <Notice tone="success" title="Welcome! One last step: secure your account">
          Set up an authenticator app below now. Your invitation lets you do this for the next 30 minutes; after that you would need a setup link from IT.
          <div className="mt-3"><Button size="sm" variant="secondary" onClick={() => nav(session?.isAdmin ? '/admin' : '/portal')}>Continue without it</Button></div>
        </Notice>
      )}

      {needReauth && (
        <Notice tone="warning" title="Please sign in again first">
          To protect your account, changing passkeys, your authenticator app or single sign-on needs a sign-in with MFA in the last {q.data?.reauthMinutes ?? 30} minutes.
          <div className="mt-3"><Button size="sm" onClick={reauth} icon={<LogIn className="h-4 w-4" aria-hidden />}>Sign in again</Button></div>
        </Notice>
      )}

      <AuthenticatorCard onReauth={() => setNeedReauth(true)} />

      <Card>
        <CardHeader title="Your passkeys" description={strength === 'phishing_resistant' ? 'You are signed in with a passkey.' : 'Add a passkey to use phishing-resistant sign-in.'} />
        <CardBody className="space-y-4">
          {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : !q.data ? <Skeleton className="h-24" /> : q.data.items.length === 0 ? (
            <EmptyState icon={<Fingerprint className="h-5 w-5" aria-hidden />} title="No passkeys yet" description="Add one below. Some apps (for example payroll or production systems) require it." />
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {q.data.items.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="flex items-center gap-3">
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-50 text-indigo-700 dark:bg-indigo-500/10 dark:text-indigo-300"><KeyRound className="h-4 w-4" aria-hidden /></span>
                    <div>
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">{p.name} {p.backed_up && <Badge tone="info">Synced</Badge>}</p>
                      <p className="text-xs text-slate-500">Added {formatDateTime(p.created_at)} · {p.last_used_at ? `last used ${timeAgo(p.last_used_at)}` : 'never used'}</p>
                    </div>
                  </div>
                  <Button variant="ghost" size="sm" onClick={() => setRemoving(p)} icon={<Trash2 className="h-4 w-4" aria-hidden />}>Remove</Button>
                </li>
              ))}
            </ul>
          )}

          {!supported ? (
            <Notice tone="warning" title="Passkeys aren't available in this browser">Use a recent version of Chrome, Edge, Safari or Firefox.</Notice>
          ) : (
            <form onSubmit={onAdd} className="flex flex-wrap items-end gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <Field label="Passkey name" hint="So you can recognise it later, e.g. “Work laptop”." className="min-w-56 flex-1">
                <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={60} placeholder="Work laptop" />
              </Field>
              <Button type="submit" loading={busy} icon={<Plus className="h-4 w-4" aria-hidden />}>Add a passkey</Button>
            </form>
          )}
        </CardBody>
      </Card>

      <SsoLinkCard onReauth={() => { setNeedReauth(true); window.scrollTo({ top: 0 }); }} />

      <ConfirmDialog open={!!removing} onClose={() => setRemoving(null)} title={`Remove "${removing?.name}"?`} confirmLabel="Remove passkey"
        description="You won't be able to sign in with it any more. Apps that need phishing-resistant sign-in will require another passkey."
        onConfirm={async () => {
          try { await http.del(`/api/auth/passkeys/${removing!.id}`); toast.success('Passkey removed'); await q.reload(); }
          catch (e) { if (isApiError(e) && e.code === 'REAUTH_REQUIRED') { setNeedReauth(true); setRemoving(null); return; } toast.error(e); throw e; }
        }} />
    </div>
  );
}
