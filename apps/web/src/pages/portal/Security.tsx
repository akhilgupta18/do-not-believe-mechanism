import { useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Fingerprint, KeyRound, LogIn, Plus, Trash2 } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { clearMfaSetupToken, readMfaSetupToken } from '../../lib/mfaSetup';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { addPasskey, passkeyErrorMessage, passkeysSupported } from '../../lib/passkeys';
import { formatDateTime, timeAgo } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Skeleton,
  useToast,
} from '../../components/ui';
import { ErrorBanner, Notice } from '../../components/common';
import { AuthenticatorCard } from '../../components/AuthenticatorCard';
import { SsoLinkCard } from '../../components/SsoLinkCard';
import { RecoveryFlow } from '../../components/Recovery';
import { PasswordCard } from '../../components/PasswordCard';
import { SignInsCard } from '../../components/SignInsCard';

interface Passkey {
  id: string;
  name: string;
  device_type: string | null;
  backed_up: boolean;
  created_at: string;
  last_used_at: string | null;
}

/** Portal → Security: passkeys (phishing-resistant sign-in) and authenticator-app MFA. */
export default function SecurityPage() {
  useDocumentTitle('Security');
  const { session, logout, refresh } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<{ items: Passkey[]; reauthMinutes: number; withoutPassword?: boolean }>('/api/auth/passkeys');
  const mfa = useApiQuery<{ enrolled: boolean; available: boolean; needsSetupLink?: boolean }>('/api/auth/mfa/status');
  const strength = session?.user?.authStrength;
  // Something to recover: an authenticator app or a passkey that this password-only sign-in can't use.
  const recoverable = !!mfa.data?.enrolled || (q.data?.items.length ?? 0) > 0;
  // Signing in again can't help someone who has no second factor yet: the first one comes with IT's setup link (or the invitation).
  const firstFactor = strength === 'password' && !!mfa.data?.available && !recoverable;
  /** The app is set up, but this sign-in was made without it: the one step left. */
  const codeNext = strength === 'password' && !!mfa.data?.available && mfa.data.enrolled;
  /** No DNB password, no passkey, and the company's sign-in never says more than "password": only a setup link gets them further. */
  const onlyWithLink =
    !session?.user?.mfaVouched && strength === 'password' && !!q.data?.withoutPassword && q.data.items.length === 0;
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [needReauth, setNeedReauth] = useState(false);
  const [removing, setRemoving] = useState<Passkey | null>(null);
  const supported = passkeysSupported();
  const [params] = useSearchParams();
  const welcome = params.get('welcome') === '1';

  /** The notice is at the top of the page: without this, a click further down would seem to do nothing. */
  const askReauth = () => {
    setNeedReauth(true);
    window.scrollTo({ top: 0 });
  };
  const handle = (e: unknown) => {
    if (isApiError(e) && e.code === 'REAUTH_REQUIRED') {
      askReauth();
      return;
    }
    toast.error(passkeyErrorMessage(e) ? new Error(passkeyErrorMessage(e)!) : e, 'Passkey not added');
  };

  const onAdd = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    try {
      const link = q.data?.withoutPassword && q.data.items.length === 0 ? readMfaSetupToken() : null;
      if (link) {
        await http.post('/api/auth/mfa/setup-link', { setupToken: link });
        clearMfaSetupToken();
      }
      const r = await addPasskey(name.trim() || 'Passkey');
      toast.success(`Passkey "${r.name}" added`, 'Next time, choose "Sign in with a passkey".');
      setName('');
      await q.reload();
    } catch (e) {
      handle(e);
    } finally {
      setBusy(false);
    }
  };

  const reauth = async () => {
    const to = '/login?next=/portal/security&fresh=1';
    try {
      await logout(to);
    } catch (e) {
      toast.error(e, 'Could not sign you out');
      return;
    }
    void nav(to, { replace: true });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">Security</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          How you sign in: your authenticator app, passkeys and your password. Passkeys use your fingerprint, face or
          device PIN; they can't be phished, and they unlock apps that need the strongest sign-in.
        </p>
      </div>

      {codeNext && !needReauth && (
        <Notice tone="success" title="Your authenticator app is on. Now sign in again with a code">
          This sign-in was made without it. Afterwards you can open apps that need MFA, and add a passkey.
          <div className="mt-3">
            <Button size="sm" onClick={reauth} icon={<LogIn className="h-4 w-4" aria-hidden />}>
              Sign in again
            </Button>
          </div>
        </Notice>
      )}
      {welcome && !codeNext && (
        <Notice tone="success" title="Welcome! One last step: secure your account">
          Set up an authenticator app below now. Your invitation lets you do this for the next 30 minutes; after that
          you would need a setup link from IT.
          <div className="mt-3">
            <Button size="sm" variant="secondary" onClick={() => nav(session?.isAdmin ? '/admin' : '/portal')}>
              Continue without it
            </Button>
          </div>
        </Notice>
      )}

      {needReauth && session?.user?.mfaVouched && (
        <Notice tone="warning" title="Your company's sign-in is not enough for this">
          It doesn't tell DNB when you used your second factor. Sign in with a passkey you already have, or with your
          DNB password and a code. Lost both, but you know your DNB password? Sign out, sign in with your email address
          and password, and recover from there. Otherwise ask your IT team for a setup link: open it here, then add a
          passkey.
        </Notice>
      )}
      {needReauth && onlyWithLink && (
        <Notice tone="warning" title="Ask IT for a setup link">
          Your company's sign-in doesn't tell DNB about a second factor, so signing in again would not help. Your IT
          team can check that it's you and give you a setup link: open it here, then add your passkey.
        </Notice>
      )}
      {needReauth && !session?.user?.mfaVouched && !onlyWithLink && (
        <Notice tone="warning" title="Please sign in again first">
          To protect your account, changing passkeys, your authenticator app or single sign-on needs a sign-in with MFA
          in the last {q.data?.reauthMinutes ?? 30} minutes.
          <div className="mt-3">
            <Button size="sm" onClick={reauth} icon={<LogIn className="h-4 w-4" aria-hidden />}>
              Sign in again
            </Button>
          </div>
        </Notice>
      )}

      <AuthenticatorCard status={mfa} onReauth={askReauth} />

      <Card>
        <CardHeader
          title="Your passkeys"
          description={
            strength === 'phishing_resistant'
              ? 'You are signed in with a passkey.'
              : 'Add a passkey to use phishing-resistant sign-in.'
          }
        />
        <CardBody className="space-y-4">
          {q.error ? (
            <ErrorBanner error={q.error} onRetry={q.reload} />
          ) : !q.data ? (
            <Skeleton className="h-24" />
          ) : q.data.items.length === 0 ? (
            <EmptyState
              icon={<Fingerprint className="h-5 w-5" aria-hidden />}
              title="No passkeys yet"
              description="Some apps (for example payroll or production systems) require it."
            />
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {q.data.items.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="flex items-center gap-3">
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-50 text-indigo-700 dark:bg-indigo-500/10 dark:text-indigo-300">
                      <KeyRound className="h-4 w-4" aria-hidden />
                    </span>
                    <div>
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {p.name} {p.backed_up && <Badge tone="info">Synced</Badge>}
                      </p>
                      <p className="text-xs text-slate-500">
                        Added {formatDateTime(p.created_at)} ·{' '}
                        {p.last_used_at ? `last used ${timeAgo(p.last_used_at)}` : 'never used'}
                      </p>
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setRemoving(p)}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  >
                    Remove
                  </Button>
                </li>
              ))}
            </ul>
          )}

          {firstFactor && q.data ? (
            <Notice tone="info" title="Set up your authenticator app first">
              A password alone can't add a passkey.{' '}
              {mfa.data?.needsSetupLink
                ? 'Ask IT for a setup link, set up the authenticator app with it,'
                : 'Set up the authenticator app above,'}{' '}
              then sign in again with a code and add your passkey here.
            </Notice>
          ) : codeNext ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              To add a passkey, sign in again with a code from your authenticator app first.
            </p>
          ) : !supported ? (
            <Notice tone="warning" title="Passkeys aren't available in this browser">
              Use a recent version of Chrome, Edge, Safari or Firefox.
            </Notice>
          ) : (
            <form
              onSubmit={onAdd}
              className="flex flex-wrap items-end gap-3 border-t border-slate-200 pt-4 dark:border-slate-800"
            >
              <Field
                label="Passkey name"
                hint="So you can recognise it later, e.g. “Work laptop”."
                className="min-w-56 flex-1"
              >
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={60}
                  placeholder="Work laptop"
                />
              </Field>
              <Button type="submit" loading={busy} icon={<Plus className="h-4 w-4" aria-hidden />}>
                Add a passkey
              </Button>
            </form>
          )}
        </CardBody>
      </Card>

      {mfa.data?.available && !session?.user?.breakGlass && <PasswordCard onReauth={askReauth} />}

      <SsoLinkCard firstFactor={firstFactor} onReauth={askReauth} />

      <SignInsCard />
      {strength === 'password' && recoverable && (
        <Card>
          <CardHeader
            title="Lost your passkey or authenticator app?"
            description="You signed in with your password only. If you can no longer use your passkey or authenticator app, recover your sign-in here."
          />
          <CardBody>
            <RecoveryFlow
              email={session?.user?.email}
              onDone={async () => {
                await refresh();
                window.location.reload();
              }}
            />
          </CardBody>
        </Card>
      )}

      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove "${removing?.name}"?`}
        confirmLabel="Remove passkey"
        description="You won't be able to sign in with it any more. Apps that need phishing-resistant sign-in will require another passkey."
        onConfirm={async () => {
          try {
            await http.del(`/api/auth/passkeys/${removing!.id}`);
            toast.success('Passkey removed');
            await q.reload();
          } catch (e) {
            if (isApiError(e) && e.code === 'REAUTH_REQUIRED') {
              askReauth();
              setRemoving(null);
              return;
            }
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
