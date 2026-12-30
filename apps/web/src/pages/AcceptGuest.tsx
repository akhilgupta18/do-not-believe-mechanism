import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Fingerprint } from 'lucide-react';
import { http } from '../lib/api';
import { useSession } from '../lib/session';
import { useDocumentTitle } from '../lib/hooks';
import { addPasskey, passkeyErrorMessage, passkeysSupported, signInWithPasskey } from '../lib/passkeys';
import { Button, ButtonLink, Card, Skeleton } from '../components/ui';
import { ErrorBanner, Notice } from '../components/common';
import { AuthShell } from './AuthShell';

interface Invitation {
  email: string;
  displayName: string;
  organization: string;
  providers: { name: string; startUrl: string }[];
}

/** A guest's first visit. No password: a passkey, or their own company's sign-in. The link works again if they stop half-way. */
export function AcceptGuestPage() {
  useDocumentTitle('Guest invitation');
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') ?? '');
  useEffect(() => {
    if (token) window.history.replaceState(null, '', window.location.pathname);
  }, [token]);
  const { refresh } = useSession();
  const nav = useNavigate();
  const [inv, setInv] = useState<Invitation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState(false);
  useEffect(() => {
    if (token) http.post<Invitation>('/api/auth/guest/invitation', { token }).then(setInv, setError);
  }, [token]);
  const passkey = async () => {
    setBusy(true);
    setError(null);
    try {
      // Added already, but the sign-in after it was cancelled: only that is left.
      if (!added) {
        await http.post('/api/auth/guest/accept', { token });
        await refresh();
        await addPasskey('Guest passkey');
        setAdded(true);
      }
      await signInWithPasskey();
      await refresh();
      void nav('/portal', { replace: true });
    } catch (e) {
      const m = passkeyErrorMessage(e);
      setError(m ? new Error(m) : e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthShell>
      <Card className="p-6 sm:p-8">
        <h1 className="text-xl font-semibold tracking-tight">
          {inv ? `Welcome, guest of ${inv.organization}` : 'Guest invitation'}
        </h1>
        {!token && (
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            This link is incomplete. Open the full link from your invitation, or ask the person who invited you for a
            new one.
          </p>
        )}
        {error ? <ErrorBanner error={error} className="mt-4" /> : null}
        {token && !inv && !error ? <Skeleton className="mt-4 h-24" /> : null}
        {inv && (
          <div className="mt-4 space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              You sign in as <strong>{inv.email}</strong>.{' '}
              {added
                ? 'Your passkey is ready: use it to sign in.'
                : 'You need no password: a passkey uses your fingerprint, face or device PIN.'}
            </p>
            {passkeysSupported() ? (
              <Button
                size="lg"
                className="w-full"
                loading={busy}
                onClick={() => void passkey()}
                icon={<Fingerprint className="h-5 w-5" aria-hidden />}
              >
                {added ? 'Sign in with your passkey' : 'Create a passkey'}
              </Button>
            ) : (
              <Notice tone="warning">
                This browser doesn't support passkeys. Open the link in a current version of Chrome, Edge, Firefox or
                Safari.
              </Notice>
            )}
            {inv.providers.map((p) => (
              <a
                key={p.startUrl}
                href={p.startUrl}
                className="flex h-11 w-full items-center justify-center rounded-lg border border-slate-300 text-sm font-medium hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                Sign in with {p.name}
              </a>
            ))}
            <p className="text-xs text-slate-500">What you open, and when, is recorded by {inv.organization}.</p>
          </div>
        )}
        {!token || (error && !inv) ? (
          <ButtonLink to="/login" variant="secondary" className="mt-6">
            Go to sign in
          </ButtonLink>
        ) : null}
      </Card>
    </AuthShell>
  );
}
