import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useDocumentTitle } from '../lib/hooks';
import { Button, ButtonLink, Card, Field, Input } from '../components/ui';
import { ErrorBanner, Notice } from '../components/common';
import { AuthShell } from './AuthShell';

export function AcceptInvitePage() {
  useDocumentTitle('Accept invitation');
  const [params] = useSearchParams();
  // The token is in the URL fragment (#token=…, never sent to servers or logs); `?token=` links issued
  // before that change still work. Captured once, then removed from the address bar and history.
  const [token] = useState(
    () => new URLSearchParams(window.location.hash.slice(1)).get('token') ?? params.get('token') ?? '',
  );
  useEffect(() => {
    if (token) window.history.replaceState(null, '', window.location.pathname);
  }, [token]);
  const { refresh } = useSession();
  const nav = useNavigate();
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (password.length < 12) errs.password = 'Use at least 12 characters.';
    if (confirm !== password) errs.confirm = 'Passwords do not match.';
    setErrors(errs);
    setError(null);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      const r = await http.post<{ ssoRequired?: boolean; organization?: string }>('/api/auth/accept-invite', {
        token,
        password,
        displayName: displayName.trim() || undefined,
      });
      // SSO-only organization: the account is ready, sign in through the identity provider.
      if (r.ssoRequired) {
        // With the organization, or the page couldn't show the button it speaks of.
        void nav(`/login?activated=1${r.organization ? `&org=${encodeURIComponent(r.organization)}` : ''}`, {
          replace: true,
        });
        return;
      }
      await refresh();
      // Finish securing the account while the invitation still vouches for this session (30 minutes).
      void nav('/portal/security?welcome=1', { replace: true });
    } catch (err) {
      setError(err);
      if (isApiError(err)) setErrors(err.fields);
    } finally {
      setBusy(false);
    }
  };

  if (!token) {
    return (
      <AuthShell>
        <Card className="p-6 sm:p-8">
          <h1 className="text-xl font-semibold">Invitation link incomplete</h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            The link you followed is missing its token. Open the full link from your invitation, or ask your
            administrator for a new one.
          </p>
          <ButtonLink to="/login" variant="secondary" className="mt-6">
            Go to sign in
          </ButtonLink>
        </Card>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <Card className="p-6 sm:p-8">
        <h1 className="text-xl font-semibold tracking-tight">Welcome! Set up your account</h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Choose a strong password. You'll use it to sign in to your organization's private apps.
        </p>
        {error ? <ErrorBanner error={error} className="mt-4" /> : null}
        <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
          <Field
            label="Display name"
            hint="How your name appears to admins and in audit logs."
            error={errors.displayName}
          >
            <Input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              autoComplete="name"
              maxLength={120}
            />
          </Field>
          <Field
            label="Password"
            required
            hint="At least 12 characters. A passphrase of several words works well."
            error={errors.password}
          >
            <Input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
          <Field label="Confirm password" required error={errors.confirm}>
            <Input
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
          <Notice>Your password must not contain the name part of your email address.</Notice>
          <Button type="submit" size="lg" className="w-full" loading={busy}>
            Create account
          </Button>
        </form>
        <p className="mt-4 text-sm text-slate-600 dark:text-slate-400">
          Already set up your account?{' '}
          <Link className="link" to="/login">
            Sign in
          </Link>
        </p>
      </Card>
    </AuthShell>
  );
}
