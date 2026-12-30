import { useEffect, useState, type FormEvent } from 'react';
import { http, isApiError } from '../lib/api';
import { useDocumentTitle } from '../lib/hooks';
import { Button, ButtonLink, Card, Field, Input } from '../components/ui';
import { ErrorBanner, Notice } from '../components/common';
import { AuthShell } from './AuthShell';

/** The help desk's one-time link (#token=…): choose a new password, then sign in. */
export function ResetPasswordPage() {
  useDocumentTitle('Choose a new password');
  // In the fragment, so it never reaches a server or a log; taken once and removed from the address bar.
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') ?? '');
  useEffect(() => {
    if (token) window.history.replaceState(null, '', window.location.pathname);
  }, [token]);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (password.length < 12) errs.password = 'Use at least 12 characters.';
    else if (confirm !== password) errs.confirm = 'Passwords do not match.';
    setErrors(errs);
    setError(null);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      await http.post('/api/auth/password-reset', { token, password });
      setDone(true);
    } catch (err) {
      setError(err);
      if (isApiError(err)) setErrors(err.fields);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell>
      <Card className="p-6 sm:p-8">
        {!token ? (
          <>
            <h1 className="text-xl font-semibold">Link incomplete</h1>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              The link you followed is missing its token. Open the full link, or ask your help desk for a new one.
            </p>
            <ButtonLink to="/login" variant="secondary" className="mt-6">
              Go to sign in
            </ButtonLink>
          </>
        ) : done ? (
          <>
            <h1 className="text-xl font-semibold">Your password was changed</h1>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              You were signed out everywhere. Sign in with the new password. For a while, apps that need the strongest
              protection stay closed to you, as after any reset.
            </p>
            <ButtonLink to="/login" className="mt-6">
              Sign in
            </ButtonLink>
          </>
        ) : (
          <>
            <h1 className="text-xl font-semibold tracking-tight">Choose a new password</h1>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Your help desk sent you this link. It works once.
            </p>
            {error ? <ErrorBanner error={error} className="mt-4" /> : null}
            <form onSubmit={submit} className="mt-6 space-y-4" noValidate>
              <Field
                label="New password"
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
                Save the new password
              </Button>
            </form>
          </>
        )}
      </Card>
    </AuthShell>
  );
}
