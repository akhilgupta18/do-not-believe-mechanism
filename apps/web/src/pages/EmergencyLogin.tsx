import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useDocumentTitle } from '../lib/hooks';
import { useSession } from '../lib/session';
import { Button, Card, Field, Input } from '../components/ui';
import { ErrorBanner, Notice } from '../components/common';
import { AuthShell } from './AuthShell';

/** Break-glass sign-in with a sealed emergency account (for when single sign-on is down). Every use alerts. */
export function EmergencyLoginPage() {
  useDocumentTitle('Emergency sign-in');
  const [params] = useSearchParams();
  const { session } = useSession();
  const [typedOrg, setOrg] = useState<string | null>(params.get('org'));
  const org = typedOrg ?? session?.tenant?.slug ?? ''; // the session may load after the page
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await http.post('/api/auth/emergency', {
        organization: org.trim().toLowerCase(),
        account: account.trim().toLowerCase(),
        password: password.trim(),
        code,
      });
      window.location.assign('/admin'); // full reload: the console picks up the emergency session
    } catch (err) {
      setError(err);
      setCode('');
      if (isApiError(err) && err.code === 'RATE_LIMITED') setPassword('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell footer={<>Every emergency sign-in is recorded and alerts every administrator.</>}>
      <Card className="p-6 sm:p-8">
        <div className="flex items-start gap-3">
          <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-rose-600 dark:text-rose-400" aria-hidden />
          <div>
            <h1 className="text-xl font-semibold tracking-tight">Emergency sign-in</h1>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              For when single sign-on is down. Use the credentials from a sealed emergency envelope.
            </p>
          </div>
        </div>
        <Notice tone="warning" className="mt-5" title="This raises an alert">
          Every administrator is notified, the sign-in is recorded in the audit log, and the session ends after 60
          minutes. Afterwards, an administrator must reseal the account with new credentials.
        </Notice>
        {error ? <ErrorBanner error={error} className="mt-4" /> : null}
        {/* autoComplete off: a sealed password must never end up in a browser's password manager. */}
        <form onSubmit={submit} className="mt-6 space-y-4" noValidate autoComplete="off">
          <Field label="Organization" required hint="The short name in your sign-in link, e.g. acme.">
            <Input
              value={org}
              onChange={(e) => setOrg(e.target.value)}
              autoComplete="organization"
              maxLength={40}
              required
            />
          </Field>
          <Field label="Emergency account" required hint="Starts with bg-">
            <Input
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              placeholder="bg-xxxxxxxx"
              maxLength={20}
              className="font-mono"
              required
            />
          </Field>
          <Field label="Emergency password" required>
            <Input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              maxLength={64}
              className="font-mono"
              required
            />
          </Field>
          <Field label="Authentication code" required hint="From the authenticator set up for this emergency account.">
            <Input
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="\d{6}"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              className="text-center font-mono text-lg tracking-[0.5em]"
              placeholder="000000"
            />
          </Field>
          <Button
            type="submit"
            variant="danger"
            className="w-full"
            size="lg"
            loading={busy}
            disabled={!org.trim() || !account.trim() || !password || code.length !== 6}
          >
            Sign in with emergency access
          </Button>
        </form>
        <p className="mt-6 text-center text-sm">
          <Link className="link" to={`/login${org ? `?org=${encodeURIComponent(org)}` : ''}`}>
            Back to normal sign-in
          </Link>
        </p>
      </Card>
    </AuthShell>
  );
}
