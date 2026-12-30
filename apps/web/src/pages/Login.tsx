import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ChevronDown, KeyRound, LogIn, Sparkles, Fingerprint } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { destination, peekFresh, peekNext, rememberNext, useSession } from '../lib/session';
import { passkeyErrorMessage, passkeysSupported, signInWithPasskey } from '../lib/passkeys';
import { useApiQuery, useDocumentTitle } from '../lib/hooks';
import type { Providers, SessionInfo } from '../lib/types';
import { Button, Card, Field, Input, cx } from '../components/ui';
import { ErrorBanner, Notice } from '../components/common';
import { AuthShell } from './AuthShell';
import { RecoveryFlow } from '../components/Recovery';

export const DEMO_PASSWORD = 'demo-only-Passw0rd!';

const SSO_ERRORS: Record<string, string> = {
  idp_unreachable:
    "Your organization's identity provider is not responding. Try again in a few minutes. If it stays down, administrators can use the emergency sign-in below.",
  sso_expired: 'Your sign-in took too long or was interrupted. Please try again.',
  account_disabled: 'Your account is disabled. Contact your IT administrator.',
  admin_link_refused:
    'Administrator accounts are not linked to single sign-on automatically. Sign in another way (for example with your password), then link your account under Security.',
  identity_conflict: 'This email is already linked to a different sign-in identity. Contact your administrator.',
  unverified_email:
    'Your identity provider did not confirm your email address, so we could not sign you in. Contact your administrator.',
  provider_disabled: 'This sign-in option is not enabled.',
  assertion_invalid: "Your identity provider's response could not be verified. Contact your administrator.",
  temporary_name:
    'Your identity provider sends a new name for you at every sign-in. Ask your administrator to switch it to a persistent one.',
  missing_email: 'Your identity provider did not send a usable email address. Contact your administrator.',
  quota_exceeded:
    'Your organization has reached its user limit, so your account could not be created. Contact your administrator.',
  account_removed: 'Your account was removed by an administrator. Ask them to add you again.',
  domain_not_allowed:
    "Accounts for your email domain can't be created through this sign-in. Ask your administrator to add you, or to allow your domain.",
  sso_failed: 'Single sign-on failed. Please try again or contact your administrator.',
};
export const ssoErrorMessage = (code: string | null): string | null =>
  code ? (SSO_ERRORS[code] ?? SSO_ERRORS.sso_failed!) : null;
export const DEMO_ACCOUNTS = [
  { email: 'admin@demo.dnb.local', name: 'Ada Admin', role: 'Super admin', note: 'Full control · MFA' },
  { email: 'alice@demo.dnb.local', name: 'Alice Engineer', role: 'Engineer', note: 'Managed, healthy MacBook · MFA' },
  { email: 'bob@demo.dnb.local', name: 'Bob Finance', role: 'Finance', note: 'Disk encryption off · password only' },
  {
    email: 'carol@demo.dnb.local',
    name: 'Carol Owner',
    role: 'Application owner',
    note: 'Owns GitLab, Wiki, Grafana… · MFA',
  },
  { email: 'dave@demo.dnb.local', name: 'Dave Auditor', role: 'Auditor', note: 'Read-only console · MFA' },
  {
    email: 'erin@demo.dnb.local',
    name: 'Erin Contractor',
    role: 'Contractor',
    note: 'Unmanaged personal laptop · MFA',
  },
];

export function LoginPage() {
  useDocumentTitle('Sign in');
  const { session, loading, refresh, logout, clearExit } = useSession();
  useEffect(clearExit, [clearExit]);
  const [params] = useSearchParams();
  const nav = useNavigate();
  // A failed single sign-on comes back without it: this tab still knows.
  const next = params.get('next') ?? (params.get('error') ? peekNext() : null);
  // A sensitive change needs a recent sign-in: then the identity provider must ask again, not answer from its own session.
  const fresh = params.get('fresh') === '1' || (!!params.get('error') && peekFresh());
  // Sign-in links are the API's own paths; anything else (another site, javascript:) is never put in a link.
  const startUrl = (u: string) =>
    !/^\/(?![/\\])/.test(u) ? '#' : fresh ? `${u}${u.includes('?') ? '&' : '?'}fresh=1` : u;
  // Only known codes are shown (never free text from the URL: no content injection via crafted links).
  const queryError = ssoErrorMessage(params.get('error'));
  // Multi-tenant: the organization comes from a sign-in link (?org=acme), is derived from the email's
  // verified domain by the server, or is typed by the user when the server asks for it.
  const [org, setOrg] = useState(params.get('org') ?? '');
  const [orgCommitted, setOrgCommitted] = useState(params.get('org') ?? '');
  const [askOrg, setAskOrg] = useState(false);
  // Without an org link, the email's verified domain finds the organization (checked when the email
  // field loses focus), so people only need their work email.
  const [emailCommitted, setEmailCommitted] = useState('');
  const providers = useApiQuery<Providers>('/api/auth/providers', {
    org: orgCommitted || undefined,
    email: orgCommitted ? undefined : emailCommitted.includes('@') ? emailCommitted : undefined,
  });

  const [step, setStep] = useState<'password' | 'mfa'>('password');
  const [recovering, setRecovering] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [demoOpen, setDemoOpen] = useState(true);
  const [demoNote, setDemoNote] = useState<string | null>(null);
  const codeRef = useRef<HTMLInputElement>(null);

  const go = (s: SessionInfo | null) => {
    const d = destination(s, next);
    if (d.spa) void nav(d.href, { replace: true });
    else window.location.assign(d.href);
  };

  // Already signed in → skip the form; MFA pending (e.g. after reload) → show the code step.
  useEffect(() => {
    if (loading || !session) return;
    if (session.user && !session.mfaPending && step === 'password' && !busy) go(session);
    else if (session.mfaPending && step === 'password') {
      setEmail((e) => e || session.user?.email || '');
      setStep('mfa');
    }

    // React to the session arriving or changing (and a new next=), not to every keystroke in the form
  }, [loading, session, next]);

  useEffect(() => {
    if (step === 'mfa') codeRef.current?.focus();
  }, [step]);

  const onPassword = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!email || !password) {
      setError(new Error('Enter your email and password.'));
      return;
    }
    setBusy(true);
    try {
      const r = await http.post<{ mfaRequired: boolean }>('/api/auth/login', {
        email: email.trim(),
        password,
        ...(org.trim() ? { organization: org.trim().toLowerCase() } : {}),
      });
      const s = await refresh();
      if (r.mfaRequired) {
        setStep('mfa');
        setPassword('');
      } else go(s);
    } catch (err) {
      if (isApiError(err) && err.code === 'ORGANIZATION_REQUIRED') {
        setAskOrg(true);
        setOrgCommitted(org.trim().toLowerCase());
      }
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const onPasskey = async () => {
    setError(null);
    setBusy(true);
    try {
      await signInWithPasskey();
      go(await refresh());
    } catch (err) {
      const m = passkeyErrorMessage(err);
      setError(m ? new Error(m) : err);
    } finally {
      setBusy(false);
    }
  };

  const onMfa = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!/^\d{6}$/.test(code)) {
      setError(new Error('Enter the 6-digit code from your authenticator app.'));
      return;
    }
    setBusy(true);
    try {
      await http.post('/api/auth/mfa', { code });
      const s = await refresh();
      go(s);
    } catch (err) {
      // Finished in another tab: signed in, not expired.
      if (isApiError(err) && err.code === 'UNAUTHENTICATED') {
        const s = await refresh();
        if (s?.user && !s.mfaPending) {
          go(s);
          return;
        }
      }
      setError(err);
      if (isApiError(err) && err.code === 'UNAUTHENTICATED') {
        setStep('password');
        setCode('');
      }
    } finally {
      setBusy(false);
    }
  };

  const fetchDemoCode = async () => {
    setError(null);
    try {
      const target = email || session?.user?.email || '';
      const r = await http.get<{ code: string; note: string }>('/api/dev/mfa-code', { email: target });
      setCode(r.code);
      setDemoNote(r.note);
    } catch (err) {
      setError(err);
    }
  };

  const restart = async () => {
    setStep('password');
    setCode('');
    setError(null);
    // The form is already back: say so if the half-finished sign-in could not be ended on the server.
    if (session?.mfaPending) await logout().catch(setError);
  };

  const fill = (a: (typeof DEMO_ACCOUNTS)[number]) => {
    setEmail(a.email);
    setPassword(DEMO_PASSWORD);
    setError(null);
  };
  const needOrg = askOrg || !!providers.data?.organizationRequired;
  const orgName = providers.data?.organization?.name ?? session?.tenant?.name;
  // "Organization required" means "not known yet", not "password sign-in is off": keep the form usable.
  const idps = providers.data?.providers ?? [];
  const local = providers.data?.organizationRequired ? true : (providers.data?.local ?? true);
  const demo = !!session?.demoMode;

  const fieldErr = useMemo(() => (isApiError(error) ? error.fields : {}), [error]);

  return (
    <AuthShell
      footer={<>Protected by do-not-believe: every request is verified against identity, device and context.</>}
    >
      <Card className="p-6 sm:p-8">
        {step === 'password' ? (
          <>
            <h1 className="text-xl font-semibold tracking-tight">Sign in to {orgName ?? 'your organization'}</h1>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Access your private applications securely.
            </p>
            {queryError && (
              <Notice tone="danger" className="mt-4" title="Sign-in failed">
                {queryError}
              </Notice>
            )}
            {params.get('activated') === '1' && (
              <Notice tone="success" className="mt-4" title="Your account is ready">
                Sign in with your organization's single sign-on.
              </Notice>
            )}
            {error ? <ErrorBanner error={error} className="mt-4" /> : null}
            {providers.data?.suspended && (
              <Notice tone="danger" className="mt-4" title="Access suspended">
                Your organization's access to this service is suspended. Contact your IT team.
              </Notice>
            )}
            {providers.data?.organizationNotFound && (
              <Notice tone="warning" className="mt-4" title="Organization not found">
                Check the sign-in link from your IT team.
              </Notice>
            )}
            {providers.error ? (
              // Never fall back silently to "password only": an SSO-only organization would see a form that can't work.
              <Notice tone="warning" className="mt-4" title="Sign-in options could not be loaded">
                Single sign-on buttons may be missing.{' '}
                <button type="button" className="link" onClick={() => void providers.reload()}>
                  Try again
                </button>
              </Notice>
            ) : null}

            {idps.length > 0 && (
              <div className="mt-6 space-y-2">
                {idps.map((p) => (
                  <a
                    key={p.id}
                    href={startUrl(p.startUrl)}
                    onClick={() => rememberNext(next, fresh)}
                    className="flex h-10 w-full items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white text-sm font-medium shadow-xs hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"
                  >
                    <KeyRound className="h-4 w-4" aria-hidden /> Continue with {p.name}
                  </a>
                ))}
                {local && (
                  <div className="relative py-2 text-center text-xs text-slate-500 dark:text-slate-400">
                    <span className="relative z-10 bg-white px-2 dark:bg-slate-900">or use your password</span>
                    <span className="absolute inset-x-0 top-1/2 h-px bg-slate-200 dark:bg-slate-800" aria-hidden />
                  </div>
                )}
              </div>
            )}

            {local ? (
              <form onSubmit={onPassword} className={cx('space-y-4', idps.length ? 'mt-2' : 'mt-6')} noValidate>
                {needOrg && (
                  <Field
                    label="Organization"
                    error={fieldErr.organization}
                    hint="The short name from your sign-in link, e.g. acme"
                  >
                    <Input
                      value={org}
                      onChange={(e) => setOrg(e.target.value)}
                      onBlur={() => setOrgCommitted(org.trim().toLowerCase())}
                      autoComplete="organization"
                      placeholder="acme"
                    />
                  </Field>
                )}
                <Field label="Work email" error={fieldErr.email}>
                  <Input
                    type="email"
                    autoComplete="username"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    onBlur={() => setEmailCommitted(email.trim().toLowerCase())}
                    placeholder="you@example.com"
                  />
                </Field>
                <Field label="Password" error={fieldErr.password}>
                  <Input
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Field>
                <Button
                  type="submit"
                  className="w-full"
                  size="lg"
                  loading={busy}
                  icon={<LogIn className="h-4 w-4" aria-hidden />}
                >
                  Sign in
                </Button>
                {passkeysSupported() && (
                  <Button
                    variant="secondary"
                    className="w-full"
                    size="lg"
                    onClick={onPasskey}
                    disabled={busy}
                    icon={<Fingerprint className="h-4 w-4" aria-hidden />}
                  >
                    Sign in with a passkey
                  </Button>
                )}
              </form>
            ) : (
              <>
                {idps.length > 0 && (
                  <Notice className="mt-6" title="Password sign-in is disabled">
                    Use your organization's single sign-on above.
                  </Notice>
                )}
                {/* Guests aren't in the organization's provider: their passkey is their only way back in. */}
                {passkeysSupported() && (
                  <div className="mt-6">
                    <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">Invited as a guest?</p>
                    <Button
                      variant="secondary"
                      className="w-full"
                      size="lg"
                      onClick={onPasskey}
                      disabled={busy}
                      icon={<Fingerprint className="h-4 w-4" aria-hidden />}
                    >
                      Sign in with your passkey
                    </Button>
                  </div>
                )}
              </>
            )}
            {!local && emailCommitted && (
              <button
                type="button"
                className="link mt-4 text-sm"
                onClick={() => {
                  setEmail('');
                  setEmailCommitted('');
                  setOrg('');
                  setOrgCommitted('');
                }}
              >
                Not your organization? Use another email address ({emailCommitted})
              </button>
            )}

            {demo && local && (
              <div className="mt-6 rounded-xl border border-dashed border-amber-300 bg-amber-50/60 dark:border-amber-500/40 dark:bg-amber-500/5">
                <button
                  type="button"
                  onClick={() => setDemoOpen((o) => !o)}
                  aria-expanded={demoOpen}
                  aria-controls="demo-accounts"
                  className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left text-sm font-medium text-amber-900 dark:text-amber-200"
                >
                  <span className="inline-flex items-center gap-2">
                    <Sparkles className="h-4 w-4" aria-hidden /> Demo accounts
                  </span>
                  <ChevronDown className={cx('h-4 w-4 transition-transform', demoOpen && 'rotate-180')} aria-hidden />
                </button>
                {demoOpen && (
                  <div id="demo-accounts" className="space-y-1 px-2 pb-3">
                    <p className="px-2 pb-1 text-xs text-amber-900/80 dark:text-amber-200/80">
                      Local demo only. Password for all: <code className="font-mono">{DEMO_PASSWORD}</code>
                    </p>
                    {DEMO_ACCOUNTS.map((a) => (
                      <button
                        key={a.email}
                        type="button"
                        onClick={() => fill(a)}
                        aria-label={`Use demo account ${a.name} (${a.role})`}
                        className="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left hover:bg-amber-100/70 dark:hover:bg-amber-500/10"
                      >
                        <span className="min-w-0">
                          <span className="block truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                            {a.name} <span className="font-normal text-slate-500">· {a.role}</span>
                          </span>
                          <span className="block truncate text-xs text-slate-500 dark:text-slate-400">{a.note}</span>
                        </span>
                        <span className="shrink-0 text-xs font-medium text-indigo-700 dark:text-indigo-300">Fill</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        ) : (
          <>
            {recovering ? (
              <>
                <h1 className="text-xl font-semibold tracking-tight">Recover your sign-in</h1>
                <div className="mt-4">
                  <RecoveryFlow
                    email={email}
                    onCancel={() => setRecovering(false)}
                    onSignIn={() => {
                      setRecovering(false);
                      setStep('password');
                      setCode('');
                      setError(null);
                      void refresh();
                    }}
                    onDone={async (next) => {
                      await refresh();
                      void nav(next);
                    }}
                  />
                </div>
              </>
            ) : (
              <>
                <h1 className="text-xl font-semibold tracking-tight">Verify it's you</h1>
                <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                  Enter the 6-digit code from your authenticator app
                  {email ? (
                    <>
                      {' '}
                      for <span className="font-medium text-slate-700 dark:text-slate-300">{email}</span>
                    </>
                  ) : null}
                  .
                </p>
                {error ? <ErrorBanner error={error} className="mt-4" /> : null}
                <form onSubmit={onMfa} className="mt-6 space-y-4" noValidate>
                  <Field label="Authentication code" hint="Codes change every 30 seconds." error={fieldErr.code}>
                    <Input
                      ref={codeRef}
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
                  <Button type="submit" className="w-full" size="lg" loading={busy}>
                    Verify
                  </Button>
                  {demo && (
                    <div className="rounded-lg border border-dashed border-amber-300 p-3 dark:border-amber-500/40">
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={fetchDemoCode}
                        icon={<Sparkles className="h-4 w-4" aria-hidden />}
                      >
                        Fetch demo code
                      </Button>
                      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                        {demoNote ?? 'Demo mode only: reads the current code for a seeded demo user.'}
                      </p>
                    </div>
                  )}
                  <div className="flex flex-wrap justify-between gap-2">
                    <button type="button" onClick={restart} className="link text-sm">
                      Use a different account
                    </button>
                    <button type="button" onClick={() => setRecovering(true)} className="link text-sm">
                      Lost your authenticator app?
                    </button>
                  </div>
                </form>
              </>
            )}
          </>
        )}
      </Card>
      <p className="mt-4 text-center text-xs text-slate-500 dark:text-slate-400">
        Single sign-on down?{' '}
        <Link
          className="link"
          to={`/login/emergency${org || session?.tenant?.slug ? `?org=${encodeURIComponent(org || session?.tenant?.slug || '')}` : ''}`}
        >
          Emergency sign-in
        </Link>{' '}
        (alerts every administrator)
      </p>
    </AuthShell>
  );
}
