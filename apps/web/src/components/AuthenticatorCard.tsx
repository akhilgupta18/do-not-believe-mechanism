import { useEffect, useMemo, useState, type FormEvent } from 'react';
import qrcode from 'qrcode-generator';
import { Smartphone, ShieldCheck, Trash2 } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useApiQuery, type QueryState } from '../lib/hooks';
import { clearMfaSetupToken, EVENT as MFA_SETUP_EVENT, readMfaSetupToken } from '../lib/mfaSetup';
import { Badge, Button, Card, CardBody, CardHeader, ConfirmDialog, Field, Input, Skeleton, useToast } from './ui';
import { ErrorBanner, Notice } from './common';

interface Status {
  enrolled: boolean;
  available: boolean;
  needsSetupLink?: boolean;
  reason?: string;
}
interface Setup {
  secret: string;
  otpauthUri: string;
  issuer: string;
  account: string;
  expiresInSeconds: number;
}

/** QR code rendered as SVG rects (no inline HTML, CSP-safe). */
export function QrCode({ value, size = 184 }: { value: string; size?: number }) {
  const cells = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(value);
    qr.make();
    const n = qr.getModuleCount();
    const dark: Array<[number, number]> = [];
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) dark.push([c, r]);
    return { n, dark };
  }, [value]);
  const q = 4; // quiet zone
  return (
    <svg
      role="img"
      aria-label="QR code for your authenticator app"
      width={size}
      height={size}
      viewBox={`0 0 ${cells.n + 2 * q} ${cells.n + 2 * q}`}
      shapeRendering="crispEdges"
      className="rounded-lg"
    >
      <rect width="100%" height="100%" fill="#fff" />
      {cells.dark.map(([x, y]) => (
        <rect key={`${x}-${y}`} x={x + q} y={y + q} width="1" height="1" fill="#000" />
      ))}
    </svg>
  );
}

/** Portal → Security: self-service authenticator-app (TOTP) MFA for local accounts. */
export function AuthenticatorCard({
  onReauth,
  status,
}: {
  onReauth: () => void;
  /** Asked by the page already: one answer for both. */ status?: QueryState<Status>;
}) {
  const toast = useToast();
  const own = useApiQuery<Status>(status ? null : '/api/auth/mfa/status');
  const q = status ?? own;
  const [setup, setSetup] = useState<Setup | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [setupToken, setSetupToken] = useState<string | null>(() => readMfaSetupToken());
  useEffect(() => {
    const on = () => setSetupToken(readMfaSetupToken());
    window.addEventListener(MFA_SETUP_EVENT, on);
    return () => window.removeEventListener(MFA_SETUP_EVENT, on);
  }, []);

  const start = async () => {
    setBusy(true);
    setError(undefined);
    setCode('');
    try {
      const usingLink = !!setupToken && !!q.data?.needsSetupLink;
      setSetup(await http.post<Setup>('/api/auth/mfa/enroll', usingLink ? { setupToken } : {}));
      if (usingLink) {
        clearMfaSetupToken();
        setSetupToken(null);
      } // single use: the server consumed it
    } catch (e) {
      if (isApiError(e) && e.code === 'REAUTH_REQUIRED') onReauth();
      else {
        // Only a refusal of the link itself means it is spent; a network error, rate limit or server
        // error leaves it valid for another try.
        const linkRefused =
          isApiError(e) &&
          e.code === 'FORBIDDEN' &&
          (e.details as { reason?: string } | undefined)?.reason === 'MFA_SETUP_LINK_REQUIRED';
        if (setupToken && linkRefused) {
          clearMfaSetupToken();
          setSetupToken(null);
        }
        toast.error(e, 'Could not start setup');
        await q.reload();
      }
    } finally {
      setBusy(false);
    }
  };
  const confirm = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const r = await http.post<{ otherSessionsSignedOut: number }>('/api/auth/mfa/enroll/verify', {
        code: code.trim(),
      });
      toast.success(
        'Authenticator app is set up',
        r.otherSessionsSignedOut
          ? `For safety, you were signed out on ${r.otherSessionsSignedOut} other session(s).`
          : "From your next sign-in, you'll be asked for a code.",
      );
      setSetup(null);
      setCode('');
      await q.reload();
    } catch (e) {
      const msg = isApiError(e) ? e.message : 'Something went wrong';
      setError(msg);
      if (/again/i.test(msg) && /start/i.test(msg)) {
        setSetup(null);
        toast.error(e, 'Authenticator app not set up');
      } // the form with the message goes away
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Authenticator app"
        description="Codes from an app such as Google Authenticator, Microsoft Authenticator, 1Password or Authy."
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-16" />
        ) : !q.data.available ? (
          <Notice tone="info" title="Managed by your organization">
            {q.data.reason}
          </Notice>
        ) : setup ? (
          <div className="flex flex-wrap gap-6">
            <QrCode value={setup.otpauthUri} />
            <form onSubmit={confirm} className="min-w-[16rem] flex-1 space-y-3">
              <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
                <li>Open your authenticator app and scan the QR code.</li>
                <li>
                  Can't scan? Enter this key:{' '}
                  <code
                    data-testid="totp-secret"
                    className="break-all rounded-sm bg-slate-100 px-1 font-mono text-xs dark:bg-slate-800"
                  >
                    {setup.secret.replace(/(.{4})/g, '$1 ').trim()}
                  </code>
                </li>
                <li>Type the 6-digit code it shows (within 10 minutes).</li>
              </ol>
              <Field label="Code from the app" error={error}>
                <Input
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="123456"
                  invalid={!!error}
                />
              </Field>
              <div className="flex gap-2">
                <Button type="submit" loading={busy} disabled={code.length !== 6}>
                  Confirm
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    setSetup(null);
                    setError(undefined);
                  }}
                >
                  Cancel
                </Button>
              </div>
            </form>
          </div>
        ) : q.data.enrolled ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300">
              <ShieldCheck className="h-4 w-4 text-emerald-600" aria-hidden /> Set up <Badge tone="success">On</Badge>
            </p>
            <div className="flex gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={start}
                loading={busy}
                icon={<Smartphone className="h-4 w-4" aria-hidden />}
              >
                Replace
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setRemoving(true)}
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
              >
                Remove
              </Button>
            </div>
          </div>
        ) : q.data.needsSetupLink && !setupToken ? (
          <Notice tone="info" title="Ask IT for a setup link">
            To set up your first authenticator app, open the one-time setup link from your IT team. It proves it's
            really you, not just someone who knows your password.
          </Notice>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {setupToken && q.data.needsSetupLink ? 'Your setup link is ready. ' : ''}Not set up. Add a second step to
              your sign-in.
            </p>
            <Button onClick={start} loading={busy} icon={<Smartphone className="h-4 w-4" aria-hidden />}>
              Set up authenticator app
            </Button>
          </div>
        )}
      </CardBody>
      <ConfirmDialog
        open={removing}
        onClose={() => setRemoving(false)}
        title="Remove your authenticator app?"
        confirmLabel="Remove"
        description="You'll sign in with your password only (or a passkey). Apps that require MFA will ask for a passkey."
        onConfirm={async () => {
          try {
            await http.del('/api/auth/mfa');
            toast.success('Authenticator app removed');
            await q.reload();
          } catch (e) {
            if (isApiError(e) && e.code === 'REAUTH_REQUIRED') {
              setRemoving(false);
              onReauth();
              return;
            }
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
