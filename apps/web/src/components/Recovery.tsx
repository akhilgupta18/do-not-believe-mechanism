import { useEffect, useState } from 'react';
import { Clock, MailCheck, ShieldAlert, ShieldCheck, Smartphone } from 'lucide-react';
import { api, http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { useSession } from '../lib/session';
import { DemoCode, digits, type Purpose } from './IdentityCheck';
import { formatDateTime } from '../lib/format';
import { Button, Field, Input, useToast } from './ui';

/** What the help desk is about to do. Every purpose has its own words: this screen is there to stop fraud. */
const WANTS: Record<Request['purpose'], string> = {
  mfa_reset: 'reset your authenticator app',
  mfa_setup: 'give you a link to set up an authenticator app',
  password_reset: 'give you a link to choose a new password',
  self_recovery: 'recover your sign-in',
};
interface Request {
  id: string;
  purpose: Purpose | 'self_recovery';
  requestedBy: { name: string | null } | null;
  selfService: boolean;
  canDecide: boolean;
  createdAt: string;
}

/**
 * Portal: "did you ask for this?". A help-desk reset with device approval, or a self-service recovery started
 * elsewhere, waits here for the person to confirm from a browser where they are still signed in with MFA.
 */
export function IdentityRequests() {
  const toast = useToast();
  const q = useApiQuery<{ items: Request[] }>('/api/portal/identity-checks', undefined, { pollMs: 10000 });
  const [done, setDone] = useState<Record<string, 'yes' | 'no'>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const decide = async (id: string, approve: boolean) => {
    setBusy(id);
    try {
      await http.post(`/api/portal/identity-checks/${id}/decision`, { approve });
      setDone((d) => ({ ...d, [id]: approve ? 'yes' : 'no' }));
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const items = q.data?.items ?? [];
  const answered = Object.entries(done);
  if (!items.length && !answered.length) return null;
  return (
    <div className="mb-6 space-y-3" aria-live="polite">
      {items.map((r) => (
        <section
          key={r.id}
          className="rounded-xl border-2 border-amber-400 bg-amber-50 p-4 dark:border-amber-700 dark:bg-amber-950/40"
          aria-label="Confirm it was you"
        >
          <h2 className="flex items-center gap-2 font-semibold text-amber-950 dark:text-amber-100">
            <ShieldAlert className="h-5 w-5" aria-hidden />
            Did you ask for this?
          </h2>
          <p className="mt-1 text-sm text-amber-950 dark:text-amber-100">
            {r.selfService
              ? 'Someone is recovering your sign-in on another browser, with your password and a code sent to your email. If it is you, confirm it here.'
              : `${r.requestedBy?.name ?? 'Your IT help desk'} wants to ${WANTS[r.purpose]}. Confirm only if you are talking to them right now.`}
          </p>
          {r.canDecide ? (
            <div className="mt-3 flex flex-wrap gap-2">
              <Button disabled={!!busy} onClick={() => decide(r.id, true)}>
                Yes, it's me
              </Button>
              <Button variant="danger" disabled={!!busy} onClick={() => decide(r.id, false)}>
                No, it wasn't me
              </Button>
            </div>
          ) : (
            <p className="mt-2 text-sm text-amber-900 dark:text-amber-200">
              Confirm from a browser where you signed in with your authenticator app or passkey.
            </p>
          )}
        </section>
      ))}
      {answered.map(([id, a]) => (
        <p
          key={id}
          className={`rounded-lg p-3 text-sm ${a === 'yes' ? 'bg-emerald-50 text-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200' : 'bg-rose-50 text-rose-900 dark:bg-rose-950/40 dark:text-rose-200'}`}
        >
          {a === 'yes'
            ? 'Confirmed. The reset can go ahead.'
            : 'Refused. Nothing was reset, and your IT team has been alerted. If someone else knows your password, change it now.'}
        </p>
      ))}
    </div>
  );
}

/** Portal: after a reset, sensitive apps wait. Say so, and until when. */
export function RecoveryNotice({ until }: { until?: string | null }) {
  if (!until || new Date(until) <= new Date()) return null;
  return (
    <p
      className="mb-6 flex items-start gap-2 rounded-lg bg-sky-50 p-3 text-sm text-sky-950 dark:bg-sky-950/40 dark:text-sky-100"
      role="status"
    >
      <Clock className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <span>
        Your sign-in was reset recently. To protect you in case someone else asked for it, apps marked high or critical
        stay closed until {formatDateTime(until)}. Your IT team can end this early.
      </span>
    </p>
  );
}

interface Status {
  active: boolean;
  emailOk?: boolean;
  needsDevice?: boolean;
  deviceOk?: boolean;
  ready?: boolean;
  expiresAt?: string;
}

/**
 * Self-service recovery of a lost authenticator app or passkey: an emailed code, plus approval on another browser
 * where the person is still signed in (if any). Afterwards this browser sets up a new authenticator app.
 */
export function RecoveryFlow({
  onDone,
  onCancel,
  onSignIn,
  email,
}: {
  onDone: (next: string) => void;
  onCancel?: () => void;
  /** This sign-in is over: back to the sign-in page (default: re-read the session, which leads there). */ onSignIn?: () => void;
  /** For the demo code helper. */ email?: string;
}) {
  const { session, refresh } = useSession();
  const demo = !!session?.demoMode;
  const [st, setSt] = useState<Status | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** Why it stopped: 'signed_out' (refusing on the other device ends this sign-in) or 'expired'. */
  const [ended, setEnded] = useState<null | 'signed_out' | 'expired' | 'too_late'>(null);
  const waiting = !ended && !!st?.active && !!st.emailOk && !st.ready;
  // Asked directly, not through useApiQuery: that keeps the last good answer when a later poll fails, which here is the answer.
  useEffect(() => {
    if (!waiting) return;
    let stopped = false;
    const ask = async () => {
      try {
        const s = await api<Status>('/api/auth/recovery', { background: true });
        if (stopped) return;
        if (s.active) setSt(s);
        else setEnded('expired');
      } catch (e) {
        if (!stopped && isApiError(e) && e.status === 401) setEnded('signed_out'); /* anything else: ask again */
      }
    };
    void ask();
    const t = setInterval(() => void ask(), 3000);
    return () => {
      stopped = true;
      clearInterval(t);
    };
  }, [waiting]);
  const restart = () => {
    setSt(null);
    setEnded(null);
    setCode('');
    setError(null);
  };

  const act = async (fn: () => Promise<Status | void>) => {
    setBusy(true);
    setError(null);
    try {
      const r = await fn();
      if (r) setSt(r);
    } catch (e) {
      if (isApiError(e) && e.status === 401) setEnded(st?.active ? 'signed_out' : 'too_late');
      else setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const finish = () =>
    act(async () => {
      const r = await http.post<{ next: string }>('/api/auth/recovery/complete');
      onDone(r.next);
    });

  return (
    <div className="space-y-4" aria-live="polite">
      {!ended && !st?.active && (
        <>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Lost your phone or security key? We'll email a code to your work address. If you are still signed in on
            another device, we'll also ask you to confirm there. Afterwards you set up a new authenticator app, and for
            a while apps marked high or critical stay closed.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button
              onClick={() => act(() => http.post<Status>('/api/auth/recovery/start'))}
              loading={busy}
              icon={<MailCheck className="h-4 w-4" aria-hidden />}
            >
              Email me a code
            </Button>
            {onCancel && (
              <Button variant="ghost" onClick={onCancel}>
                Back
              </Button>
            )}
          </div>
        </>
      )}
      {!ended && st?.active && !st.emailOk && (
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            void act(() => http.post<Status>('/api/auth/recovery/code', { code }));
          }}
          className="space-y-3"
        >
          <Field label="Code from the email" hint="Check your work email for a 6-digit code. It works for 15 minutes.">
            <Input
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(digits(e.target.value))}
              autoFocus
            />
          </Field>
          {demo && email && <DemoCode email={email} onCode={setCode} />}
          <Button type="submit" loading={busy} disabled={code.length !== 6}>
            Continue
          </Button>
        </form>
      )}
      {ended === 'too_late' && (
        <div
          className="space-y-3 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200"
          role="alert"
        >
          <p>
            This took too long, so your sign-in ended. Nothing was changed. Sign in again with your password, then
            choose "Lost your authenticator app?" again.
          </p>
          <Button size="sm" variant="secondary" onClick={() => (onSignIn ? onSignIn() : void refresh())}>
            Back to sign-in
          </Button>
        </div>
      )}
      {ended === 'signed_out' && (
        <div
          className="space-y-3 rounded-lg bg-rose-50 p-3 text-sm text-rose-900 dark:bg-rose-950/40 dark:text-rose-200"
          role="alert"
        >
          <p>
            This sign-in has ended, most likely because the recovery was refused on your other device. Nothing was
            reset. If you did not refuse it yourself, tell your IT team.
          </p>
          <Button size="sm" variant="secondary" onClick={() => (onSignIn ? onSignIn() : void refresh())}>
            Back to sign-in
          </Button>
        </div>
      )}
      {ended === 'expired' && (
        <div
          className="space-y-3 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200"
          role="alert"
        >
          <p>The recovery expired before it was confirmed on your other device. Nothing was reset.</p>
          <Button size="sm" variant="secondary" onClick={restart}>
            Start again
          </Button>
        </div>
      )}
      {waiting && (
        <>
          <p className="flex items-start gap-2 text-sm">
            <Smartphone className="mt-0.5 h-4 w-4 shrink-0 text-indigo-600" aria-hidden />
            You are still signed in on another device. Open the portal there and confirm that it's you. This page
            continues by itself.
          </p>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Is that the device you lost? Then contact your IT team: they can check that it's you and reset your sign-in.
          </p>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              restart();
              onCancel?.();
            }}
          >
            Back
          </Button>
        </>
      )}
      {!ended && st?.ready && (
        <div className="space-y-3">
          <p className="flex items-center gap-2 text-sm text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="h-4 w-4" aria-hidden />
            Verified. Finishing removes your lost authenticator app and passkeys and signs you out everywhere else.
          </p>
          <Button onClick={finish} loading={busy}>
            Finish and set up a new authenticator
          </Button>
        </div>
      )}
      {error && (
        <p className="text-sm text-rose-700 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
      {error && !ended && st?.active && (
        <Button size="sm" variant="ghost" onClick={restart}>
          Start again with a new code
        </Button>
      )}
    </div>
  );
}
