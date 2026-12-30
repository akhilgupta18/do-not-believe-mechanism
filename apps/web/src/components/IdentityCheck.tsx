import { useEffect, useState } from 'react';
import { MailCheck, ShieldCheck, Smartphone, Sparkles, UsersRound } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { useSession } from '../lib/session';
import { formatDateTime } from '../lib/format';
import { Badge, Button, Field, Input, Modal, Skeleton, Textarea, useToast } from './ui';
import { ErrorBanner } from './common';

type Method = 'device' | 'email' | 'second_admin';
export type Purpose = 'mfa_reset' | 'mfa_setup' | 'password_reset';
/** A 6-digit code as people paste it ("123 456", with a line break…). */
export const digits = (v: string) => v.replace(/\D/g, '').slice(0, 6);

interface Methods {
  device: { available: boolean; note: string };
  email: { available: boolean; note: string };
  second_admin: { available: boolean; note: string };
  recoveryUntil: string | null;
}
export interface Check {
  id: string;
  purpose?: Purpose;
  method: Method;
  status: 'pending' | 'verified' | 'denied' | 'used' | 'expired' | 'cancelled';
  attemptsLeft?: number;
  expiresAt: string;
  decidedBy: { name: string | null } | null;
}

const METHOD: Record<Method, { label: string; icon: typeof Smartphone }> = {
  device: { label: 'Approval on a device they still have', icon: Smartphone },
  email: { label: 'Code to their work email', icon: MailCheck },
  second_admin: { label: 'A second administrator confirms', icon: UsersRound },
};
const ACTION: Record<Purpose, string> = {
  mfa_reset: 'reset their authenticator app',
  mfa_setup: 'give them a setup link',
  password_reset: 'give them a link to choose a new password',
};

/**
 * Before a help-desk reset: prove the caller is really this person. The server refuses the reset without a
 * verified check (helpdesk social engineering, e.g. MGM Resorts 2023); this dialog walks the admin through one.
 */
export function IdentityCheckDialog({
  open,
  onClose,
  userId,
  userEmail,
  purpose,
  onVerified,
  resume,
}: {
  open: boolean;
  onClose: () => void;
  userId: string;
  userEmail: string;
  purpose: Purpose;
  onVerified: (checkId: string) => Promise<void>;
  /** Continue a check started earlier (closing the dialog keeps it). */
  resume?: Check | null;
}) {
  const toast = useToast();
  const demo = !!useSession().session?.demoMode;
  const methods = useApiQuery<Methods>(open ? `/api/users/${userId}/identity-check-methods` : null);
  const [method, setMethod] = useState<Method | null>(null);
  const [why, setWhy] = useState('');
  const [check, setCheck] = useState<Check | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const waiting = check?.status === 'pending' && check.method !== 'email';
  const poll = useApiQuery<Check>(waiting ? `/api/identity-checks/${check!.id}` : null, undefined, { pollMs: 3000 });

  useEffect(() => {
    if (!open) {
      setMethod(null);
      setWhy('');
      setCheck(null);
      setCode('');
      setError(null);
    } else if (resume) setCheck(resume);
  }, [open, resume]);
  useEffect(() => {
    if (poll.data && check && poll.data.status !== check.status) setCheck(poll.data);
  }, [poll.data, check]);
  const [failed, setFailed] = useState<string | null>(null);
  /** The confirmed check stays good if the reset itself fails (a fresh sign-in is needed, the network is gone): it can be tried again. */
  const goAhead = (id: string) => {
    setBusy(true);
    setFailed(null);
    onVerified(id)
      .then(onClose)
      .catch((e) => {
        setFailed((e as Error).message);
        toast.error(e);
      })
      .finally(() => setBusy(false));
  };
  useEffect(() => {
    if (check?.status !== 'verified') return;
    goAhead(check.id);
  }, [check?.status]);

  const start = async () => {
    if (!method) return;
    setBusy(true);
    setError(null);
    try {
      setCheck(
        await http.post<Check>(`/api/users/${userId}/identity-checks`, {
          purpose,
          method,
          ...(method === 'second_admin' ? { justification: why } : {}),
        }),
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const sendCode = async () => {
    setBusy(true);
    setError(null);
    try {
      setCheck(await http.post<Check>(`/api/identity-checks/${check!.id}/code`, { code }));
    } catch (e) {
      setError((e as Error).message);
      // Attempts left, or the check ended after too many wrong codes.
      setCheck(await http.get<Check>(`/api/identity-checks/${check!.id}`).catch(() => check));
    } finally {
      setBusy(false);
    }
  };
  // Closing keeps the check (a second administrator may confirm later); only this button ends it.
  const cancel = async () => {
    if (check?.status === 'pending' || check?.status === 'verified')
      await http.post(`/api/identity-checks/${check.id}/cancel`).catch(() => undefined);
    onClose();
  };

  const m = methods.data;
  const ended = check && ['denied', 'expired', 'cancelled'].includes(check.status);
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="md"
      title="First, check it's really them"
      description={`Before you ${ACTION[purpose]}, confirm that the caller is ${userEmail}. People who take over accounts often call the help desk pretending to be someone else.`}
      footer={
        <>
          <Button variant="secondary" onClick={check && !ended ? cancel : onClose}>
            {check && !ended ? 'Cancel check' : 'Close'}
          </Button>
          {!check && (
            <Button
              onClick={start}
              loading={busy}
              disabled={!method || (method === 'second_admin' && why.trim().length < 15)}
            >
              Start the check
            </Button>
          )}
          {check?.method === 'email' && check.status === 'pending' && (
            <Button onClick={sendCode} loading={busy} disabled={code.length !== 6}>
              Check the code
            </Button>
          )}
          {check?.status === 'verified' && failed && (
            <Button onClick={() => goAhead(check.id)} loading={busy}>
              Try again
            </Button>
          )}
        </>
      }
    >
      {m?.recoveryUntil && purpose !== 'mfa_setup' && (
        <p className="mb-3 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
          This person's sign-in was reset recently. A new reset can start after {formatDateTime(m.recoveryUntil)}, or
          after you end their waiting period.
        </p>
      )}
      {!check &&
        !m &&
        (methods.error ? (
          <ErrorBanner error={methods.error} onRetry={methods.reload} />
        ) : (
          <Skeleton className="h-24" />
        ))}
      {!check && m && (
        <div className="space-y-2" role="radiogroup" aria-label="How to check">
          {(Object.keys(METHOD) as Method[]).map((k) => {
            const I = METHOD[k].icon;
            const ok = m[k].available;
            return (
              <label
                key={k}
                className={`flex cursor-pointer gap-3 rounded-lg border p-3 ${method === k ? 'border-indigo-500 bg-indigo-50 dark:bg-indigo-950/30' : 'border-slate-200 dark:border-slate-700'} ${ok ? '' : 'cursor-not-allowed opacity-60'}`}
              >
                <input
                  type="radio"
                  name="method"
                  value={k}
                  checked={method === k}
                  disabled={!ok}
                  onChange={() => setMethod(k)}
                  className="mt-1"
                />
                <I className="mt-0.5 h-5 w-5 shrink-0 text-slate-500" aria-hidden />
                <span>
                  <span className="block text-sm font-medium">
                    {METHOD[k].label}
                    {k === 'device' && ok && (
                      <Badge tone="success" className="ml-2">
                        Strongest
                      </Badge>
                    )}
                  </span>
                  <span className="block text-sm text-slate-600 dark:text-slate-400">{m[k].note}</span>
                </span>
              </label>
            );
          })}
          {method === 'second_admin' && (
            <Field
              label="How did you check it's them?"
              hint="For example: ID checked in person, video call with ID on camera. Another administrator reads this before approving."
              required
            >
              <Textarea rows={3} value={why} onChange={(e) => setWhy(e.target.value)} maxLength={500} />
            </Field>
          )}
        </div>
      )}
      {check && (
        <div className="space-y-3 text-sm" aria-live="polite">
          {check.status === 'pending' && check.method === 'device' && (
            <p className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-indigo-600" aria-hidden />
              Waiting for {userEmail} to approve in their portal. Ask them to open it on a device where they're still
              signed in.
            </p>
          )}
          {check.status === 'pending' && check.method === 'second_admin' && (
            <p className="flex items-center gap-2">
              <UsersRound className="h-5 w-5 text-indigo-600" aria-hidden />
              Waiting for another administrator to confirm on their Users page. You can close this: once confirmed,
              continue from this person's page.
            </p>
          )}
          {check.status === 'pending' && check.method === 'email' && (
            <Field
              label="Code the caller reads out"
              hint={`We emailed a 6-digit code to ${userEmail}.${check.attemptsLeft !== undefined ? ` ${check.attemptsLeft} attempts left.` : ''}`}
              error={error ?? undefined}
            >
              <Input
                inputMode="numeric"
                autoComplete="off"
                value={code}
                onChange={(e) => setCode(digits(e.target.value))}
              />
            </Field>
          )}
          {check.status === 'pending' && check.method === 'email' && demo && (
            <DemoCode email={userEmail} onCode={setCode} />
          )}
          {check.status === 'verified' && (
            <p className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400">
              <ShieldCheck className="h-5 w-5" aria-hidden />
              Confirmed{check.decidedBy?.name ? ` by ${check.decidedBy.name}` : ''}. {failed ? '' : 'Going ahead…'}
            </p>
          )}
          {check.status === 'verified' && failed && (
            <p role="alert" className="text-rose-700 dark:text-rose-400">
              {failed} The check stays confirmed: try again, or close this and continue later from this person's page.
            </p>
          )}
          {ended && (
            <p className="rounded-lg bg-rose-50 p-3 text-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
              {error && check.method === 'email' && check.status !== 'denied'
                ? error
                : check.status === 'denied'
                  ? 'The check was refused. Do not reset anything: the caller may not be who they say. The security team has been alerted.'
                  : `The check ${check.status === 'expired' ? 'expired' : 'was cancelled'}. Start a new one if needed.`}
            </p>
          )}
          {check.status === 'pending' && (
            <p className="text-slate-500">Valid until {formatDateTime(check.expiresAt)}.</p>
          )}
        </div>
      )}
      {error && !check && (
        <p className="mt-3 text-sm text-rose-700 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
    </Modal>
  );
}

interface OpenCheck {
  id: string;
  userId: string;
  userEmail: string;
  purpose: Purpose;
  method: Method;
  justification: string | null;
  requestedBy: { name: string | null } | null;
  canApprove: boolean;
  createdAt: string;
}

/** Users page: identity checks waiting for a second administrator. */
export function PendingIdentityChecks() {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const q = useApiQuery<{ items: OpenCheck[] }>('/api/identity-checks', undefined, { pollMs: 15000 });
  const items = (q.data?.items ?? []).filter((c) => c.method === 'second_admin');
  if (!items.length) return null;
  const decide = async (id: string, ok: boolean) => {
    setBusy(id);
    try {
      await http.post(`/api/identity-checks/${id}/${ok ? 'approve' : 'reject'}`);
      toast.success(ok ? 'Confirmed' : 'Refused');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  return (
    <section
      className="rounded-xl border border-amber-300 bg-amber-50 p-4 dark:border-amber-800 dark:bg-amber-950/30"
      aria-label="Identity checks"
    >
      <h2 className="text-sm font-semibold text-amber-900 dark:text-amber-200">
        Identity checks waiting for a second administrator
      </h2>
      <ul className="mt-2 space-y-2">
        {items.map((c) => (
          <li key={c.id} className="flex flex-wrap items-center gap-3 text-sm">
            <span className="flex-1">
              <b>{c.requestedBy?.name ?? 'An administrator'}</b> wants to {ACTION[c.purpose]} for <b>{c.userEmail}</b>:
              “{c.justification}”
            </span>
            {c.canApprove ? (
              <>
                <Button size="sm" disabled={!!busy} onClick={() => decide(c.id, true)}>
                  Confirm
                </Button>
                <Button size="sm" variant="secondary" disabled={!!busy} onClick={() => decide(c.id, false)}>
                  Refuse
                </Button>
              </>
            ) : (
              <Badge tone="neutral">Another administrator must confirm</Badge>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Demo mode only: read the code from the demo mailbox (no mail server needed), like "Fetch demo code" at sign-in. */
export function DemoCode({ email, onCode }: { email: string; onCode: (code: string) => void }) {
  const [note, setNote] = useState<string | null>(null);
  const fetchCode = async () => {
    try {
      const r = await http.get<{ code: string; note: string }>('/api/dev/identity-code', { email });
      onCode(r.code);
      setNote(r.note);
    } catch (e) {
      setNote((e as Error).message);
    }
  };
  return (
    <div className="rounded-lg border border-dashed border-amber-300 p-3 dark:border-amber-500/40">
      <Button variant="secondary" size="sm" onClick={fetchCode} icon={<Sparkles className="h-4 w-4" aria-hidden />}>
        Fetch demo code
      </Button>
      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        {note ?? 'Demo mode only: reads the code "emailed" to a seeded demo user.'}
      </p>
    </div>
  );
}
