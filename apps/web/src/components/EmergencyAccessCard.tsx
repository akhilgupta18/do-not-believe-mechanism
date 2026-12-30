import { useState, type FormEvent } from 'react';
import { KeyRound, Printer, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import { useSession } from '../lib/session';
import type { EmergencyAccount, EmergencyCredentials, EmergencySession } from '../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  Input,
  Modal,
  SecretField,
  Skeleton,
  useToast,
} from './ui';
import { ErrorBanner, Notice } from './common';
import { QrCode } from './AuthenticatorCard';
import { EMERGENCY_CHANGED } from './EmergencyBanner';

const changed = () => window.dispatchEvent(new Event(EMERGENCY_CHANGED));

interface Data {
  accounts: EmergencyAccount[];
  activeSessions: EmergencySession[];
  maxAccounts: number;
  sessionMinutes: number;
}

/** Settings → Emergency access: sealed break-glass admin accounts for when single sign-on is down. */
export function EmergencyAccessCard() {
  const { session, can } = useSession();
  const toast = useToast();
  const q = useApiQuery<Data>(can('settings:read') ? '/api/emergency-access' : null);
  const manage = !!session?.user?.roles.includes('super_admin') && !session?.user?.breakGlass;
  const [creating, setCreating] = useState(false);
  const [label, setLabel] = useState('');
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<EmergencyCredentials | null>(null);
  const [resealing, setResealing] = useState<EmergencyAccount | null>(null);
  const [deleting, setDeleting] = useState<EmergencyAccount | null>(null);
  if (!can('users:read')) return null;

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      setIssued(
        await http.post<EmergencyCredentials>('/api/emergency-access', label.trim() ? { label: label.trim() } : {}),
      );
      setCreating(false);
      setLabel('');
      await q.reload();
      changed();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  const full = (q.data?.accounts.length ?? 0) >= (q.data?.maxAccounts ?? 2);

  return (
    <Card id="emergency-access">
      <CardHeader
        title="Emergency access"
        description="Sealed break-glass admin accounts for when single sign-on is down. They work even when password sign-in is off, and every use alerts all administrators."
        actions={
          manage && (
            <Button
              variant="secondary"
              size="sm"
              disabled={full}
              onClick={() => setCreating(true)}
              icon={<KeyRound className="h-4 w-4" aria-hidden />}
            >
              New emergency account
            </Button>
          )
        }
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-20" />
        ) : (
          <>
            {q.data.accounts.length === 0 ? (
              <Notice tone="warning" title="No emergency accounts">
                If your identity provider goes down, nobody can sign in to fix things. Create two, and keep them sealed
                in different places.
              </Notice>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800">
                {q.data.accounts.map((x) => (
                  <li key={x.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                    <div>
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {x.label ?? x.account}{' '}
                        <span className="font-mono text-xs font-normal text-slate-500">{x.account}</span>{' '}
                        {x.resealRequired ? (
                          <Badge tone="danger" dot>
                            Used · reseal required
                          </Badge>
                        ) : (
                          <Badge tone="success" dot>
                            Sealed
                          </Badge>
                        )}
                        {x.locked && (
                          <>
                            {' '}
                            <Badge tone="warning" dot>
                              Locked after failed attempts
                            </Badge>
                          </>
                        )}
                      </p>
                      <p className="text-xs text-slate-500">
                        Credentials issued {formatDateTime(x.sealedAt ?? x.createdAt)}
                        {x.lastUsedAt ? ` · last used ${timeAgo(x.lastUsedAt)}` : ' · never used'}
                      </p>
                    </div>
                    {manage && (
                      <div className="flex gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setResealing(x)}
                          icon={<RefreshCw className="h-4 w-4" aria-hidden />}
                        >
                          Reseal
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setDeleting(x)}
                          icon={<Trash2 className="h-4 w-4" aria-hidden />}
                        >
                          Delete
                        </Button>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <p className="text-xs text-slate-500">
              Emergency sign-in: the <span className="font-medium">Emergency sign-in</span> link on the sign-in page.
              Sessions last {q.data.sessionMinutes} minutes. Test each account every 90 days (sign in, then reseal it).{' '}
              {!manage && session?.user?.breakGlass
                ? 'Emergency sessions cannot manage these accounts.'
                : !manage
                  ? 'Only super admins can manage them.'
                  : 'Managing them requires a recent MFA sign-in.'}
            </p>
          </>
        )}
      </CardBody>

      <Modal
        open={creating}
        onClose={() => setCreating(false)}
        size="sm"
        title="New emergency account"
        description="The credentials are shown once. Have a printer, or paper and a pen, ready."
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              Cancel
            </Button>
            <Button type="submit" form="bg-new" loading={busy}>
              Create account
            </Button>
          </>
        }
      >
        <form id="bg-new" onSubmit={create}>
          <Field label="Label" hint="Where it is kept, e.g. “Office safe” or “CFO's home safe”.">
            <Input value={label} onChange={(e) => setLabel(e.target.value)} maxLength={60} autoFocus />
          </Field>
        </form>
      </Modal>

      <Modal
        open={!!issued}
        shownOnce
        printable
        onClose={() => setIssued(null)}
        title="Seal these credentials now"
        size="lg"
        description="They are shown only once and are not stored anywhere you can read them again."
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => window.print()}
              icon={<Printer className="h-4 w-4" aria-hidden />}
            >
              Print
            </Button>
            <Button onClick={() => setIssued(null)}>I've sealed them</Button>
          </>
        }
      >
        {issued && (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <p className="mb-1 text-sm font-medium text-slate-500">Organization</p>
                <SecretField value={issued.organization} label="Organization" />
              </div>
              <div>
                <p className="mb-1 text-sm font-medium text-slate-500">Emergency account</p>
                <SecretField value={issued.account} label="Emergency account" />
              </div>
            </div>
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">Emergency password</p>
              <SecretField value={issued.password} label="Emergency password" />
            </div>
            <div className="flex flex-wrap items-start gap-4">
              <QrCode value={issued.otpauthUri} size={160} />
              <div className="min-w-0 flex-1 space-y-2">
                <p className="text-sm">
                  Scan with an authenticator kept with the envelope (a dedicated phone or hardware token), or keep the
                  secret below with the password.
                </p>
                <SecretField value={issued.totpSecret} label="Authenticator secret" />
              </div>
            </div>
            <Notice tone="warning" icon={<ShieldAlert className="h-4 w-4" />} title="Seal and store">
              Print or write these down, seal them in an envelope, and keep it somewhere safe and separate from your
              other emergency account. Anyone who opens it can administer your organization. Every use alerts all
              administrators and lasts {issued.sessionMinutes} minutes; afterwards, reseal the account.
            </Notice>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={!!resealing}
        onClose={() => setResealing(null)}
        title={`Reseal ${resealing?.label ?? resealing?.account}?`}
        confirmLabel="Issue new credentials"
        description="New password and authenticator secret. The old envelope stops working immediately and any session of this account ends."
        onConfirm={async () => {
          try {
            setIssued(await http.post<EmergencyCredentials>(`/api/emergency-access/${resealing!.id}/reseal`));
            await q.reload();
            changed();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        title={`Delete ${deleting?.label ?? deleting?.account}?`}
        confirmLabel="Delete account"
        tone="danger"
        description="Its envelope stops working immediately and any session of this account ends. Destroy the envelope."
        onConfirm={async () => {
          try {
            await http.del(`/api/emergency-access/${deleting!.id}`);
            toast.success('Emergency account deleted');
            await q.reload();
            changed();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
