import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldAlert, Siren } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import { useSession } from '../lib/session';
import type { EmergencyStatus } from '../lib/types';
import { Button, useToast } from './ui';
import { Notice } from './common';

/** Fired by the Settings card after creating, resealing or deleting an account, so the banner updates at once. */
export const EMERGENCY_CHANGED = 'dnb:emergency-access-changed';

/** Only administrators who manage emergency access get the account names: others see that one is in use. */
const name = (x: { account?: string; label?: string | null }) =>
  !x.account ? 'An emergency account' : x.label ? `${x.label} (${x.account})` : x.account;

/**
 * Shown on every admin page: an emergency (break-glass) account is signed in right now, or one was used and
 * still needs new credentials; and which apps are in emergency mode (relaxed device checks). Loud on purpose:
 * emergency access must never go unnoticed.
 */
export function EmergencyBanner() {
  const { session, can } = useSession();
  const q = useApiQuery<EmergencyStatus>(can('apps:read') ? '/api/emergency-access/status' : null, undefined, {
    pollMs: 60_000,
  });
  const { reload } = q;
  useEffect(() => {
    const on = () => {
      void reload();
    };
    window.addEventListener(EMERGENCY_CHANGED, on);
    return () => window.removeEventListener(EMERGENCY_CHANGED, on);
  }, [reload]);
  const s = q.data;
  if (!s) return null;
  const apps = s.emergencyApps ?? [];
  const accounts = (
    <AccountNotice
      s={s}
      isSuper={!!session?.user?.roles.includes('super_admin')}
      userId={session?.user?.id}
      reload={q.reload}
    />
  );
  return (
    <>
      {accounts}
      {apps.length > 0 && (
        <Notice
          tone="danger"
          className="mb-6"
          icon={<Siren className="h-5 w-5" />}
          title={apps.length === 1 ? 'An app is in emergency mode' : `${apps.length} apps are in emergency mode`}
        >
          <p>Device checks for these apps are relaxed to a registered device, and emergency accounts can open them.</p>
          <ul className="mt-1 space-y-1">
            {apps.map((x) => (
              <li key={x.id}>
                <Link className="link font-medium" to={`/admin/apps/${x.id}`}>
                  {x.name}
                </Link>{' '}
                until {formatDateTime(x.until)}
                {x.startedBy ? `, turned on by ${x.startedBy}` : ''}
                {x.reason ? `: "${x.reason}"` : ''}
              </li>
            ))}
          </ul>
        </Notice>
      )}
    </>
  );
}

function AccountNotice({
  s,
  isSuper,
  userId,
  reload,
}: {
  s: EmergencyStatus;
  isSuper: boolean;
  userId?: string;
  reload: () => Promise<unknown>;
}) {
  const toast = useToast();
  const [ending, setEnding] = useState<string | null>(null);
  if (s.currentSessionIsEmergency) {
    const mine = s.activeSessions.find((x) => x.accountId === userId);
    return (
      <Notice
        tone="danger"
        className="mb-6"
        icon={<ShieldAlert className="h-5 w-5" />}
        title="You are signed in with an emergency account"
      >
        <p>
          Everything you do is recorded and every administrator has been alerted.
          {mine ? ` This session ends at ${formatDateTime(mine.expiresAt)}.` : ''} Once single sign-on works again, sign
          in normally and reseal this account (Settings → Emergency access).
        </p>
      </Notice>
    );
  }
  if (s.activeSessions.length > 0) {
    return (
      <Notice
        tone="danger"
        className="mb-6"
        icon={<ShieldAlert className="h-5 w-5" />}
        title="Emergency access is in use"
      >
        <ul className="space-y-1">
          {s.activeSessions.map((x) => (
            <li key={x.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span>
                <strong>{name(x)}</strong> signed in {timeAgo(x.startedAt)}
                {x.ip ? ` from ${x.ip}` : ''}, until {formatDateTime(x.expiresAt)}.
              </span>
              {isSuper && (
                <Button
                  size="sm"
                  variant="secondary"
                  loading={ending === x.id}
                  onClick={async () => {
                    setEnding(x.id);
                    try {
                      await http.post(`/api/emergency-access/sessions/${x.id}/end`);
                      toast.success('Emergency session ended');
                      await reload();
                    } catch (e) {
                      toast.error(e);
                    } finally {
                      setEnding(null);
                    }
                  }}
                >
                  End it now
                </Button>
              )}
            </li>
          ))}
        </ul>
        <p className="mt-1">If this is not a real emergency, end the session and reseal the account.</p>
      </Notice>
    );
  }
  if (s.resealRequired.length > 0) {
    return (
      <Notice
        tone="warning"
        className="mb-6"
        icon={<ShieldAlert className="h-5 w-5" />}
        title="An emergency account was used and needs new credentials"
      >
        <p>
          {s.resealRequired
            .map((x) => `${name(x)}${x.lastUsedAt ? ` (used ${timeAgo(x.lastUsedAt)})` : ''}`)
            .join(', ')}
          : its sealed envelope was opened.{' '}
          {isSuper ? (
            <Link className="link" to="/admin/settings#emergency-access">
              Reseal it in Settings →
            </Link>
          ) : (
            'Ask a super admin to reseal it.'
          )}
        </p>
      </Notice>
    );
  }
  return null;
}
