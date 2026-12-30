import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { KeyRound, LogIn } from 'lucide-react';
import { onReauthNeeded } from '../lib/api';
import { passkeyErrorMessage, passkeysSupported, signInWithPasskey } from '../lib/passkeys';
import { useSession } from '../lib/session';
import { Button, ButtonLink, Modal, useToast } from './ui';

/**
 * A sensitive change needs a recent MFA sign-in. With a passkey the page stays as it is and the change can be tried again;
 * signing in again leaves the page and comes back to it.
 */
export function ReauthDialog() {
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { session, refresh, logout } = useSession();
  const loc = useLocation();
  const nav = useNavigate();
  const toast = useToast();
  useEffect(() => {
    onReauthNeeded(setMessage);
    return () => onReauthNeeded(null);
  }, []);

  const passkey = async () => {
    setBusy(true);
    try {
      await signInWithPasskey();
      await refresh();
      setMessage(null);
      toast.success('Verified', 'Now try your change again.');
    } catch (e) {
      const m = passkeyErrorMessage(e);
      toast.error(m ? new Error(m) : e, 'Could not verify');
    } finally {
      setBusy(false);
    }
  };
  const again = async () => {
    setBusy(true);
    // fresh: the identity provider must ask again too, or the new sign-in would be as old as this one.
    const to = `/login?next=${encodeURIComponent(loc.pathname + loc.search + loc.hash)}&fresh=1`;
    try {
      await logout(to);
    } catch (e) {
      toast.error(e, 'Could not sign you out');
      return;
    } finally {
      setBusy(false);
    }
    setMessage(null);
    void nav(to, { replace: true });
  };
  return (
    <Modal
      open={message !== null}
      onClose={() => setMessage(null)}
      size="sm"
      title="Confirm it's you"
      description={message ?? ''}
      dismissible={!busy}
      footer={
        <>
          {session?.user?.authStrength === 'password' && (
            <ButtonLink variant="secondary" to="/portal/security" onClick={() => setMessage(null)}>
              Set up a second factor
            </ButtonLink>
          )}
          {passkeysSupported() && (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void passkey()}
              icon={<KeyRound className="h-4 w-4" aria-hidden />}
            >
              Use a passkey
            </Button>
          )}
          <Button loading={busy} onClick={() => void again()} icon={<LogIn className="h-4 w-4" aria-hidden />}>
            Sign in again
          </Button>
        </>
      }
    >
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Nothing was changed. With a passkey you stay on this page; signing in again brings you back here, but clears
        what you typed.
        {session?.user?.mfaVouched
          ? " Don't use your company's sign-in this time: choose your DNB password and a code."
          : ''}
      </p>
    </Modal>
  );
}
