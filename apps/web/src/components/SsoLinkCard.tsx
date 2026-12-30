import { useState } from 'react';
import { webAddress } from '../lib/popup';
import { useSearchParams } from 'react-router-dom';
import { Link2 } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { Badge, Button, Card, CardBody, CardHeader, Skeleton, useToast } from './ui';
import { ErrorBanner, Notice } from './common';

interface Provider {
  id: string;
  name: string;
}
interface Status {
  linked: (Provider & { enabled: boolean }) | null;
  providers: Provider[];
}

// Only known codes are shown, never text from the URL.
const ERRORS: Record<string, string> = {
  link_email_mismatch:
    'You signed in to the identity provider with a different email address than this account uses. Sign out there, then try again with the matching address.',
  identity_conflict: 'That sign-in already belongs to another account here. Contact your administrator.',
  idp_unreachable: 'The identity provider is not responding. Try again in a few minutes.',
  sso_expired: 'It took too long or you were signed out in the meantime. Please try again.',
  temporary_name:
    'The identity provider sends a new name for you at every sign-in. Ask your administrator to switch it to a persistent one.',
  missing_email: 'The identity provider did not send an email address. Contact your administrator.',
};

/** Portal → Security: link this account to the organization's single sign-on (the only way for administrators). */
export function SsoLinkCard({
  onReauth,
  firstFactor,
}: {
  onReauth: () => void;
  /** No second factor yet: signing in again can't help. */ firstFactor?: boolean;
}) {
  const toast = useToast();
  const [params] = useSearchParams();
  const q = useApiQuery<Status>('/api/auth/sso-link');
  const [busy, setBusy] = useState<string | null>(null);
  const failed = params.get('sso_error');
  const linked = q.data?.linked;

  const start = async (p: Provider) => {
    setBusy(p.id);
    try {
      window.location.assign(
        webAddress((await http.post<{ url: string }>('/api/auth/sso-link', { providerId: p.id })).url),
      );
    } catch (e) {
      setBusy(null);
      if (isApiError(e) && e.code === 'REAUTH_REQUIRED' && firstFactor)
        toast.error(
          new Error('Linking needs a sign-in with a code. Set it up above, then sign in again with it.'),
          'Set up your authenticator app first',
        );
      else if (isApiError(e) && e.code === 'REAUTH_REQUIRED') onReauth();
      else toast.error(e, 'Could not start linking');
    }
  };

  if (q.data && !linked && q.data.providers.length === 0 && !failed) return null; // no single sign-on here (a failed link is still explained)
  return (
    <Card id="sso">
      <CardHeader
        title="Single sign-on"
        description="Link your account to sign in with your organization's identity provider. Administrators must do this themselves: their accounts are never linked automatically."
      />
      <CardBody className="space-y-4">
        {failed && (
          <Notice tone="danger" title="Your account was not linked">
            {ERRORS[failed] ?? 'Linking failed. Please try again or contact your administrator.'}
          </Notice>
        )}
        {params.get('sso') === 'linked' && linked && (
          <Notice tone="success" title="Your account is linked">
            From now on you can sign in with {linked.name}.
          </Notice>
        )}
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-12" />
        ) : (
          <>
            <p className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300">
              {linked ? (
                <>
                  Linked to <strong>{linked.name}</strong>{' '}
                  {linked.enabled ? (
                    <Badge tone="success">Active</Badge>
                  ) : (
                    <Badge tone="warning">Provider is off</Badge>
                  )}
                </>
              ) : (
                'Not linked yet.'
              )}
            </p>
            <div className="flex flex-wrap gap-3">
              {q.data.providers
                .filter((p) => p.id !== linked?.id)
                .map((p) => (
                  <Button
                    key={p.id}
                    variant="secondary"
                    loading={busy === p.id}
                    disabled={!!busy}
                    onClick={() => void start(p)}
                    icon={<Link2 className="h-4 w-4" aria-hidden />}
                  >
                    {linked ? `Link to ${p.name} instead` : `Link to ${p.name}`}
                  </Button>
                ))}
            </div>
          </>
        )}
      </CardBody>
    </Card>
  );
}
