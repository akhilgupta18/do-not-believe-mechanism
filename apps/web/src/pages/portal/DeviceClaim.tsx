import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { http, isApiError } from '../../lib/api';
import { usePortal } from '../../layouts/PortalLayout';
import { useDocumentTitle } from '../../lib/hooks';
import { CLAIM_TOKEN, takeClaimToken } from '../../lib/mfaSetup';
import { Card, CardBody, CardHeader, Skeleton } from '../../components/ui';
import { ErrorBanner, Notice } from '../../components/common';

/**
 * Opened by the device agent on its own machine: binds THIS browser to that device. The single-use
 * token is in the URL fragment (never sent to servers or Referer headers) and removed from the
 * address bar immediately.
 */
export default function DeviceClaimPage() {
  useDocumentTitle('Link this browser to your device');
  const [state, setState] = useState<{ done?: { name: string }; error?: unknown }>({});
  const portal = usePortal() as ReturnType<typeof usePortal> | null;
  const [busy, setBusy] = useState(false);
  const once = useRef(false);
  // Out of storage and the address bar at once, but kept on this page: a request that got no answer can be sent again.
  const token = useRef<string | null>(null);
  const claim = () => {
    setBusy(true);
    setState({});
    http
      .post<{ device: { name: string } }>('/api/portal/devices/claim', { token: token.current })
      .then(
        (r) => {
          token.current = null;
          setState({ done: r.device });
          void portal?.me.reload();
        },
        (e: unknown) => {
          if (isApiError(e) && e.code === 'NOT_FOUND') token.current = null; // used up or too old
          setState({ error: e });
        },
      )
      .finally(() => setBusy(false));
  };
  useEffect(() => {
    if (once.current) return;
    once.current = true;
    // Captured at page load (survives the sign-in redirect); the hash is a fallback for same-tab navigation.
    token.current = takeClaimToken() ?? CLAIM_TOKEN.exec(window.location.hash)?.[1] ?? null;
    window.history.replaceState(null, '', window.location.pathname);
    if (token.current) claim();
    else
      setState({ error: new Error('This link is incomplete. Run `dnb-agent claim` on the device to get a new one.') });
  }, []);
  return (
    <Card>
      <CardHeader title="Link this browser to your device" />
      <CardBody>
        {!state.done && !state.error && <Skeleton className="h-12" />}
        {state.done && (
          <Notice tone="success" title={`This browser now belongs to "${state.done.name}"`}>
            Apps that require a healthy device will check this device's posture.{' '}
            <Link to="/portal" className="underline">
              Back to my apps
            </Link>
          </Notice>
        )}
        {state.error ? <ErrorBanner error={state.error} onRetry={token.current && !busy ? claim : undefined} /> : null}
      </CardBody>
    </Card>
  );
}
