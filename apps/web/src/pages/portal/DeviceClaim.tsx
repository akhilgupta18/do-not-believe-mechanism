import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { http } from '../../lib/api';
import { useDocumentTitle } from '../../lib/hooks';
import { takeClaimToken } from '../../lib/mfaSetup';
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
  const once = useRef(false);
  useEffect(() => {
    if (once.current) return; once.current = true;
    // Captured at page load (survives the sign-in redirect); the hash is a fallback for same-tab navigation.
    const token = takeClaimToken() ?? (window.location.hash.slice(1) || null);
    window.history.replaceState(null, '', window.location.pathname);
    if (!token) { setState({ error: new Error('This link is incomplete. Run `dnb-agent claim` on the device to get a new one.') }); return; }
    http.post<{ device: { name: string } }>('/api/portal/devices/claim', { token })
      .then((r) => setState({ done: r.device }), (e) => setState({ error: e }));
  }, []);
  return (
    <Card>
      <CardHeader title="Link this browser to your device" />
      <CardBody>
        {!state.done && !state.error && <Skeleton className="h-12" />}
        {state.done && <Notice tone="success" title={`This browser now belongs to "${state.done.name}"`}>Apps that require a healthy device will check this device's posture. <Link to="/portal" className="underline">Back to my apps</Link></Notice>}
        {state.error ? <ErrorBanner error={state.error} /> : null}
      </CardBody>
    </Card>
  );
}
