import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api, http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { Badge, Card, CardBody, CardHeader, CodeBlock, useToast } from './ui';
import { Notice } from './common';

/**
 * Install the device agent. The agent starts: it prints a link with the hash of a secret of its own. Opened here
 * (`?enroll=…`), the page gets a one-time, 10-minute code for that agent, and waits for it to enroll. A code someone
 * else sees is useless to them. Enrolling does not bind this browser: the agent's claim link does that, for the browser
 * it is opened in on the enrolled computer.
 */
export function AgentEnrollCard({ onEnrolled }: { onEnrolled: () => void }) {
  const toast = useToast();
  const cmd = useApiQuery<{ linux: string; macos: string }>('/api/portal/devices/enroll-command');
  const [params, setParams] = useSearchParams();
  const [e, setE] = useState<{ id: string; code: string } | null>(null);
  const [status, setStatus] = useState<'idle' | 'pending' | 'completed' | 'expired'>('idle');
  const timer = useRef<number | undefined>(undefined);
  const asked = useRef(false);
  useEffect(() => () => window.clearInterval(timer.current), []);

  useEffect(() => {
    const challenge = params.get('enroll');
    if (!challenge || asked.current) return;
    asked.current = true;
    setParams({}, { replace: true });
    if (!/^[\w-]{43}$/.test(challenge)) {
      toast.error(
        new Error('That is not a device agent link. Run dnb-agent enroll again and open the link it prints.'),
      );
      return;
    }
    void (async () => {
      try {
        const r = await http.post<{ id: string; code: string; expiresInSeconds: number }>(
          '/api/portal/devices/enrollments',
          { challenge },
        );
        setE({ id: r.id, code: r.code });
        setStatus('pending');
        window.clearInterval(timer.current);
        timer.current = window.setInterval(async () => {
          try {
            const s = await api<{ status: 'pending' | 'completed' | 'expired'; device?: { name: string } }>(
              `/api/portal/devices/enrollments/${r.id}`,
              { background: true },
            );
            if (s.status !== 'pending') {
              window.clearInterval(timer.current);
              setStatus(s.status);
            }
            if (s.status === 'completed') {
              toast.success('Device enrolled', `${s.device?.name ?? 'The device'} is registered.`);
              onEnrolled();
            }
          } catch {
            /* keep polling */
          }
        }, 3000);
      } catch (err) {
        toast.error(err);
      }
    })();
  }, [params]); // once, for the link this page was opened with

  return (
    <Card>
      <CardHeader
        title="Install the device agent"
        description="The agent reports your device's security status (disk encryption, firewall, endpoint protection, OS version) and holds its device certificate. Your administrator may require it."
      />
      <CardBody className="space-y-3">
        {!e && (
          <>
            <p className="text-sm">On the computer you are enrolling, run this in a terminal:</p>
            {cmd.data && (
              <>
                <CodeBlock label="Linux" code={cmd.data.linux} wrap />
                <CodeBlock label="macOS" code={cmd.data.macos} wrap />
              </>
            )}
            <p className="text-sm text-slate-600 dark:text-slate-400">
              On Windows, an administrator installs it with <code>install-windows.ps1</code>, which comes with the
              agent.
            </p>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              It prints a link: open it in this browser, signed in. This page then shows a code to type into the agent.
            </p>
          </>
        )}
        {e && status !== 'completed' && (
          <>
            <p className="text-sm">Type this code into the device agent that showed you the link, within 10 minutes:</p>
            <CodeBlock label="Code" code={e.code} />
            <Notice tone="warning">
              Only into the agent you started yourself, just now. If you didn't run dnb-agent enroll, close this page:
              someone may have sent you the link.
            </Notice>
            {status === 'pending' && (
              <p className="flex items-center gap-2 text-sm text-slate-500">
                <Badge tone="info" dot>
                  Waiting for the agent…
                </Badge>{' '}
                this page updates automatically.
              </p>
            )}
            {status === 'expired' && (
              <Notice tone="warning" title="The code expired">
                Run dnb-agent enroll again for a new link.
              </Notice>
            )}
          </>
        )}
        {status === 'completed' && (
          <Notice tone="success" title="Enrolled">
            The device is registered. To use a browser on that computer with the device, open the link the agent showed
            there (or run <code>dnb-agent claim</code> for a new one). Then start the agent service so it keeps checking
            in.
          </Notice>
        )}
      </CardBody>
    </Card>
  );
}
