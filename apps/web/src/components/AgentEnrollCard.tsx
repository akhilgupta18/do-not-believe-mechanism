import { useEffect, useRef, useState } from 'react';
import { Download } from 'lucide-react';
import { http } from '../lib/api';
import { Badge, Button, Card, CardBody, CardHeader, CodeBlock, useToast } from './ui';
import { Notice } from './common';

/**
 * Install the device agent: a one-time, 10-minute code; this page waits for the agent to enroll and
 * then binds THIS browser to the new device (its own credential, not the agent's).
 */
export function AgentEnrollCard({ onEnrolled }: { onEnrolled: () => void }) {
  const toast = useToast();
  const [e, setE] = useState<{ id: string; command: string; expiresAt: number } | null>(null);
  const [status, setStatus] = useState<'idle' | 'pending' | 'completed' | 'expired'>('idle');
  const [busy, setBusy] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearInterval(timer.current), []);

  const start = async () => {
    setBusy(true);
    try {
      const r = await http.post<{ id: string; command: string; expiresInSeconds: number }>('/api/portal/devices/enrollments');
      setE({ id: r.id, command: r.command, expiresAt: Date.now() + r.expiresInSeconds * 1000 });
      setStatus('pending');
      window.clearInterval(timer.current);
      timer.current = window.setInterval(async () => {
        try {
          const s = await http.get<{ status: 'pending' | 'completed' | 'expired'; device?: { name: string } }>(`/api/portal/devices/enrollments/${r.id}`);
          if (s.status !== 'pending') { window.clearInterval(timer.current); setStatus(s.status); }
          if (s.status === 'completed') { toast.success('Device enrolled', `${s.device?.name ?? 'The device'} is registered.`); onEnrolled(); }
        } catch { /* keep polling */ }
      }, 3000);
    } catch (err) { toast.error(err); } finally { setBusy(false); }
  };

  return (
    <Card>
      <CardHeader title="Install the device agent" description="The agent reports your device's security status (disk encryption, firewall, endpoint protection, OS version) and holds its device certificate. Your administrator may require it."
        actions={status !== 'pending' && <Button variant="secondary" size="sm" loading={busy} onClick={start} icon={<Download className="h-4 w-4" aria-hidden />}>{status === 'completed' ? 'Enroll another' : 'Get enrollment command'}</Button>} />
      {e && (
        <CardBody className="space-y-3">
          <p className="text-sm">Run this on this computer within 10 minutes (on Linux/macOS with <code>sudo</code> if the agent runs as a service):</p>
          <CodeBlock label="Terminal" code={e.command} wrap />
          {status === 'pending' && <p className="flex items-center gap-2 text-sm text-slate-500"><Badge tone="info" dot>Waiting for the agent…</Badge> this page updates automatically.</p>}
          {status === 'completed' && <Notice tone="success" title="Enrolled">The device is registered. The agent opened a link in the browser on that computer: open it there to use that browser with the device (or run <code>dnb-agent claim</code> on it). Then start the agent service so it keeps checking in.</Notice>}
          {status === 'expired' && <Notice tone="warning" title="The code expired">Get a new enrollment command.</Notice>}
        </CardBody>
      )}
    </Card>
  );
}
