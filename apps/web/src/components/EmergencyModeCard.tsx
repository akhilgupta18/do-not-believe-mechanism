import { useState, type FormEvent } from 'react';
import { Siren } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
import { useSession } from '../lib/session';
import type { AppEmergency } from '../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  Modal,
  Input,
  Select,
  Skeleton,
  Switch,
  useToast,
} from './ui';
import { ErrorBanner, Notice } from './common';
import { EMERGENCY_CHANGED } from './EmergencyBanner';

const changed = () => window.dispatchEvent(new Event(EMERGENCY_CHANGED));
const DURATIONS = [
  { value: '30', label: '30 minutes' },
  { value: '60', label: '1 hour' },
  { value: '120', label: '2 hours' },
  { value: '240', label: '4 hours (maximum)' },
];

/**
 * App detail → Emergency mode. Super admins mark critical apps eligible ahead of time; during an outage of
 * EDR, MDM or the identity provider a security admin (or an emergency session) turns it on for a few hours.
 */
export function EmergencyModeCard({ appId, appName }: { appId: string; appName: string }) {
  const { session, can } = useSession();
  const toast = useToast();
  const q = useApiQuery<AppEmergency>(`/api/apps/${appId}/emergency`, undefined, { pollMs: 60_000 }); // it ends by itself
  const [starting, setStarting] = useState(false);
  const [ending, setEnding] = useState(false);
  const [reason, setReason] = useState('');
  const [minutes, setMinutes] = useState('240');
  const [busy, setBusy] = useState(false);
  const e = q.data;
  const set = (v: AppEmergency) => q.setData(() => v);
  const chooseEligible = can('settings:write') && !session?.user?.breakGlass;
  const operate = can('policies:write');

  const setEligible = async (eligible: boolean) => {
    try {
      set(await http.put<AppEmergency>(`/api/apps/${appId}/emergency/eligible`, { eligible }));
      changed();
      toast.success(eligible ? `${appName} can use emergency mode` : `${appName} can no longer use emergency mode`);
    } catch (err) {
      toast.error(err);
    }
  };
  const start = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    try {
      set(
        await http.post<AppEmergency>(`/api/apps/${appId}/emergency`, {
          reason: reason.trim(),
          minutes: Number(minutes),
        }),
      );
      setStarting(false);
      setReason('');
      changed();
      toast.success(`Emergency mode is on for ${appName}`);
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="lg:col-span-3" id="emergency-mode">
      <CardHeader
        title="Emergency mode"
        description="For outages of endpoint protection (EDR), device management (MDM) or your identity provider: device checks relax to a registered device and emergency accounts can open the app, for at most 4 hours."
        actions={<StateBadge e={e} />}
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !e ? (
          <Skeleton className="h-12" />
        ) : (
          <>
            {e.active && (
              <Notice tone="danger" icon={<Siren className="h-4 w-4" />} title="Emergency mode is on">
                Turned on (or last extended) {e.startedAt ? formatDateTime(e.startedAt) : ''}
                {e.startedBy ? ` by ${e.startedBy}` : ''}
                {e.reason ? `: "${e.reason}"` : ''}. It ends by itself at {formatDateTime(e.until!)}.
              </Notice>
            )}
            <Switch
              checked={e.eligible}
              disabled={!chooseEligible}
              onChange={(v) => void setEligible(v)}
              label="Eligible for emergency mode"
              description={
                chooseEligible
                  ? 'Choose critical apps ahead of time. Changing this needs a recent MFA sign-in; turning it off ends an active emergency mode.'
                  : 'Only super admins choose eligible apps, from a normal sign-in.'
              }
            />
            {operate && e.eligible && (
              <div className="flex flex-wrap gap-2">
                <Button
                  variant={e.active ? 'secondary' : 'danger'}
                  onClick={() => setStarting(true)}
                  icon={<Siren className="h-4 w-4" aria-hidden />}
                >
                  {e.active ? 'Extend' : 'Turn on emergency mode'}
                </Button>
                {e.active && (
                  <Button variant="secondary" onClick={() => setEnding(true)}>
                    End now
                  </Button>
                )}
              </div>
            )}
          </>
        )}
      </CardBody>

      <Modal
        open={starting}
        onClose={() => setStarting(false)}
        size="sm"
        title={e?.active ? `Extend emergency mode for ${appName}` : `Emergency mode for ${appName}`}
        description="Every administrator sees a banner, and the change and every access are recorded in the audit log."
        footer={
          <>
            <Button variant="secondary" onClick={() => setStarting(false)}>
              Cancel
            </Button>
            <Button type="submit" form="em-start" variant="danger" loading={busy} disabled={reason.trim().length < 10}>
              {e?.active ? 'Extend' : 'Turn on'}
            </Button>
          </>
        }
      >
        <form id="em-start" onSubmit={start} className="space-y-4">
          <Field
            label="What is down?"
            required
            hint="At least 10 characters, e.g. “EDR vendor outage, posture unknown”."
          >
            <Input value={reason} onChange={(ev) => setReason(ev.target.value)} maxLength={300} autoFocus />
          </Field>
          <Field
            label="For how long"
            hint={e?.active ? 'Counted from now; it never ends earlier than it already would.' : undefined}
          >
            <Select value={minutes} onChange={(ev) => setMinutes(ev.target.value)} options={DURATIONS} />
          </Field>
        </form>
      </Modal>

      <ConfirmDialog
        open={ending}
        onClose={() => setEnding(false)}
        title={`End emergency mode for ${appName}?`}
        confirmLabel="End emergency mode"
        tone="primary"
        description="Normal device checks apply again at once; emergency accounts lose access to the app."
        onConfirm={async () => {
          try {
            set(await http.del<AppEmergency>(`/api/apps/${appId}/emergency`));
            changed();
            toast.success('Emergency mode ended');
          } catch (err) {
            toast.error(err);
            throw err;
          }
        }}
      />
    </Card>
  );
}

function StateBadge({ e }: { e: AppEmergency | undefined }) {
  if (e?.active)
    return (
      <Badge tone="danger" dot>
        On until {formatDateTime(e.until!)}
      </Badge>
    );
  if (e?.eligible) return <Badge tone="neutral">Eligible</Badge>;
  return null;
}
