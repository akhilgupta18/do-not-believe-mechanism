import { Link } from 'react-router-dom';
import { http } from '../lib/api';
import { DURATIONS, durationLabel } from '../lib/accessRequests';
import type { AppDetail } from '../lib/types';
import { Card, CardBody, CardHeader, Select, Switch, useToast } from './ui';

/** Just-in-time access for one app: may people ask for it, and for how long at most. `widen`: may switch requests on or
 *  allow a longer time (security admins; owners only while the app is a draft). Narrowing is the owner's too. */
export function AccessRequestsCard({
  app,
  editable,
  widen = true,
  onChange,
}: {
  app: AppDetail;
  editable: boolean;
  widen?: boolean;
  onChange: () => void;
}) {
  const toast = useToast();
  const save = async (body: { requestsEnabled?: boolean; requestMaxMinutes?: number }) => {
    try {
      const r = await http.patch<{ note?: string } | undefined>(`/api/apps/${app.id}`, body);
      toast.success('Saved', r?.note);
      onChange();
    } catch (e) {
      toast.error(e);
    }
  };
  const on = !!app.requests_enabled;
  const max = app.request_max_minutes ?? 480;
  return (
    <Card>
      <CardHeader
        title="Access requests"
        description="People without access can ask for this app for a while, with a reason. You (its owner) or a security admin decide; access ends by itself."
      />
      <CardBody className="space-y-4">
        <Switch
          checked={on}
          disabled={!editable || (!on && !widen)}
          onChange={(v) => void save({ requestsEnabled: v })}
          label="Take access requests"
          description={!on && !widen ? 'This app is live: a security admin switches requests on.' : undefined}
        />
        <label className="block text-sm">
          Longest time someone can ask for
          <Select
            aria-label="Longest time"
            className="mt-1 max-w-xs"
            disabled={!editable || !on}
            value={String(max)}
            onChange={(e) => void save({ requestMaxMinutes: Number(e.target.value) })}
            options={DURATIONS.filter((m) => widen || m <= max).map((m) => ({
              value: String(m),
              label: durationLabel(m),
            }))}
          />
        </label>
        {on && (
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Requests wait under{' '}
            <Link to="/admin/access-requests" className="text-indigo-600 hover:underline dark:text-indigo-400">
              Access requests
            </Link>
            . The app's device and sign-in requirements still apply. An owner approves up to 8 h;{' '}
            {app.sensitivity === 'high' || app.sensitivity === 'critical'
              ? 'this app is ' + app.sensitivity + ', so only a security admin approves'
              : 'high and critical apps need a security admin'}
            .
          </p>
        )}
      </CardBody>
    </Card>
  );
}
