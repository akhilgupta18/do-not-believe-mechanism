import { http } from '../lib/api';
import type { AppDetail } from '../lib/types';
import { Card, CardBody, CardHeader, Switch, useToast } from './ui';

/** Ask for a passkey each time this app is opened. `loosen`: may switch it off again (owners only while the app is a draft). */
export function PasskeyEachTimeCard({
  app,
  editable,
  loosen,
  onChange,
}: {
  app: AppDetail;
  editable: boolean;
  loosen: boolean;
  onChange: () => void;
}) {
  const toast = useToast();
  const on = !!app.confirm_sessions;
  const save = async (confirmSessions: boolean) => {
    try {
      await http.patch(`/api/apps/${app.id}`, { confirmSessions });
      toast.success('Saved');
      onChange();
    } catch (e) {
      toast.error(e);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Passkey each time"
        description="A stolen browser session then opens nothing: whoever has it lacks the passkey."
      />
      <CardBody>
        <Switch
          checked={on}
          disabled={!editable || (on && !loosen)}
          onChange={(v) => void save(v)}
          label="Ask for a passkey each time it is opened"
          description={
            on && !loosen
              ? 'This app is live: a security admin switches this off.'
              : "People need a passkey of their own (Portal → Security). AI agents aren't asked."
          }
        />
      </CardBody>
    </Card>
  );
}
