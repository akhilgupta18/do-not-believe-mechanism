import { useEffect, useState } from 'react';
import { http, isApiError } from '../lib/api';
import { Button, Card, CardBody, CardHeader, Field, Input, useToast } from './ui';
import { Notice } from './common';

/** Which email domains this provider may create accounts for (super admins; the server enforces it). */
export function AllowedDomainsCard({ idpId, domains, shared, canEdit, onSaved }: { idpId: string; domains: string[]; shared: boolean; canEdit: boolean; onSaved: () => void }) {
  const toast = useToast();
  const [text, setText] = useState(domains.join(', '));
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  useEffect(() => { setText(domains.join(', ')); }, [domains]);
  const save = async () => {
    setBusy(true); setError(undefined);
    try {
      await http.patch(`/api/identity-providers/${idpId}`, { allowedDomains: text.split(/[\s,]+/).map((d) => d.trim()).filter(Boolean) });
      toast.success('Allowed domains saved'); onSaved();
    } catch (e) { const f = isApiError(e) ? Object.entries(e.fields).find(([k]) => k.startsWith('allowedDomains'))?.[1] : undefined; if (f) setError(f); else toast.error(e); }
    finally { setBusy(false); }
  };
  return (
    <Card>
      <CardHeader title="Who may sign up" description="New accounts are created only for these email domains. Empty: anyone your provider signs in (Google and other public providers: only your verified domains)." />
      <CardBody className="space-y-3">
        {shared && !domains.length && <Notice tone="warning" title="Nobody can sign up through this provider yet">Anyone can have an account at this provider (for example any Gmail user). Name your company's domains here; people with existing accounts can still sign in.</Notice>}
        <Field label="Allowed email domains" hint="Separated by commas, for example example.com, example.de." error={error}>
          <Input value={text} onChange={(e) => setText(e.target.value)} disabled={!canEdit} placeholder="example.com" />
        </Field>
        {canEdit && <Button size="sm" variant="secondary" loading={busy} disabled={text === domains.join(', ')} onClick={save}>Save domains</Button>}
      </CardBody>
    </Card>
  );
}
