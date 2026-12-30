import { useEffect, useState } from 'react';
import { changedMeanwhile, http, isApiError } from '../lib/api';
import { Button, Card, CardBody, CardHeader, Field, Input, useToast } from './ui';
import { Notice } from './common';

/** Which email domains this provider may create accounts for (super admins; the server enforces it). */
export function AllowedDomainsCard({
  idpId,
  seen,
  domains,
  limit = 'none',
  forGuests = false,
  canEdit,
  onSaved,
}: {
  idpId: string;
  seen?: string;
  domains: string[];
  /** What an empty list means at this provider: everyone, only the verified domains, or nobody. */
  limit?: 'none' | 'verified' | 'needed';
  forGuests?: boolean;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const toast = useToast();
  const [text, setText] = useState(domains.join(', '));
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setText(domains.join(', '));
  }, [domains]);
  const save = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await http.patch(`/api/identity-providers/${idpId}`, {
        allowedDomains: text
          .split(/[\s,]+/)
          .map((d) => d.trim())
          .filter(Boolean),
        seen,
      });
      toast.success('Allowed domains saved');
      onSaved();
    } catch (e) {
      const f = isApiError(e) ? Object.entries(e.fields).find(([k]) => k.startsWith('allowedDomains'))?.[1] : undefined;
      if (f) setError(f);
      else toast.error(e);
      if (changedMeanwhile(e)) onSaved();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Who may sign up"
        description="New accounts are created only for these email domains. Empty: everyone who has an account at this provider, unless a note below says otherwise."
      />
      <CardBody className="space-y-3">
        {limit === 'needed' && !domains.length && (
          <Notice tone="warning" title="Nobody can sign up through this provider yet">
            {forGuests
              ? "A partner's provider signs in only people of that partner. Name the partner's email domains here."
              : "Anyone can have an account at this provider (for example any Gmail user). Name your company's domains here; people with existing accounts can still sign in."}
          </Notice>
        )}
        {limit === 'verified' && !domains.length && (
          <Notice title="Only your verified domains">
            Anyone can have an account at this provider, so new people can sign up only with an email address of a
            domain you verified under Settings.
          </Notice>
        )}
        <Field
          label="Allowed email domains"
          hint="Separated by commas, for example example.com, example.de."
          error={error}
        >
          <Input value={text} onChange={(e) => setText(e.target.value)} disabled={!canEdit} placeholder="example.com" />
        </Field>
        {canEdit && (
          <Button size="sm" variant="secondary" loading={busy} disabled={text === domains.join(', ')} onClick={save}>
            Save domains
          </Button>
        )}
      </CardBody>
    </Card>
  );
}
