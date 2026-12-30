import { useState, type FormEvent } from 'react';
import { RefreshCw, Trash2 } from 'lucide-react';
import { http } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  Input,
  Modal,
  SecretField,
  Skeleton,
  useToast,
  Select,
} from './ui';
import { ErrorBanner, Notice } from './common';

interface ScimToken {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

/** Identity providers → Automatic provisioning (SCIM 2.0). */
export function ScimCard({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const q = useApiQuery<{ baseUrl: string; items: ScimToken[] }>('/api/scim-tokens');
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [idpId, setIdpId] = useState('');
  const idps = useApiQuery<{ items: { id: string; name: string }[] }>(creating ? '/api/identity-providers' : null);
  const [busy, setBusy] = useState(false);
  const [issued, setIssued] = useState<{ token: string; baseUrl: string } | null>(null);
  const [revoking, setRevoking] = useState<ScimToken | null>(null);
  const active = q.data?.items.filter((t) => !t.revoked_at) ?? [];

  const create = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      const r = await http.post<{ token: string; baseUrl: string }>('/api/scim-tokens', {
        name: name.trim(),
        ...(idpId ? { idpId } : {}),
      });
      setIssued(r);
      setCreating(false);
      setName('');
      setIdpId('');
      await q.reload();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Automatic provisioning (SCIM 2.0)"
        description="Let Okta, Microsoft Entra ID or another IdP create, update and deactivate users and groups here automatically. Deactivated users are signed out everywhere immediately."
        actions={
          canWrite && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setCreating(true)}
              icon={<RefreshCw className="h-4 w-4" aria-hidden />}
            >
              New SCIM token
            </Button>
          )
        }
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-20" />
        ) : (
          <>
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">SCIM base URL</p>
              <SecretField value={q.data.baseUrl} label="SCIM base URL" />
            </div>
            {active.length === 0 ? (
              <p className="text-sm text-slate-500">
                No active tokens. Create one and paste it with the base URL into your IdP's provisioning settings.
              </p>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800">
                {active.map((t) => (
                  <li key={t.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                    <div>
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {t.name}{' '}
                        <Badge tone={t.last_used_at ? 'success' : 'neutral'} dot>
                          {t.last_used_at ? 'In use' : 'Not used yet'}
                        </Badge>
                      </p>
                      <p className="text-xs text-slate-500">
                        Created {formatDateTime(t.created_at)}
                        {t.last_used_at ? ` · last request ${timeAgo(t.last_used_at)}` : ''}
                      </p>
                    </div>
                    {canWrite && (
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setRevoking(t)}
                        icon={<Trash2 className="h-4 w-4" aria-hidden />}
                      >
                        Revoke
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </CardBody>

      <Modal
        open={creating}
        onClose={() => setCreating(false)}
        size="sm"
        title="New SCIM token"
        description="Use one token per identity provider so you can revoke them independently."
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreating(false)}>
              Cancel
            </Button>
            <Button type="submit" form="scim-new" loading={busy} disabled={!name.trim()}>
              Create token
            </Button>
          </>
        }
      >
        <form id="scim-new" onSubmit={create} className="space-y-4">
          <Field label="Name" required hint="e.g. “Okta production”">
            <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} autoFocus />
          </Field>
          <Field
            label="Identity provider (recommended)"
            hint="Users this token provisions can then be linked only to sign-ins from this provider."
          >
            <Select
              value={idpId}
              onChange={(e) => setIdpId(e.target.value)}
              placeholder="Not bound"
              options={(idps.data?.items ?? []).map((p) => ({ value: p.id, label: p.name }))}
            />
          </Field>
        </form>
      </Modal>

      <Modal
        open={!!issued}
        shownOnce
        onClose={() => setIssued(null)}
        title="Copy your SCIM token now"
        description="It is shown only once. Store it in your identity provider's provisioning settings."
        footer={<Button onClick={() => setIssued(null)}>I've copied it</Button>}
      >
        {issued && (
          <div className="space-y-4">
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">Base URL (Tenant URL)</p>
              <SecretField value={issued.baseUrl} label="SCIM base URL" />
            </div>
            <div>
              <p className="mb-1 text-sm font-medium text-slate-500">Bearer token (Secret token)</p>
              <SecretField value={issued.token} label="SCIM token" />
            </div>
            <Notice title="In your IdP">
              Okta: Applications → your app → Provisioning → API integration. Entra ID: Enterprise app → Provisioning →
              Admin credentials. Then enable create, update and deactivate.
            </Notice>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(null)}
        title={`Revoke "${revoking?.name}"?`}
        confirmLabel="Revoke token"
        description="Provisioning from that identity provider stops immediately. Users and groups it created are kept."
        onConfirm={async () => {
          try {
            await http.del(`/api/scim-tokens/${revoking!.id}`);
            toast.success('SCIM token revoked');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
