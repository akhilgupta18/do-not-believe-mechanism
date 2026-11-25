import { useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ExternalLink, Pencil, Power, Trash2 } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime } from '../../lib/format';
import type { GroupRow, IdpRow } from '../../lib/types';
import { Badge, Button, Card, CardBody, CardHeader, ConfirmDialog, SecretField, Skeleton, useToast } from '../../components/ui';
import { ErrorBanner, JsonView, KeyValue, Notice, PageHeader } from '../../components/common';
import { TestBadge } from './IdentityProviders';
import { EditIdpModal } from '../../components/EditIdpModal';
import { openPendingWindow } from '../../lib/popup';

export default function IdpDetailPage() {
  const { id = '' } = useParams();
  const [params] = useSearchParams();
  const { can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<IdpRow>(`/api/identity-providers/${id}`);
  const groups = useApiQuery<{ items: GroupRow[] }>(can('groups:read') ? '/api/groups' : null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [editing, setEditing] = useState(false);
  const r = q.data;
  useDocumentTitle(r?.name ?? 'Identity provider');
  const test = params.get('test');
  const canWrite = can('idp:write');

  if (q.error && !r) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!r) return <Skeleton className="h-64" />;
  const gname = (gid: string) => groups.data?.items.find((g) => g.id === gid)?.name ?? gid;

  const runTest = async () => {
    setBusy('test'); setError(null);
    const win = openPendingWindow();
    try { const t = await http.post<{ testUrl: string }>(`/api/identity-providers/${id}/test`); if (!win.go(t.testUrl)) { window.location.assign(t.testUrl); return; } toast.success('Test login opened', 'Reload this page after signing in to see the result.'); }
    catch (e) { win.cancel(); setError(e); } finally { setBusy(null); }
  };
  const setEnabled = async (v: boolean) => {
    setBusy('enable'); setError(null);
    try { await http.patch(`/api/identity-providers/${id}`, { enabled: v }); toast.success(v ? 'Identity provider enabled' : 'Identity provider disabled'); await q.reload(); }
    catch (e) { setError(e); } finally { setBusy(null); }
  };

  return (
    <div className="space-y-6">
      <PageHeader back={{ to: '/admin/identity-providers', label: 'Identity providers' }} title={r.name}
        description={<span className="inline-flex flex-wrap gap-2"><Badge>{r.kind.toUpperCase()}</Badge>{r.enabled ? <Badge tone="success" dot>Enabled</Badge> : <Badge dot>Disabled</Badge>}<TestBadge r={r} /></span>}
        actions={canWrite && <>
          <Button variant="secondary" onClick={() => setEditing(true)} icon={<Pencil className="h-4 w-4" aria-hidden />}>Edit</Button>
          {(r.kind === 'oidc' || r.kind === 'saml') && <Button variant="secondary" onClick={runTest} loading={busy === 'test'} icon={<ExternalLink className="h-4 w-4" aria-hidden />}>Test login</Button>}
          <Button variant={r.enabled ? 'secondary' : 'primary'} onClick={() => setEnabled(!r.enabled)} loading={busy === 'enable'} icon={<Power className="h-4 w-4" aria-hidden />}>{r.enabled ? 'Disable' : 'Enable'}</Button>
          <Button variant="danger" onClick={() => setDeleting(true)} icon={<Trash2 className="h-4 w-4" aria-hidden />}>Delete</Button>
        </>} />
      {test === 'success' && <Notice tone="success" title="Test login succeeded">The identity provider returned a valid ID token. {!r.enabled && 'You can enable it now.'}</Notice>}
      {test === 'failed' && <Notice tone="danger" title="Test login failed">{r.last_test_result?.error ?? 'See the last test result below.'} Check the redirect URI, client secret and claim mappings.</Notice>}
      {error ? <ErrorBanner error={error} /> : null}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Configuration" />
          <CardBody className="space-y-4">
            {r.kind === 'saml' ? <>
              <KeyValue items={[
                ['IdP SSO URL', r.saml_sso_url ?? '—'], ['IdP entity ID', r.saml_idp_entity_id || '—'], ['Signing certificate', r.has_saml_cert ? 'Configured' : 'Missing'],
                ['Link existing accounts by email', r.trust_email_for_linking ? 'Yes' : 'No'], ['Created', formatDateTime(r.created_at)],
              ]} />
              {r.acsUrl && <div><p className="mb-1 text-sm font-medium text-slate-500">ACS URL (give to your IdP)</p><SecretField value={r.acsUrl} label="ACS URL" /></div>}
              {r.spEntityId && <div><p className="mb-1 text-sm font-medium text-slate-500">SP entity ID / audience</p><SecretField value={r.spEntityId} label="SP entity ID" /></div>}
              {r.spMetadataUrl && <div><p className="mb-1 text-sm font-medium text-slate-500">SP metadata URL</p><SecretField value={r.spMetadataUrl} label="SP metadata URL" /></div>}
            </> : <>
              <KeyValue items={[
                ['Issuer', r.issuer_url ?? '—'], ['Client ID', r.client_id ?? '—'], ['Client secret', r.has_client_secret ? 'Set (write-only)' : 'Not set'],
                ['Scopes', r.scopes], ['Created', formatDateTime(r.created_at)],
              ]} />
              {r.redirectUri && <div><p className="mb-1 text-sm font-medium text-slate-500">Redirect URI</p><SecretField value={r.redirectUri} label="Redirect URI" /></div>}
            </>}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Last test result" description={r.last_test_at ? formatDateTime(r.last_test_at) : 'Never tested'} />
          <CardBody>{r.last_test_result ? <JsonView value={r.last_test_result} /> : <p className="text-sm text-slate-500">Run a test login to verify the configuration. Enabling requires a successful test.</p>}</CardBody>
        </Card>
        <Card>
          <CardHeader title="Claim mappings" />
          <CardBody><KeyValue items={Object.entries(r.claim_mappings ?? {}).map(([k, v]) => [k, <code key={k} className="font-mono">{v}</code>])} /></CardBody>
        </Card>
        <Card>
          <CardHeader title="Group mappings" />
          <CardBody>
            {r.group_mappings?.length ? (
              <ul className="space-y-1 text-sm">{r.group_mappings.map((m) => <li key={m.claim + m.groupId}><code className="font-mono">{m.claim}</code> → <strong>{gname(m.groupId)}</strong></li>)}</ul>
            ) : <p className="text-sm text-slate-500">No group mappings. Group membership is managed locally.</p>}
          </CardBody>
        </Card>
      </div>
      {canWrite && <EditIdpModal idp={r} groups={groups.data?.items ?? []} open={editing} onClose={() => setEditing(false)} onSaved={() => void q.reload()} />}
      <ConfirmDialog open={deleting} onClose={() => setDeleting(false)} title={`Delete ${r.name}?`} confirmLabel="Delete" requireText={r.name}
        description="People who sign in through this provider will no longer be able to. Their accounts are kept."
        onConfirm={async () => { try { await http.del(`/api/identity-providers/${id}`); toast.success('Identity provider deleted'); nav('/admin/identity-providers'); } catch (e) { toast.error(e); throw e; } }} />
    </div>
  );
}
