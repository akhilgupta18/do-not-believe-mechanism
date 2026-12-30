import { Link } from 'react-router-dom';
import { Fingerprint, Plus } from 'lucide-react';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { timeAgo } from '../../lib/format';
import type { IdpRow } from '../../lib/types';
import {
  Badge,
  ButtonLink,
  Card,
  EmptyState,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import { ScimCard } from '../../components/ScimCard';

export function TestBadge({ r }: { r: IdpRow }) {
  if (!r.last_test_result) return <Badge>Not tested</Badge>;
  return r.last_test_result.ok ? (
    <Badge tone="success" dot>
      Test passed
    </Badge>
  ) : (
    <Badge tone="danger" dot>
      Test failed
    </Badge>
  );
}

export default function IdentityProvidersPage() {
  useDocumentTitle('Identity providers');
  const { can, session } = useSession();
  // The server lets only super admins add one (it can sign people in to existing accounts): said before the wizard, not after.
  const mayAdd = !!session?.user?.roles.includes('super_admin') || can('*');
  const q = useApiQuery<{ items: IdpRow[] }>('/api/identity-providers');
  const items = q.data?.items ?? [];
  return (
    <div className="space-y-6">
      <PageHeader
        title="Identity providers"
        description="Let people sign in with your existing identity provider (OIDC or SAML). Groups can be synced from what it says about them."
        actions={
          mayAdd && (
            <ButtonLink to="/admin/identity-providers/new" icon={<Plus className="h-4 w-4" aria-hidden />}>
              Add identity provider
            </ButtonLink>
          )
        }
      />
      {can('idp:write') && !mayAdd && <Notice>Adding an identity provider needs a super admin.</Notice>}
      <Notice>
        Local password sign-in stays available until you disable it in Settings — and only after an identity provider is
        enabled and tested.
      </Notice>
      <Card>
        {q.error ? (
          <div className="p-4">
            <ErrorBanner error={q.error} onRetry={q.reload} />
          </div>
        ) : null}
        {q.error && !q.data ? null : q.loading && !q.data ? (
          <SkeletonRows cols={4} />
        ) : items.length === 0 ? (
          <EmptyState
            icon={<Fingerprint className="h-6 w-6" />}
            title="No identity providers yet"
            description="Connect Okta, Microsoft Entra ID, Google or any other OIDC or SAML provider in a few guided steps."
            action={mayAdd && <ButtonLink to="/admin/identity-providers/new">Add identity provider</ButtonLink>}
          />
        ) : (
          <Table caption="Identity providers">
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>Protocol</TH>
                <TH>Status</TH>
                <TH>Last test</TH>
                <TH>Issuer</TH>
              </tr>
            </THead>
            <TBody>
              {items.map((r) => (
                <TR key={r.id}>
                  <TD>
                    <Link
                      className="font-medium hover:text-indigo-700 dark:hover:text-indigo-300"
                      to={`/admin/identity-providers/${r.id}`}
                    >
                      {r.name}
                    </Link>
                  </TD>
                  <TD className="uppercase">{r.kind}</TD>
                  <TD>
                    {r.enabled ? (
                      <Badge tone="success" dot>
                        Enabled
                      </Badge>
                    ) : (
                      <Badge dot>Disabled</Badge>
                    )}
                  </TD>
                  <TD>
                    <TestBadge r={r} />
                    {r.last_test_at && <p className="mt-1 text-xs text-slate-500">{timeAgo(r.last_test_at)}</p>}
                  </TD>
                  <TD className="max-w-xs truncate font-mono text-xs text-slate-500">{r.issuer_url ?? '—'}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      <ScimCard canWrite={can('idp:write')} />
    </div>
  );
}
