import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Plus, ShieldCheck } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { GLOSSARY } from '../../lib/labels';
import { timeAgo } from '../../lib/format';
import { toDraft } from '../../lib/policyDraft';
import type { ImpactResponse, PolicyItem } from '../../lib/types';
import {
  Badge,
  Button,
  ButtonLink,
  Card,
  ConfirmDialog,
  EmptyState,
  SkeletonRows,
  Switch,
  Tabs,
  Term,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader, SearchInput } from '../../components/common';

export function PolicyBadges({ p }: { p: Pick<PolicyItem, 'effect' | 'mode' | 'enabled'> }) {
  return (
    <span className="inline-flex flex-wrap gap-1.5">
      <Badge tone={p.effect === 'allow' ? 'success' : 'danger'}>{p.effect === 'allow' ? 'Allow' : 'Deny'}</Badge>
      {p.mode === 'monitor' ? (
        <Badge tone="info" title={GLOSSARY.monitorMode}>
          Monitor only
        </Badge>
      ) : (
        <Badge tone="accent">Enforced</Badge>
      )}
      {!p.enabled && <Badge>Disabled</Badge>}
    </span>
  );
}

export default function PoliciesPage() {
  useDocumentTitle('Policies');
  const { can, canAny, session } = useSession();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const tab = params.get('tab') ?? 'active';
  const [q, setQ] = useState('');
  const list = useApiQuery<{ items: PolicyItem[] }>('/api/policies');
  const [toggle, setToggle] = useState<{ p: PolicyItem; impact: ImpactResponse | null; loading: boolean } | null>(null);
  const [approving, setApproving] = useState<{ p: PolicyItem; impact: ImpactResponse | null; loading: boolean } | null>(
    null,
  );
  const [busy, setBusy] = useState<string | null>(null);

  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const byStatus = (s: string) => items.filter((p) => p.status === s);
  const shown = useMemo(
    () =>
      items
        .filter((p) => p.status === tab)
        .filter((p) => !q || `${p.name} ${p.summary}`.toLowerCase().includes(q.toLowerCase())),
    [items, tab, q],
  );

  const askToggle = async (p: PolicyItem) => {
    // An answer counts only for the dialog that asked: another policy may be shown by now, or none.
    const asked = { p, impact: null, loading: true };
    setToggle(asked);
    const answer = (impact: ImpactResponse | null) =>
      setToggle((t) => (t === asked ? { p, impact, loading: false } : t));
    try {
      const draft = { ...toDraft(p as never), enabled: !p.enabled };
      const impact = await http.post<ImpactResponse>('/api/policies/impact', { draft, replacePolicyId: p.id });
      answer(impact);
    } catch (e) {
      toast.error(e, 'Could not preview impact');
      answer(null);
    }
  };
  const doToggle = async () => {
    const p = toggle!.p;
    try {
      await http.patch(`/api/policies/${p.id}`, { ...toDraft(p as never), enabled: !p.enabled, version: p.version });
      toast.success(p.enabled ? 'Policy disabled' : 'Policy enabled');
      await list.reload();
    } catch (e) {
      // Changed by someone else since this list was loaded: the impact shown was for the old rule, so start over.
      if (isApiError(e) && e.code === 'CONFLICT') {
        toast.error(e, 'Nothing was changed');
        await list.reload();
        return;
      }
      toast.error(e);
      throw e;
    }
  };
  /** Approving works at once, for everyone it names: first what it would change. */
  const askApprove = async (p: PolicyItem) => {
    const asked = { p, impact: null, loading: true };
    setApproving(asked);
    const impact = await http
      .post<ImpactResponse>('/api/policies/impact', { draft: toDraft(p as never), replacePolicyId: p.id })
      .catch(() => null);
    setApproving((t) => (t === asked ? { p, impact, loading: false } : t));
  };
  const verdict = async (p: PolicyItem, v: 'approve' | 'reject') => {
    setBusy(`${v}-${p.id}`);
    try {
      await http.post(`/api/policies/${p.id}/${v}`, { version: p.version });
      toast.success(v === 'approve' ? 'Policy approved and now active' : 'Request rejected');
      await list.reload();
    } catch (e) {
      toast.error(e);
      await list.reload();
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Policies"
        description={
          <>
            Who can reach which apps, and under what conditions. Deny always wins;{' '}
            <Term tip={GLOSSARY.monitorMode}>monitor mode</Term> lets you pilot changes safely.
          </>
        }
        actions={
          canAny('policies:write', 'policies:request') && (
            <ButtonLink to="/admin/policies/new" icon={<Plus className="h-4 w-4" aria-hidden />}>
              {can('policies:write') ? 'New policy' : 'Request a policy'}
            </ButtonLink>
          )
        }
      />
      <Card>
        <div className="flex flex-wrap items-end justify-between gap-3 px-4 pt-3">
          <Tabs
            idBase="pol"
            value={tab}
            onChange={(t) => setParams(t === 'active' ? {} : { tab: t })}
            className="border-b-0"
            tabs={[
              { id: 'active', label: 'Active', count: byStatus('active').length },
              { id: 'requested', label: 'Pending requests', count: byStatus('requested').length },
              { id: 'rejected', label: 'Rejected', count: byStatus('rejected').length },
            ]}
          />
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search policies"
            label="Search policies"
            className="mb-2 w-full sm:w-64"
          />
        </div>
        <div
          className="border-t border-slate-200 dark:border-slate-800"
          role="tabpanel"
          aria-labelledby={`pol-tab-${tab}`}
        >
          {list.error ? (
            <div className="p-4">
              <ErrorBanner error={list.error} onRetry={list.reload} />
            </div>
          ) : null}
          {list.loading && !list.data ? (
            <SkeletonRows cols={3} />
          ) : !list.data ? null : shown.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="h-6 w-6" />}
              title={
                q
                  ? 'No policies match'
                  : tab === 'requested'
                    ? 'No pending requests'
                    : tab === 'rejected'
                      ? 'No rejected requests'
                      : 'No policies yet'
              }
              description={
                q
                  ? 'Try a different search.'
                  : tab === 'active'
                    ? 'Nothing is accessible until a policy allows it (default deny). Start from a template.'
                    : tab === 'requested'
                      ? 'Application owners can request policies for apps they own; requests appear here for approval.'
                      : undefined
              }
              action={
                !q &&
                tab === 'active' &&
                can('policies:write') && <ButtonLink to="/admin/policies/new">Create a policy</ButtonLink>
              }
            />
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {shown.map((p) => (
                <li key={p.id} className="flex flex-wrap items-start gap-4 px-5 py-4">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        to={`/admin/policies/${p.id}`}
                        className="font-semibold text-slate-900 hover:text-indigo-700 dark:text-slate-100 dark:hover:text-indigo-300"
                      >
                        {p.name}
                      </Link>
                      <PolicyBadges p={p} />
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        priority {p.priority} · v{p.version}
                      </span>
                    </div>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{p.summary}</p>
                    {p.requestedBy && (
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Requested by {p.requestedBy}</p>
                    )}
                    {p.updatedAt && (
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Updated {timeAgo(p.updatedAt)}</p>
                    )}
                  </div>
                  {tab === 'active' && can('policies:write') && (
                    <Switch
                      checked={p.enabled}
                      onChange={() => askToggle(p)}
                      srLabel={`${p.enabled ? 'Disable' : 'Enable'} ${p.name}`}
                    />
                  )}
                  {tab === 'requested' && !can('policies:write') && p.createdBy === session?.user?.id && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        try {
                          await http.del(`/api/policies/${p.id}`);
                          toast.success('Request withdrawn');
                          await list.reload();
                        } catch (e) {
                          toast.error(e);
                        }
                      }}
                    >
                      Withdraw
                    </Button>
                  )}
                  {tab === 'requested' && can('policies:write') && (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => void askApprove(p)}>
                        Approve
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => verdict(p, 'reject')}
                        loading={busy === `reject-${p.id}`}
                      >
                        Reject
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>
      <ConfirmDialog
        open={!!approving}
        onClose={() => setApproving(null)}
        tone="primary"
        title={approving ? `Approve "${approving.p.name}"?` : ''}
        confirmLabel="Approve policy"
        waiting={approving?.loading}
        onConfirm={async () => {
          await verdict(approving!.p, 'approve');
        }}
      >
        <p className="text-sm">{approving?.p.summary}</p>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400" role="status">
          {approving?.loading
            ? 'Calculating impact…'
            : approving?.p.subjects?.allAgents || approving?.p.subjects?.agents?.length
              ? 'This rule is about AI agents, not people: read above which apps, methods and paths it opens to them.'
              : approving?.impact
                ? `${approving.impact.gained} user-app pairs gain access, ${approving.impact.lost} lose access.`
                : 'The impact could not be calculated. You can still go on.'}
        </p>
      </ConfirmDialog>
      <ConfirmDialog
        open={!!toggle}
        onClose={() => setToggle(null)}
        tone={toggle?.p.enabled ? 'danger' : 'primary'}
        title={toggle ? `${toggle.p.enabled ? 'Disable' : 'Enable'} "${toggle.p.name}"?` : ''}
        confirmLabel={toggle?.p.enabled ? 'Disable policy' : 'Enable policy'}
        waiting={toggle?.loading}
        onConfirm={doToggle}
      >
        {toggle?.loading ? (
          <p className="text-sm text-slate-500" role="status">
            Calculating impact…
          </p>
        ) : toggle?.impact ? (
          <div className="rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-800/60">
            <p className="font-medium">Impact preview</p>
            <p className="mt-1">
              <span className="font-semibold text-emerald-700 dark:text-emerald-400">{toggle.impact.gained}</span>{' '}
              user-app pairs gain access ·{' '}
              <span className="font-semibold text-rose-700 dark:text-rose-400">{toggle.impact.lost}</span> lose access ·{' '}
              {toggle.impact.changed} change in total.
            </p>
            <p className="mt-1 text-xs text-slate-500">{toggle.impact.assumptions}</p>
          </div>
        ) : (
          <p className="text-sm text-amber-700 dark:text-amber-300">
            The impact could not be calculated. You can still go on.
          </p>
        )}
        {toggle && !!(toggle.p.subjects.agents?.length || toggle.p.subjects.allAgents) && (
          <p className="mt-3 text-sm text-amber-700 dark:text-amber-300">
            This rule is about AI agents. The preview counts people only: agents gain or lose this access at once.
          </p>
        )}
      </ConfirmDialog>
    </div>
  );
}
