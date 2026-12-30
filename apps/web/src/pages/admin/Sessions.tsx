import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDebounced, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { AccessSessionRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Select,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  useToast,
} from '../../components/ui';
import {
  ErrorBanner,
  OutcomeBadge,
  PageHeader,
  StaleNote,
  PostureBadge,
  SearchInput,
  SensitivityBadge,
} from '../../components/common';

export default function SessionsPage() {
  useDocumentTitle('Access sessions');
  const { can } = useSession();
  const toast = useToast();
  const [active, setActive] = useState('true');
  const [q, setQ] = useState('');
  const dq = useDebounced(q.trim(), 300); // searched on the server: every session, not only the latest ones shown
  const list = useApiQuery<{ items: AccessSessionRow[]; truncated?: boolean }>(
    '/api/sessions',
    { active: active || undefined, q: dq || undefined },
    { pollMs: 15_000 },
  );
  const [term, setTerm] = useState<AccessSessionRow | null>(null);
  const items = list.data?.items ?? [];
  const isActive = (s: AccessSessionRow) => !s.terminated_at && new Date(s.expires_at).getTime() > Date.now();

  return (
    <div className="space-y-6">
      <PageHeader
        title="Access sessions"
        description="Live and recent application sessions. Policies are re-evaluated continuously; you can also end any session immediately."
      />
      <StaleNote since={list.staleSince} />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search user, app or IP"
            label="Search sessions"
            className="w-full sm:w-72"
          />
          <Select
            aria-label="Session state"
            value={active}
            onChange={(e) => setActive(e.target.value)}
            className="w-40"
            options={[
              { value: 'true', label: 'Active' },
              { value: 'false', label: 'Ended' },
              { value: '', label: 'All' },
            ]}
          />
        </div>
        {list.error ? (
          <div className="p-4">
            <ErrorBanner error={list.error} onRetry={list.reload} />
          </div>
        ) : null}
        {list.loading && !list.data ? (
          <SkeletonRows cols={6} />
        ) : !list.data ? null : items.length === 0 ? (
          <EmptyState
            icon={<Activity className="h-6 w-6" />}
            title={dq ? 'No sessions match' : active === 'true' ? 'No active sessions' : 'No sessions found'}
            description={
              dq
                ? `No ${active === 'true' ? 'active ' : active === 'false' ? 'ended ' : ''}session matches this search.`
                : 'Sessions are created when a user opens an app from the portal.'
            }
          />
        ) : (
          <Table caption="Access sessions">
            <THead>
              <tr>
                <TH>User</TH>
                <TH>Application</TH>
                <TH>Decision</TH>
                <TH>Device</TH>
                <TH>Started</TH>
                <TH>State</TH>
                {can('sessions:write') && (
                  <TH>
                    <span className="sr-only">Actions</span>
                  </TH>
                )}
              </tr>
            </THead>
            <TBody>
              {items.map((s) => (
                <TR key={s.id}>
                  <TD>
                    {s.user_kind === 'break_glass' ? (
                      <span className="font-medium">{s.user_email} (emergency account)</span>
                    ) : (
                      <Link to={`/admin/users/${s.user_id}`} className="font-medium hover:underline">
                        {s.user_email}
                      </Link>
                    )}
                    <p className="font-mono text-xs text-slate-500">{s.source_ip ?? ''}</p>
                  </TD>
                  <TD>
                    <Link to={`/admin/apps/${s.app_id}`} className="hover:underline">
                      {s.app_name}
                    </Link>
                    <div className="mt-1">
                      <SensitivityBadge value={s.sensitivity} />
                    </div>
                  </TD>
                  <TD>
                    <OutcomeBadge outcome={s.outcome} />
                    {s.obligations?.readOnly && <Badge className="ml-1">read-only</Badge>}
                  </TD>
                  <TD>
                    {s.device_name ? (
                      <span className="flex flex-col gap-1">
                        <span className="text-sm">{s.device_name}</span>
                        <PostureBadge status={s.posture_status} />
                      </span>
                    ) : (
                      <span className="text-slate-500 dark:text-slate-400">Unregistered</span>
                    )}
                  </TD>
                  <TD className="whitespace-nowrap text-slate-500" title={formatDateTime(s.created_at)}>
                    {timeAgo(s.created_at)}
                    <p className="text-xs">active {timeAgo(s.last_activity_at ?? s.created_at)}</p>
                  </TD>
                  <TD>
                    {isActive(s) ? (
                      <Badge tone="success" dot>
                        Active
                      </Badge>
                    ) : (
                      <span className="flex flex-col gap-1">
                        <Badge>Ended</Badge>
                        <span className="text-xs text-slate-500">{s.termination_reason ?? 'expired'}</span>
                      </span>
                    )}
                  </TD>
                  {can('sessions:write') && (
                    <TD className="text-right">
                      {isActive(s) && (
                        <Button size="sm" variant="secondary" onClick={() => setTerm(s)}>
                          Terminate
                        </Button>
                      )}
                    </TD>
                  )}
                </TR>
              ))}
            </TBody>
          </Table>
        )}
        {list.data?.truncated && (
          <p className="border-t border-slate-200 px-5 py-3 text-sm text-slate-500 dark:border-slate-800">
            Showing the latest {items.length} sessions. Search to find older ones.
          </p>
        )}
      </Card>
      <ConfirmDialog
        open={!!term}
        onClose={() => setTerm(null)}
        title="Terminate session?"
        confirmLabel="Terminate"
        description={
          term
            ? `${term.user_email} loses access to ${term.app_name} immediately. They can request access again (policy permitting).`
            : undefined
        }
        reasonLabel="Reason (recorded in the audit log)"
        reasonPlaceholder="e.g. suspicious activity reported"
        onConfirm={async ({ text }) => {
          try {
            await http.post(`/api/sessions/${term!.id}/terminate`, { reason: text.trim() || 'terminated by admin' });
            toast.success('Session terminated');
            await list.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
