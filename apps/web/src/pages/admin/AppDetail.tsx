import { RemovedAccessCard } from '../../components/RemovedAccessCard';
import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { ExternalLink, KeyRound, Network, Pencil, Power, Rocket, ShieldPlus } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { APP_TYPE_LABEL, auditActionLabel, GLOSSARY } from '../../lib/labels';
import { DEFAULT_GUARDRAILS, describeGuardrail } from '../../lib/policyText';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { AppAccess, AppDetail, AuditEvent } from '../../lib/types';
import {
  Badge,
  Button,
  ButtonLink,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Modal,
  SecretField,
  Skeleton,
  SkeletonRows,
  TabPanel,
  Tabs,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Term,
  useToast,
} from '../../components/ui';
import { EditAppModal } from '../../components/EditAppModal';
import { EmergencyModeCard } from '../../components/EmergencyModeCard';
import { SignInCard } from '../../components/SignInCard';
import { PasskeyEachTimeCard } from '../../components/PasskeyEachTimeCard';
import { AccessRequestsCard } from '../../components/AccessRequestsCard';
import {
  AppHealthBadge,
  AppStatusBadge,
  ConnectorStatusBadge,
  ErrorBanner,
  KeyValue,
  Notice,
  PageHeader,
  ResultBadge,
  SensitivityBadge,
} from '../../components/common';

export default function AppDetailPage() {
  const { id = '' } = useParams();
  const { can, canAny, session } = useSession();
  const toast = useToast();
  const q = useApiQuery<AppDetail>(`/api/apps/${id}`);
  const [tab, setTab] = useState('overview');
  const access = useApiQuery<AppAccess>(tab === 'access' ? `/api/apps/${id}/access` : null);
  const logs = useApiQuery<{ items: AuditEvent[]; nextCursor: number | null }>(
    tab === 'logs' && canAny('audit:read', 'audit:read:owned') ? '/api/audit' : null,
    { targetId: id, limit: 100 },
  );
  const [busy, setBusy] = useState<string | null>(null);
  const [test, setTest] = useState<{ ok: boolean; message: string; untested?: boolean } | null>(null);
  // Just created by the wizard: show the one-time signing secret (passed in router state, not the URL),
  // then drop it from history so going back/forward never shows it again.
  const loc = useLocation();
  const [secret, setSecret] = useState<{ signingSecret: string; version: number; note: string } | null>(() => {
    const st = loc.state as { signingSecret?: string } | null;
    if (!st?.signingSecret) return null;
    window.history.replaceState({}, '');
    return {
      signingSecret: st.signingSecret,
      version: 1,
      note: 'Configure your app to verify the X-DNB-Signature header with this secret (how: "Know who is calling, in your app" in the guide for application owners). It will not be shown again; you can rotate it here.',
    };
  });
  const [confirm, setConfirm] = useState<null | 'rotate' | 'decommission'>(null);
  const [editing, setEditing] = useState(false);
  const a = q.data;
  useDocumentTitle(a?.name ?? 'Application');

  if (q.error && !a) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!a)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-80" />
        <Skeleton className="h-64" />
      </div>
    );

  const edit = a.canEdit && a.status !== 'decommissioned';
  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const runTest = () =>
    act('test', async () => {
      try {
        setTest(await http.post(`/api/apps/${id}/test-connectivity`));
      } catch (e) {
        if (isApiError(e) && (e.details as { reason?: string } | undefined)?.reason === 'ADDRESS_NOT_APPROVED') {
          setTest({ ok: false, untested: true, message: e.message });
          return;
        }
        throw e;
      }
      await q.reload();
    });
  const publish = () =>
    act('publish', async () => {
      const r = await http.post<{ warning?: string }>(`/api/apps/${id}/publish`, { seen: a.updated_at });
      toast.success(`${a.name} published`, r.warning);
      await q.reload();
    });
  const verdict = (pid: string, v: 'approve' | 'reject') =>
    act(`${v}-${pid}`, async () => {
      await http.post(`/api/policies/${pid}/${v}`, {
        version: a.pendingPolicyRequests.find((p) => p.id === pid)?.version,
      });
      toast.success(v === 'approve' ? 'Policy approved and active' : 'Policy request rejected');
      await q.reload();
    });
  const pending = a.pendingPolicyRequests.length;
  const policyLink = `/admin/policies/new?app=${a.id}`;

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/apps', label: 'Applications' }}
        title={
          <span className="flex items-center gap-3">
            <span
              className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-100 text-xl dark:bg-slate-800"
              aria-hidden
            >
              {a.icon || '🔒'}
            </span>
            {a.name}
          </span>
        }
        description={a.description || undefined}
        actions={
          <>
            {a.launchUrl && !a.mcp && a.status === 'published' && (
              <a
                href={`/portal?launch=${encodeURIComponent(a.public_alias)}`}
                target="_blank"
                rel="noreferrer"
                className="inline-flex h-9 items-center gap-2 rounded-lg px-3 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <ExternalLink className="h-4 w-4" aria-hidden />
                Open
              </a>
            )}
            {edit && (
              <Button
                variant="secondary"
                onClick={() => setEditing(true)}
                icon={<Pencil className="h-4 w-4" aria-hidden />}
              >
                Edit
              </Button>
            )}
            {edit && (
              <Button
                variant="secondary"
                onClick={runTest}
                loading={busy === 'test'}
                icon={<Network className="h-4 w-4" aria-hidden />}
              >
                Test connectivity
              </Button>
            )}
            {edit && a.status === 'draft' && (
              <Button onClick={publish} loading={busy === 'publish'} icon={<Rocket className="h-4 w-4" aria-hidden />}>
                Publish
              </Button>
            )}
            {canAny('policies:write', 'policies:request') && a.status !== 'decommissioned' && (
              <ButtonLink to={policyLink} variant="secondary" icon={<ShieldPlus className="h-4 w-4" aria-hidden />}>
                {can('policies:write') ? 'Add policy' : 'Request a policy'}
              </ButtonLink>
            )}
          </>
        }
      >
        <div className="mt-3 flex flex-wrap gap-2">
          <AppStatusBadge status={a.status} />
          <SensitivityBadge value={a.sensitivity} />
          <Badge>{APP_TYPE_LABEL[a.app_type]}</Badge>
          <AppHealthBadge health={a.health_status} healthyConnectors={a.connectorHealthy ? 1 : 0} />
        </div>
      </PageHeader>
      {edit && (
        <EditAppModal
          app={a}
          open={editing}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setTest(null);
            void q.reload();
          }}
        />
      )}

      {test && (
        <Notice
          tone={test.ok ? 'success' : test.untested ? 'warning' : 'danger'}
          title={test.ok ? 'Connectivity test passed' : test.untested ? 'Not tested yet' : 'Connectivity test failed'}
        >
          {test.message}
        </Notice>
      )}
      {a.status === 'published' &&
        a.policies.filter((p) => p.effect === 'allow' && p.enabled && p.mode === 'enforce').length === 0 && (
          <Notice tone="warning" title="Nobody can access this app yet">
            No enabled, enforced allow policy covers it (default deny; monitor mode only watches).{' '}
            <Link className="link" to={policyLink}>
              {can('policies:write') ? 'Create a policy' : 'Request a policy'}
            </Link>
            .
          </Notice>
        )}

      <Tabs
        idBase="app"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'access', label: 'Who has access' },
          { id: 'policies', label: 'Policies', count: a.policies.length },
          ...(canAny('audit:read', 'audit:read:owned') ? [{ id: 'logs', label: 'Access log' }] : []),
          { id: 'requests', label: 'Policy requests', count: pending },
        ]}
      />

      {tab === 'overview' && (
        <TabPanel id="overview" idBase="app" className="grid gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader title="Configuration" />
            <CardBody>
              <KeyValue
                items={[
                  [
                    'Internal address',
                    <code key="i" className="font-mono">
                      {a.internal_host}:{a.internal_port}
                    </code>,
                  ],
                  ['Protocol', a.protocol],
                  [
                    'App address',
                    <code key="p" className="font-mono">
                      {a.launchUrl ?? a.public_alias}
                    </code>,
                  ],
                  ['Owner', a.owner_name ? `${a.owner_name} (${a.owner_email})` : '—'],
                  ['Environment', a.environment],
                  [
                    'Sensitivity guardrails',
                    a.guardrail === null
                      ? 'Off (Settings)'
                      : describeGuardrail(a.guardrail ?? DEFAULT_GUARDRAILS[a.sensitivity]).join(' · '),
                  ],
                  [
                    'Last health check',
                    a.last_health_check_at ? `${a.health_status} · ${timeAgo(a.last_health_check_at)}` : 'Never tested',
                  ],
                  ['Signing secret version', `v${a.secret_version}`],
                  ['Created', formatDateTime(a.created_at)],
                ]}
              />
            </CardBody>
          </Card>
          <Card>
            <CardHeader
              title={<Term tip={GLOSSARY.connectorGroup}>Connector group</Term>}
              description={a.connector_group_name ?? 'None assigned'}
              actions={
                a.connectorHealthy ? (
                  <Badge tone="success" dot>
                    Healthy
                  </Badge>
                ) : (
                  <Badge tone="danger" dot>
                    Unavailable
                  </Badge>
                )
              }
            />
            {a.connectors.length === 0 ? (
              <EmptyState
                title="No connectors"
                description="Deploy a connector into this group so users can reach the app."
                action={
                  can('connectors:write') && (
                    <ButtonLink size="sm" to="/admin/connectors">
                      Deploy connector
                    </ButtonLink>
                  )
                }
              />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {a.connectors.map((c) => (
                  <li key={c.id} className="flex items-center gap-2 px-5 py-2.5">
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{c.name}</p>
                      <p className="text-xs text-slate-500">
                        Heartbeat {timeAgo(c.last_heartbeat_at)}
                        {c.version ? ` · v${c.version}` : ''}
                      </p>
                    </div>
                    <ConnectorStatusBadge status={c.status} />
                  </li>
                ))}
              </ul>
            )}
          </Card>
          {a.status === 'published' && canAny('settings:write', 'policies:write') && (
            <EmergencyModeCard appId={a.id} appName={a.name} />
          )}
          <SignInCard app={a} editable={edit} />
          {!a.mcp && (
            <PasskeyEachTimeCard
              app={a}
              editable={edit}
              loosen={can('apps:write') || a.status === 'draft'}
              onChange={() => void q.reload()}
            />
          )}
          <AccessRequestsCard
            app={a}
            editable={edit}
            widen={can('apps:write') || a.status === 'draft'}
            onChange={() => void q.reload()}
          />
          {edit && (
            <Card className="lg:col-span-3">
              <CardHeader title="Danger zone" description="Sensitive operations for this application." />
              <CardBody className="flex flex-wrap gap-3">
                <Button
                  variant="secondary"
                  onClick={() => setConfirm('rotate')}
                  icon={<KeyRound className="h-4 w-4" aria-hidden />}
                >
                  Rotate signing secret
                </Button>
                <Button
                  variant="danger"
                  onClick={() => setConfirm('decommission')}
                  icon={<Power className="h-4 w-4" aria-hidden />}
                >
                  Decommission app
                </Button>
              </CardBody>
            </Card>
          )}
        </TabPanel>
      )}

      {tab === 'access' && (
        <TabPanel id="access" idBase="app">
          <div className="space-y-6">
            <RemovedAccessCard appId={a.id} onChange={() => void access.reload()} />
            <Card>
              <CardHeader
                title="Who has access"
                description={access.data?.note ?? 'Users entitled by an enabled, enforced allow policy.'}
              />
              {access.error ? (
                <div className="p-4">
                  <ErrorBanner error={access.error} onRetry={access.reload} />
                </div>
              ) : null}
              {access.error && !access.data ? null : access.loading && !access.data ? (
                <SkeletonRows cols={3} />
              ) : (access.data?.items.length ?? 0) === 0 ? (
                <EmptyState
                  title="Nobody is entitled yet"
                  description="Create an allow policy that covers this app."
                  action={
                    canAny('policies:write', 'policies:request') && (
                      <ButtonLink to={policyLink} size="sm">
                        {can('policies:write') ? 'Create policy' : 'Request a policy'}
                      </ButtonLink>
                    )
                  }
                />
              ) : (
                <Table caption="Entitled users">
                  <THead>
                    <tr>
                      <TH>User</TH>
                      <TH>Via policies</TH>
                      <TH>Conditions</TH>
                    </tr>
                  </THead>
                  <TBody>
                    {access.data!.items.map((u) => (
                      <TR key={u.userId}>
                        <TD>
                          <p className="font-medium">{u.displayName}</p>
                          <p className="text-xs text-slate-500">{u.email}</p>
                        </TD>
                        <TD>
                          <div className="flex flex-wrap gap-1">
                            {u.viaPolicies.map((p) => (
                              <Link key={p.id} to={`/admin/policies/${p.id}`}>
                                <Badge tone="accent">{p.name}</Badge>
                              </Link>
                            ))}
                          </div>
                        </TD>
                        <TD>
                          {u.conditional || a.guardrail !== null ? (
                            <Badge tone="warning">Conditional (MFA / device…)</Badge>
                          ) : (
                            <Badge tone="success">Unconditional</Badge>
                          )}
                          {u.sometimesDeniedBy?.length ? (
                            <p className="mt-1 text-xs text-slate-500">
                              Sometimes refused by {u.sometimesDeniedBy.map((p) => p.name).join(', ')}
                            </p>
                          ) : null}
                        </TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              )}
            </Card>
          </div>
        </TabPanel>
      )}

      {tab === 'policies' && (
        <TabPanel id="policies" idBase="app">
          <Card>
            <CardHeader
              title="Policies covering this app"
              description="Including tenant-wide policies and sensitivity-tier policies."
            />
            {a.policies.length === 0 ? (
              <EmptyState title="No policies" description="Nobody can access this app until a policy allows it." />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {a.policies.map((p) => (
                  <li key={p.id} className="px-5 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        to={`/admin/policies/${p.id}`}
                        className="font-medium hover:text-indigo-700 dark:hover:text-indigo-300"
                      >
                        {p.name}
                      </Link>
                      <Badge tone={p.effect === 'allow' ? 'success' : 'danger'}>{p.effect}</Badge>
                      {p.mode === 'monitor' && (
                        <Badge tone="info" title={GLOSSARY.monitorMode}>
                          Monitor mode
                        </Badge>
                      )}
                      {!p.enabled && <Badge>Disabled</Badge>}
                    </div>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{p.summary}</p>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </TabPanel>
      )}

      {tab === 'logs' && (
        <TabPanel id="logs" idBase="app">
          <Card>
            <CardHeader
              title="Access log"
              description={`${logs.data?.nextCursor ? 'The latest 100 events: access decisions, sessions and changes' : 'Every access decision, session and change'} for this app.`}
              actions={
                can('audit:read') && (
                  <Link className="link text-sm" to={`/admin/audit?targetId=${a.id}`}>
                    Open in audit log
                  </Link>
                )
              }
            />
            {logs.error ? (
              <div className="p-4">
                <ErrorBanner error={logs.error} onRetry={logs.reload} />
              </div>
            ) : null}
            {logs.error && !logs.data ? null : logs.loading && !logs.data ? (
              <SkeletonRows />
            ) : (logs.data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No events yet" description="Events appear when users try to open the app." />
            ) : (
              <Table caption="Access log">
                <THead>
                  <tr>
                    <TH>When</TH>
                    <TH>Event</TH>
                    <TH>Who</TH>
                    <TH>Result</TH>
                    <TH>Reason</TH>
                  </tr>
                </THead>
                <TBody>
                  {logs.data!.items.map((e) => (
                    <TR key={e.id}>
                      <TD className="whitespace-nowrap text-slate-500" title={formatDateTime(e.occurred_at)}>
                        {timeAgo(e.occurred_at)}
                      </TD>
                      <TD className="whitespace-nowrap font-medium">{auditActionLabel(e.action)}</TD>
                      <TD>{e.actor_label ?? 'system'}</TD>
                      <TD>
                        <ResultBadge result={e.result} />
                      </TD>
                      <TD className="max-w-md text-xs text-slate-600 dark:text-slate-400">
                        <span className="line-clamp-2 whitespace-pre-wrap">{e.reason ?? '—'}</span>
                      </TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            )}
          </Card>
        </TabPanel>
      )}

      {tab === 'requests' && (
        <TabPanel id="requests" idBase="app">
          <Card>
            <CardHeader
              title="Pending policy requests"
              description="Requests from application owners wait for a security admin's approval."
            />
            {pending === 0 ? (
              <EmptyState
                title="No pending requests"
                description={
                  can('policies:write')
                    ? 'Requests from app owners for this app will appear here.'
                    : 'Use "Request a policy" to ask for access changes.'
                }
              />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {a.pendingPolicyRequests.map((p) => (
                  <li key={p.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                    <div className="min-w-0 flex-1">
                      <Link to={`/admin/policies/${p.id}`} className="font-medium hover:text-indigo-700">
                        {p.name}
                      </Link>
                      <p className="text-xs text-slate-500">
                        Requested {p.requestedBy ? `by ${p.requestedBy} ` : ''}
                        {timeAgo(p.created_at)}
                        {p.description ? ` · ${p.description}` : ''}
                      </p>
                      {p.summary && (
                        <p className="mt-1 text-sm">
                          <span className="text-slate-500">What it does: </span>
                          {p.summary}
                        </p>
                      )}
                    </div>
                    {can('policies:write') ? (
                      <>
                        <Button size="sm" onClick={() => verdict(p.id, 'approve')} loading={busy === `approve-${p.id}`}>
                          Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => verdict(p.id, 'reject')}
                          loading={busy === `reject-${p.id}`}
                        >
                          Reject
                        </Button>
                      </>
                    ) : (
                      <>
                        <Badge tone="info">Awaiting approval</Badge>
                        {p.created_by === session?.user?.id && (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={async () => {
                              try {
                                await http.del(`/api/policies/${p.id}`);
                                toast.success('Request withdrawn');
                                await q.reload();
                              } catch (e) {
                                toast.error(e);
                              }
                            }}
                          >
                            Withdraw
                          </Button>
                        )}
                      </>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </TabPanel>
      )}

      <ConfirmDialog
        open={confirm === 'rotate'}
        onClose={() => setConfirm(null)}
        title="Rotate signing secret?"
        tone="primary"
        confirmLabel="Rotate secret"
        description="DNB signs with the new secret from this moment. An app that checks the X-DNB-Signature header refuses everyone until its configuration has the new secret, so have it open, ready to change."
        onConfirm={async () => {
          try {
            const r = await http.post<{ signingSecret: string; version: number; note: string }>(
              `/api/apps/${id}/rotate-secret`,
            );
            setSecret(r);
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <Modal
        open={!!secret}
        shownOnce
        onClose={() => setSecret(null)}
        title={`Signing secret (v${secret?.version ?? ''})`}
        footer={<Button onClick={() => setSecret(null)}>I've stored it safely</Button>}
      >
        {secret && (
          <div className="space-y-3">
            <Notice tone="warning" title="Shown only once">
              {secret.note}
            </Notice>
            <SecretField value={secret.signingSecret} label="Signing secret" />
          </div>
        )}
      </Modal>
      <ConfirmDialog
        open={confirm === 'decommission'}
        onClose={() => setConfirm(null)}
        title={`Decommission ${a.name}?`}
        confirmLabel="Decommission"
        requireText={a.name}
        description="The app is removed from the portal and every active session ends immediately. This can't be undone from the console."
        onConfirm={async () => {
          try {
            const r = await http.post<{ sessionsEnded: number }>(`/api/apps/${id}/decommission`, {
              confirmName: a.name,
            });
            toast.success(`${a.name} decommissioned`, `${r.sessionsEnded} session(s) ended.`);
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
