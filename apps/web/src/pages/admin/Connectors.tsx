import { useEffect, useRef, useState } from 'react';
import { CheckCircle2, Cpu, Loader2, Network, Plus, Rocket, Trash2 } from 'lucide-react';
import { api, http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { CONNECTOR_STATUS_LABEL, CONNECTOR_STATUS_TONE, GLOSSARY } from '../../lib/labels';
import { formatHour, timeAgo } from '../../lib/format';
import type { ConnectorGroup, ConnectorLite, EnrollmentToken } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  SkeletonCards,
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
import { ConnectorStatusBadge, ErrorBanner, Notice, PageHeader, StaleNote } from '../../components/common';

/** Re-render every second so "12s ago" labels stay fresh. */
function useNow(ms = 1000) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

function DeployFlow({
  open,
  onClose,
  groups,
  initialGroupId,
  onChanged,
}: {
  open: boolean;
  onClose: () => void;
  groups: ConnectorGroup[];
  initialGroupId?: string;
  onChanged: () => void;
}) {
  const toast = useToast();
  const [groupId, setGroupId] = useState('');
  const [newName, setNewName] = useState('');
  const [newLoc, setNewLoc] = useState('');
  const [err, setErr] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [token, setToken] = useState<
    (EnrollmentToken & { issuedAt: number; groupId: string; groupName: string }) | null
  >(null);
  const [tab, setTab] = useState('docker');
  const [replicas, setReplicas] = useState('1');
  const [connected, setConnected] = useState<ConnectorLite | null>(null);
  /** Connectors that came online since, and how many are to come: the command is needed until the last one runs. */
  const [online, setOnline] = useState(0);
  const wanted = Number(replicas) || 1;
  const known = useRef<Set<string>>(new Set());
  const now = useNow();

  useEffect(() => {
    if (!open) return;
    setGroupId(initialGroupId ?? groups[0]?.id ?? '__new');
    setToken(null);
    setConnected(null);
    setOnline(0);
    setErr({});
    setNewName('');
    setNewLoc('');
    setTab('docker');
    setReplicas('1');
    // Reset the dialog each time it opens, not when the group list reloads
  }, [open]);

  // Poll every 3s for a new healthy connector in the group.
  useEffect(() => {
    if (!open || !token || online >= wanted) return;
    const t = setInterval(async () => {
      try {
        const r = await api<{ items: ConnectorGroup[] }>('/api/connector-groups', { background: true });
        const g = r.items.find((x) => x.id === token.groupId);
        const fresh = g?.connectors.filter((c) => !known.current.has(c.id) && c.status === 'healthy') ?? [];
        if (fresh.length > online) {
          setConnected(fresh[0]!);
          setOnline(fresh.length);
          onChanged();
        }
      } catch {
        /* keep polling */
      }
    }, 3000);
    return () => clearInterval(t);
  }, [open, token, online, wanted, onChanged]);

  const issue = async () => {
    setErr({});
    setBusy(true);
    try {
      let gid = groupId;
      let gname = groups.find((g) => g.id === groupId)?.name ?? '';
      if (groupId === '__new') {
        if (!newName.trim()) {
          setErr({ name: 'Enter a name for the new group.' });
          setBusy(false);
          return;
        }
        const r = await http.post<{ id: string }>('/api/connector-groups', {
          name: newName.trim(),
          location: newLoc.trim(),
        });
        gid = r.id;
        gname = newName.trim();
        onChanged();
        // The group exists now: a retry (e.g. the token request failed) must reuse it, not create it again.
        setGroupId(r.id);
      }
      known.current = new Set(groups.find((g) => g.id === gid)?.connectors.map((c) => c.id) ?? []);
      const t = await http.post<EnrollmentToken>(`/api/connector-groups/${gid}/enrollment-token`, {
        replicas: Number(replicas),
      });
      setToken({ ...t, issuedAt: Date.now(), groupId: gid, groupName: gname });
    } catch (e) {
      if (isApiError(e) && e.code === 'CONFLICT') setErr({ name: e.message });
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };

  const expiresAt = token ? token.issuedAt + token.expiresInMinutes * 60_000 : 0;
  const minsLeft = token ? Math.max(0, Math.ceil((expiresAt - now) / 60_000)) : 0;

  return (
    <Modal
      open={open}
      onClose={onClose}
      shownOnce={!!token && online < wanted}
      size="xl"
      title="Deploy a connector"
      description="Connectors run inside your private network and only make outbound connections."
      footer={
        token ? (
          <Button onClick={onClose}>{connected ? 'Done' : 'Close'}</Button>
        ) : (
          <>
            <Button variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button onClick={issue} loading={busy} icon={<Rocket className="h-4 w-4" aria-hidden />}>
              Generate install command
            </Button>
          </>
        )
      }
    >
      {!token ? (
        <div className="space-y-4">
          <Field
            label={
              <>
                Which <Term tip={GLOSSARY.connectorGroup}>connector group</Term>?
              </>
            }
            hint="Put connectors that sit in the same network in the same group."
          >
            <Select
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              options={[
                ...groups.map((g) => ({ value: g.id, label: `${g.name}${g.location ? ` (${g.location})` : ''}` })),
                { value: '__new', label: '+ Create a new group' },
              ]}
            />
          </Field>
          {groupId === '__new' && (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Group name" required error={err.name}>
                <Input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="AWS us-east-1" />
              </Field>
              <Field label="Location (optional)">
                <Input value={newLoc} onChange={(e) => setNewLoc(e.target.value)} placeholder="Virginia, US" />
              </Field>
            </div>
          )}
          <Field
            label="How many connectors will you start with this token?"
            hint="Each one registers once. Two or more keep apps reachable while one restarts (the Kubernetes and Helm commands start that many)."
          >
            <Select
              value={replicas}
              onChange={(e) => setReplicas(e.target.value)}
              options={[
                { value: '1', label: '1 (one Docker container)' },
                { value: '2', label: '2 (high availability)' },
                { value: '3', label: '3' },
              ]}
            />
          </Field>
          <Notice>
            We'll generate an <Term tip={GLOSSARY.enrollmentToken}>enrollment token</Term> valid for 1 hour, for exactly
            that many registrations, plus ready-to-run install commands. It replaces an unused command made for this
            group before.
          </Notice>
        </div>
      ) : (
        <div className="space-y-5">
          {connected ? (
            <Notice
              tone="success"
              icon={<CheckCircle2 className="h-5 w-5" />}
              title={`Connector "${connected.name}" is online`}
            >
              It registered with <strong>{token.groupName}</strong> and is sending heartbeats. Apps in this group are
              now reachable.
            </Notice>
          ) : (
            <div
              className="flex items-center gap-3 rounded-xl border border-indigo-200 bg-indigo-50 p-4 text-sm text-indigo-900 dark:border-indigo-500/30 dark:bg-indigo-500/10 dark:text-indigo-100"
              role="status"
              aria-live="polite"
            >
              <Loader2 className="h-5 w-5 shrink-0 animate-spin" aria-hidden />
              <div>
                <p className="font-semibold">Waiting for connector…</p>
                <p>Run one of the commands below. This updates automatically when the connector checks in.</p>
              </div>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-slate-600 dark:text-slate-400">
              Token for <strong>{token.groupName}</strong>
            </span>
            <Badge tone={minsLeft > 10 ? 'info' : minsLeft > 0 ? 'warning' : 'danger'}>
              {minsLeft > 0
                ? `Expires in ${minsLeft} min (at ${formatHour(expiresAt)})`
                : 'Expired — generate a new one'}
            </Badge>
            <Badge>
              {token.maxRegistrations === 1 ? 'Single use' : `For up to ${token.maxRegistrations} connectors`}
            </Badge>
          </div>
          <div>
            <Tabs
              idBase="deploy"
              value={tab}
              onChange={setTab}
              tabs={[
                { id: 'docker', label: 'Docker' },
                { id: 'kubernetes', label: 'Kubernetes' },
                { id: 'helm', label: 'Helm' },
                { id: 'local', label: 'Local dev' },
              ]}
            />
            <TabPanel id={tab} idBase="deploy" className="pt-4">
              {tab === 'docker' && (
                <>
                  <CodeBlock code={token.docker} label="Docker" />
                  {token.token && (
                    <CodeBlock className="mt-3" code={token.token} label="Only the token, for Docker Compose" />
                  )}
                </>
              )}
              {tab === 'kubernetes' && <CodeBlock code={token.kubernetes} label="kubectl apply -f connector.yaml" />}
              {tab === 'helm' && <CodeBlock code={token.helm} label="Helm" />}
              {tab === 'local' && (
                <>
                  <CodeBlock code={token.local} label="From the repository root" />
                  <p className="mt-2 text-xs text-slate-500">
                    Runs the connector simulator locally — handy for demos and development.
                  </p>
                </>
              )}
            </TabPanel>
          </div>
          <div>
            <h3 className="text-sm font-semibold">Network requirements</h3>
            <ul className="mt-2 space-y-1.5">
              {token.networkRequirements.map((r) => (
                <li key={r} className="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-300">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" aria-hidden />
                  {r}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </Modal>
  );
}

export default function ConnectorsPage() {
  useDocumentTitle('Connectors');
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<{ items: ConnectorGroup[] }>('/api/connector-groups', undefined, { pollMs: 10_000 });
  const now = useNow(5000);
  const [deploy, setDeploy] = useState<{ open: boolean; groupId?: string }>({ open: false });
  const [revoke, setRevoke] = useState<ConnectorLite | null>(null);
  const [delGroup, setDelGroup] = useState<ConnectorGroup | null>(null);
  const groups = q.data?.items ?? [];
  const all = groups.flatMap((g) => g.connectors.map((c) => ({ ...c, groupName: g.name })));
  const canWrite = can('connectors:write');

  return (
    <div className="space-y-6">
      <PageHeader
        title="Connectors"
        description={
          <>
            Lightweight agents in your private networks. Apps are reached through a{' '}
            <Term tip={GLOSSARY.connectorGroup}>connector group</Term>; run two or more per group for high availability.
          </>
        }
        actions={
          canWrite && (
            <Button onClick={() => setDeploy({ open: true })} icon={<Plus className="h-4 w-4" aria-hidden />}>
              Deploy connector
            </Button>
          )
        }
      />
      {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}
      <StaleNote since={q.staleSince} />

      {q.loading && !q.data ? (
        <SkeletonCards count={3} />
      ) : groups.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Network className="h-6 w-6" />}
            title="No connectors yet"
            description="Deploy a connector to connect private applications. It runs in your network and only makes outbound connections."
            action={canWrite && <Button onClick={() => setDeploy({ open: true })}>Deploy connector</Button>}
          />
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {groups.map((g) => {
            const healthy = g.connectors.filter((c) => c.status === 'healthy').length;
            return (
              <Card key={g.id} className="flex flex-col">
                <div className="flex items-start gap-3 p-5">
                  <span
                    className="rounded-lg bg-slate-100 p-2 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
                    aria-hidden
                  >
                    <Cpu className="h-5 w-5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <h2 className="truncate font-semibold">{g.name}</h2>
                    <p className="truncate text-sm text-slate-500">
                      {g.location || g.description || 'No location set'}
                    </p>
                  </div>
                  <Badge tone={CONNECTOR_STATUS_TONE[g.health] ?? 'neutral'} dot>
                    {CONNECTOR_STATUS_LABEL[g.health] ?? g.health}
                  </Badge>
                </div>
                <dl className="grid grid-cols-2 gap-2 border-t border-slate-100 px-5 py-3 text-sm dark:border-slate-800">
                  <div>
                    <dt className="text-slate-500">Connectors</dt>
                    <dd className="font-semibold tabular-nums">
                      {healthy}/{g.connectors.length} healthy
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500">Applications</dt>
                    <dd className="font-semibold tabular-nums">{g.app_count}</dd>
                  </div>
                </dl>
                {g.health !== 'healthy' && (
                  <p className="px-5 pb-3 text-xs text-amber-700 dark:text-amber-300">
                    {g.connectors.length === 0
                      ? 'No connectors deployed — apps in this group are unreachable.'
                      : g.health === 'degraded'
                        ? 'Some connectors are unhealthy: reduced redundancy.'
                        : 'All connectors are offline — apps are unreachable.'}
                  </p>
                )}
                {g.connectors.length === 1 && g.health === 'healthy' && (
                  <p className="px-5 pb-3 text-xs text-slate-500">Tip: add a second connector for high availability.</p>
                )}
                {canWrite && (
                  <div className="mt-auto flex gap-2 border-t border-slate-100 px-5 py-3 dark:border-slate-800">
                    <Button size="sm" variant="subtle" onClick={() => setDeploy({ open: true, groupId: g.id })}>
                      Add connector
                    </Button>
                    {g.app_count === 0 && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setDelGroup(g)}
                        icon={<Trash2 className="h-3.5 w-3.5" aria-hidden />}
                      >
                        Delete
                      </Button>
                    )}
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}

      {groups.length > 0 && (
        <Card>
          <CardHeader
            title="All connectors"
            description="Heartbeats arrive every ~10 seconds. A connector that misses heartbeats is marked offline."
          />
          {all.length === 0 ? (
            <CardBody>
              <p className="text-sm text-slate-500">
                No connectors deployed yet. Click "Deploy connector" to generate install commands.
              </p>
            </CardBody>
          ) : (
            <Table caption="Connectors">
              <THead>
                <tr>
                  <TH>Name</TH>
                  <TH>Group</TH>
                  <TH>Status</TH>
                  <TH>Last heartbeat</TH>
                  <TH>Version</TH>
                  <TH>Host</TH>
                  {canWrite && (
                    <TH>
                      <span className="sr-only">Actions</span>
                    </TH>
                  )}
                </tr>
              </THead>
              <TBody>
                {all.map((c) => (
                  <TR key={c.id}>
                    <TD className="font-medium">{c.name}</TD>
                    <TD>{c.groupName}</TD>
                    <TD>
                      <ConnectorStatusBadge status={c.status} />
                    </TD>
                    <TD className="whitespace-nowrap tabular-nums text-slate-500">
                      {timeAgo(c.last_heartbeat_at, now)}
                    </TD>
                    <TD>{c.version ?? '—'}</TD>
                    <TD className="text-slate-500">
                      {c.hostname ?? '—'}
                      {c.metrics?.ownList === 0 && (
                        <span
                          className="block text-xs"
                          title="Without DNB_ALLOWED_TARGETS it reaches every address that DNB names."
                        >
                          No target list of its own
                        </span>
                      )}
                    </TD>
                    {canWrite && (
                      <TD className="text-right">
                        <Button size="sm" variant="ghost" onClick={() => setRevoke(c)}>
                          Revoke
                        </Button>
                      </TD>
                    )}
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </Card>
      )}

      <DeployFlow
        open={deploy.open}
        groups={groups}
        initialGroupId={deploy.groupId}
        onClose={() => setDeploy({ open: false })}
        onChanged={() => void q.reload()}
      />
      <ConfirmDialog
        open={!!revoke}
        onClose={() => setRevoke(null)}
        title={`Revoke ${revoke?.name ?? ''}?`}
        confirmLabel="Revoke connector"
        description="Its credential is invalidated immediately and it disconnects. Apps stay reachable only if another healthy connector is in the group."
        onConfirm={async () => {
          try {
            await http.del(`/api/connectors/${revoke!.id}`);
            toast.success('Connector revoked');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!delGroup}
        onClose={() => setDelGroup(null)}
        title={`Delete ${delGroup?.name ?? ''}?`}
        confirmLabel="Delete group"
        requireText={delGroup?.name}
        description="Any connectors in this group are revoked."
        onConfirm={async () => {
          try {
            await http.del(`/api/connector-groups/${delGroup!.id}`);
            toast.success('Connector group deleted');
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
