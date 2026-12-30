import { useState, type FormEvent } from 'react';
import { emptyMcp, McpRulesEditor, toMcpRules, type McpForm } from '../../components/McpRulesEditor';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { UserSelect } from '../../components/UserPicker';
import { KeyRound, Plus, ShieldCheck } from 'lucide-react';
import { TrustedPlatforms, type Credential } from '../../components/TrustedPlatforms';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { AppRow } from '../../lib/types';
import { toDraft } from '../../lib/policyDraft';
import type { Policy } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  Switch,
  useToast,
} from '../../components/ui';
import { ErrorBanner, FieldGroup, KeyValue, Notice, PageHeader } from '../../components/common';
import { MultiSelect } from '../../components/MultiSelect';
import { SecretReveal, type NewCredential } from './Agents';

interface Detail {
  allSuspended?: boolean;
  unusual?: string;
  id: string;
  name: string;
  description: string;
  kind: string;
  status: 'active' | 'disabled';
  disabled_reason: string | null;
  token_ttl_seconds: number;
  require_dpop?: boolean;
  last_used_at: string | null;
  created_at: string;
  credentials: Credential[];
  owner_user_id?: string | null;
  delegations: {
    id: string;
    user_email: string;
    applications: string[];
    actions: string[];
    note: string;
    expires_at: string;
    revoked_at: string | null;
  }[];
  policies: {
    id: string;
    name: string;
    effect: string;
    enabled: boolean;
    description: string;
    allAgents?: boolean;
    otherAgents?: number;
  }[];
  activity: {
    occurred_at: string;
    action: string;
    result: string;
    reason: string | null;
    target_label: string | null;
    details: { method?: string; path?: string; onBehalfOf?: string } | null;
  }[];
}
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

/** The server names the exact entry (….pathPrefixes.1): shown at the field that holds the whole list. */
const under = (errors: Record<string, string>, at: string) =>
  Object.entries(errors).find(([k]) => k === at || k.startsWith(`${at}.`))?.[1];

/** A focused builder for the common agent policy: which apps, which API surface, how fast, delegated or not. */
function AccessRuleModal({
  agent,
  open,
  onClose,
  onDone,
}: {
  agent: Detail;
  open: boolean;
  onClose: () => void;
  onDone: () => void;
}) {
  const toast = useToast();
  const apps = useApiQuery<{ items: AppRow[] }>(open ? '/api/apps' : null, { limit: 500 });
  const [f, setF] = useState({
    apps: [] as string[],
    methods: ['GET'],
    paths: '',
    ips: '',
    rpm: '120',
    delegatedOnly: false,
    logAll: true,
    approval: false,
  });
  const [mcpForm, setMcpForm] = useState<McpForm>(emptyMcp);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  // Methods and paths describe HTTP: on an SSH, database or other TCP app such a rule would never match.
  const chosen = (apps.data?.items ?? []).filter((a) => f.apps.includes(a.id));
  const tcpOnly = chosen.length > 0 && chosen.every((a) => a.app_type !== 'web');
  const mcpOnly = chosen.length > 0 && chosen.every((a) => a.mcp);
  const otherRules = agent.policies.filter((p) => p.enabled && p.effect === 'allow').length;
  const mixed = (!tcpOnly && chosen.some((a) => a.app_type !== 'web')) || (!mcpOnly && chosen.some((a) => a.mcp));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (mixed) {
      setErrors({
        apps: 'Web apps, MCP servers and TCP apps (SSH, databases…) need separate rules: methods and paths apply to web apps, tools to MCP servers.',
      });
      return;
    }
    if (!f.apps.length) {
      setErrors({ apps: 'Choose at least one application.' });
      return;
    }
    // No methods would mean "any method" to the engine: never what unticking every box intends.
    if (!tcpOnly && !mcpOnly && !f.methods.length) {
      setErrors({ methods: 'Choose at least one HTTP method.' });
      return;
    }
    const mcp = mcpOnly ? toMcpRules(mcpForm) : null;
    if (mcp && 'error' in mcp) {
      setErrors({ mcp: mcp.error });
      return;
    }
    const pathPrefixes = f.paths
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    const sourceIpRanges = f.ips
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    if (f.rpm.trim() && !(Number.isInteger(Number(f.rpm)) && Number(f.rpm) >= 1)) {
      setErrors({ rpm: 'A whole number from 1, or empty.' });
      return;
    }
    setBusy(true);
    try {
      await http.post('/api/policies', {
        name: `${agent.name} → ${f.apps.length} app${f.apps.length > 1 ? 's' : ''}`,
        effect: 'allow',
        subjects: { agents: [agent.id] },
        targets: { applications: f.apps },
        // MCP: every message is a POST (GET for the server's event stream, DELETE to end a session); the tools decide.
        conditions: {
          ...(tcpOnly
            ? {}
            : {
                apiRules: {
                  methods: mcpOnly ? ['GET', 'POST', 'DELETE'] : f.methods,
                  ...(pathPrefixes.length && !mcpOnly ? { pathPrefixes } : {}),
                },
              }),
          ...(sourceIpRanges.length ? { sourceIpRanges } : {}),
          ...(f.delegatedOnly ? { delegatedOnly: true } : {}),
        },
        obligations: {
          requestsPerMinute: Number(f.rpm) || undefined,
          logRequests: f.logAll ? 'all' : 'writes',
          ...(f.approval && !tcpOnly ? { approval: 'writes' } : {}),
          ...(mcp && 'rules' in mcp ? { mcp: mcp.rules } : {}),
        },
      });
      toast.success('Access rule created', "It applies to the agent's next request.");
      onDone();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={`Give ${agent.name} access`}
      description="Agents get exactly this API surface: nothing else, and never critical apps unless named here."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="rule-form" loading={busy}>
            Create rule
          </Button>
        </>
      }
    >
      <form id="rule-form" onSubmit={submit} className="space-y-4" noValidate>
        <FieldGroup legend="Applications" error={errors.apps}>
          <MultiSelect
            label="Applications"
            value={f.apps}
            onChange={(v) => setF({ ...f, apps: v })}
            invalid={!!errors.apps}
            options={(apps.data?.items ?? [])
              .filter((a) => a.status !== 'decommissioned')
              .map((a) => ({ value: a.id, label: a.name, hint: `${a.sensitivity} · ${a.app_type}` }))}
          />
        </FieldGroup>
        {mcpOnly ? (
          <>
            <FieldGroup legend="Tools on the MCP server">
              <McpRulesEditor
                value={mcpForm}
                onChange={setMcpForm}
                error={errors.mcp ?? under(errors, 'obligations.mcp')}
              />
            </FieldGroup>
            {otherRules > 0 && (
              <Notice tone="warning">
                {agent.name} has {otherRules === 1 ? 'another rule' : `${otherRules} other rules`} already. On an MCP
                server the tools come from the one rule that lets the agent in (the lowest priority number), not from
                all of them: if another rule also covers this server, its tools apply instead. Keep one rule per agent
                and MCP server.
              </Notice>
            )}
            <Notice>
              Acting for a person? That person needs to be allowed this server too (a person rule naming it), although
              people can't open an MCP server themselves.
            </Notice>
          </>
        ) : tcpOnly ? (
          <Notice>
            This gives the agent TCP connections to {chosen.length === 1 ? 'this app' : 'these apps'}; HTTP methods and
            paths don't apply.
          </Notice>
        ) : (
          <>
            <FieldGroup
              legend="HTTP methods"
              hint="GET/HEAD are reads; anything else is a write."
              error={errors.methods}
            >
              <div className="flex flex-wrap gap-3">
                {METHODS.map((m) => (
                  <label key={m} className="inline-flex items-center gap-1.5 text-sm">
                    <input
                      type="checkbox"
                      checked={f.methods.includes(m)}
                      onChange={(e) =>
                        setF({ ...f, methods: e.target.checked ? [...f.methods, m] : f.methods.filter((x) => x !== m) })
                      }
                    />
                    {m}
                  </label>
                ))}
              </div>
            </FieldGroup>
            <Field
              label="Allowed path prefixes"
              hint="Space- or comma-separated, e.g. /api/tickets /api/search. Empty = every path."
              error={under(errors, 'conditions.apiRules.pathPrefixes')}
            >
              <Input
                value={f.paths}
                onChange={(e) => setF({ ...f, paths: e.target.value })}
                placeholder="/api/tickets"
              />
            </Field>
          </>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label="Source networks (CIDR)"
            hint="Optional, e.g. 10.20.0.0/16"
            error={under(errors, 'conditions.sourceIpRanges')}
          >
            {/* eslint-disable-next-line sonarjs/no-hardcoded-ip -- an example network in a form hint, not an address we use */}
            <Input value={f.ips} onChange={(e) => setF({ ...f, ips: e.target.value })} placeholder="10.20.0.0/16" />
          </Field>
          <Field
            label="Requests per minute"
            hint="Empty: only the general limit for agents (600, unless your operator changed it)."
            error={errors.rpm ?? errors['obligations.requestsPerMinute']}
          >
            <Input type="number" min={1} value={f.rpm} onChange={(e) => setF({ ...f, rpm: e.target.value })} />
          </Field>
        </div>
        <Switch
          checked={f.delegatedOnly}
          onChange={(v) => setF({ ...f, delegatedOnly: v })}
          label="Only on behalf of a user"
          description="The agent may act only with a user's delegation, bounded by that user's own access."
        />
        {!tcpOnly && (
          <Switch
            checked={f.approval}
            onChange={(v) => setF({ ...f, approval: v })}
            label="A person approves every change"
            description="The user the agent acts for sees each change in the portal and approves it before it is made. Reading isn't affected. Without a user, the agent can only read."
          />
        )}
        <Switch
          checked={f.logAll}
          onChange={(v) => setF({ ...f, logAll: v })}
          label="Log every request"
          description="Off: only writes and denials are written to the audit log."
        />
      </form>
    </Modal>
  );
}

/** Whom a rule on this page is about besides this agent; empty if nobody. */
const shared = (p: { allAgents?: boolean; otherAgents?: number }) =>
  p.allAgents
    ? 'it applies to all agents'
    : p.otherAgents
      ? `it also applies to ${p.otherAgents} other agent${p.otherAgents > 1 ? 's' : ''}`
      : '';

export default function AgentDetailPage() {
  const { id = '' } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<Detail>(`/api/agents/${id}`);
  const [rule, setRule] = useState(false);
  const [secret, setSecret] = useState<NewCredential | null>(null);
  const [disable, setDisable] = useState(false);
  const [remove, setRemove] = useState(false);
  const nav = useNavigate();
  const setOwner = async (ownerUserId: string) => {
    try {
      await http.patch(`/api/agents/${id}`, { ownerUserId });
      toast.success('New owner saved');
      await q.reload();
    } catch (e) {
      toast.error(e);
    }
  };
  const [ask, setAsk] = useState<{ title: string; text: string; label: string; go: () => Promise<void> } | null>(null);
  const [ownKey, setOwnKey] = useState<boolean | null>(null);
  const [revokeCred, setRevokeCred] = useState<string | null>(null);
  const d = q.data;
  useDocumentTitle(d?.name ?? 'Agent');
  const write = can('agents:write');
  const [ruleBusy, setRuleBusy] = useState<string | null>(null);
  const [removeRule, setRemoveRule] = useState<Detail['policies'][number] | null>(null);
  const [pauseRule, setPauseRule] = useState<Detail['policies'][number] | null>(null);
  // Pause/resume sends the FULL policy back (PATCH replaces the definition): every agent restriction is kept.
  const toggleRule = async (id: string, enabled: boolean) => {
    setRuleBusy(id);
    try {
      const p = await http.get<Policy & Record<string, unknown>>(`/api/policies/${id}`);
      await http.patch(`/api/policies/${id}`, { ...toDraft(p), enabled, version: p.version });
      toast.success(enabled ? 'Rule resumed' : 'Rule paused', "It applies to the agent's next request.");
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setRuleBusy(null);
    }
  };
  if (q.error && !d) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!d) return <Skeleton className="h-64" />;
  const secrets = d.credentials.filter((c) => !c.trust);
  const trusts = d.credentials.filter((c) => c.trust);
  const live = secrets.filter((c) => !c.revoked_at);
  // The last way in is not revoked by mistake: disabling the agent is for that.
  const more = live.length + trusts.filter((c) => !c.revoked_at).length > 1;
  return (
    <div className="space-y-6">
      <PageHeader
        title={d.name}
        description={d.description || (d.kind === 'ai_agent' ? 'AI agent' : 'Service account')}
        actions={
          write && (
            <>
              <Button variant="secondary" onClick={() => setRemove(true)}>
                Delete
              </Button>
              <Button variant={d.status === 'active' ? 'danger' : 'secondary'} onClick={() => setDisable(true)}>
                {d.status === 'active' ? 'Disable agent' : 'Enable agent'}
              </Button>
              <Button onClick={() => setRule(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
                Give access
              </Button>
            </>
          )
        }
      />
      <ConfirmDialog
        open={!!ask}
        onClose={() => setAsk(null)}
        title={ask?.title ?? ''}
        description={ask?.text}
        confirmLabel={ask?.label ?? 'Yes'}
        onConfirm={() => ask!.go()}
      />
      {d.allSuspended && (
        <Notice tone="danger" title="All agent access is suspended">
          The organization-wide kill switch is on (
          <Link className="link" to="/admin/agents">
            AI agents
          </Link>
          ): this agent can't do anything either until it is lifted.
        </Notice>
      )}
      {d.status === 'disabled' && (
        <Notice tone="danger" title="This agent is disabled">
          {d.disabled_reason ?? 'It cannot obtain tokens or reach any application.'}
        </Notice>
      )}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader title="Identity" />
          <CardBody>
            <KeyValue
              items={[
                [
                  'Status',
                  d.status === 'active' ? (
                    <Badge tone="success" dot>
                      Active
                    </Badge>
                  ) : (
                    <Badge tone="danger" dot>
                      Disabled
                    </Badge>
                  ),
                ],
                ['Token lifetime', `${Math.round(d.token_ttl_seconds / 60)} min`],
                ['Last used', d.last_used_at ? timeAgo(d.last_used_at) : 'never'],
                ['Created', formatDateTime(d.created_at)],
              ]}
            />
            {write && can('users:read') && (
              <Field
                label="Owner"
                className="mt-4"
                hint="Who answers for this agent. After a change, add a new credential and revoke the old one, which the earlier owner may know."
              >
                <UserSelect
                  value={d.owner_user_id ?? ''}
                  onChange={(v) => {
                    if (v && v !== d.owner_user_id)
                      setAsk({
                        title: 'Change the owner?',
                        text: 'They answer for this agent from now on, and are named in the list of agents.',
                        label: 'Change owner',
                        go: () => setOwner(v),
                      });
                  }}
                  placeholder="Choose the owner…"
                />
              </Field>
            )}
            <div className="mt-4 border-t border-slate-200 pt-4 dark:border-slate-800">
              <Switch
                checked={!!d.require_dpop}
                onChange={setOwnKey}
                disabled={!write}
                label="Require the agent's own key (DPoP)"
                description="The agent signs every request, so a copied token is useless to anyone else."
              />
            </div>
            <Field
              label="When it does something unusual"
              className="mt-4"
              hint="Compared with its own last weeks: apps and changes that are new, or far more requests than ever. It is learned from the agent's first five days on."
            >
              <Select
                value={d.unusual ?? 'alert'}
                disabled={!write}
                onChange={(e) => {
                  const unusual = e.target.value;
                  const go = async () => {
                    try {
                      await http.patch(`/api/agents/${id}`, { unusual });
                      toast.success('Saved');
                    } catch (err) {
                      toast.error(err);
                    }
                    await q.reload();
                  };
                  if (unusual === 'off')
                    setAsk({
                      title: 'Stop noticing unusual behaviour?',
                      text: 'If somebody takes this agent over, nobody is told as long as it stays within its rules.',
                      label: 'Stop noticing',
                      go,
                    });
                  else void go();
                }}
                options={[
                  { value: 'alert', label: 'Alert the administrators' },
                  { value: 'suspend', label: 'Alert, and suspend it if it is clear enough' },
                  { value: 'off', label: 'Do nothing' },
                ]}
              />
            </Field>
            <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex items-center justify-between">
                <p className="text-sm font-medium">Client credentials</p>
                {write && live.length < 2 && (
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<KeyRound className="h-4 w-4" aria-hidden />}
                    onClick={async () => {
                      try {
                        setSecret(await http.post<NewCredential>(`/api/agents/${d.id}/credentials`));
                        await q.reload();
                      } catch (e) {
                        toast.error(e);
                      }
                    }}
                  >
                    Add credential
                  </Button>
                )}
              </div>
              {write && live.length === 1 && (
                <p className="text-xs text-slate-500">
                  To replace a secret: add a second credential, give it to the agent, then revoke the old one. Until
                  then both work.
                </p>
              )}
              {secrets.map((c) => (
                <div key={c.id} className="flex items-center justify-between gap-2 text-xs">
                  <code className={c.revoked_at ? 'text-slate-500 line-through dark:text-slate-400' : ''}>
                    {c.client_id}
                  </code>
                  {!c.revoked_at && write && more ? (
                    <Button size="sm" variant="ghost" onClick={() => setRevokeCred(c.id)}>
                      Revoke
                    </Button>
                  ) : (
                    <span className="text-slate-500">
                      {c.revoked_at ? 'revoked' : c.last_used_at ? `used ${timeAgo(c.last_used_at)}` : 'unused'}
                    </span>
                  )}
                </div>
              ))}
            </div>
            <TrustedPlatforms
              agentId={d.id}
              credentials={trusts}
              write={write}
              onChange={q.reload}
              onRevoke={setRevokeCred}
            />
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader
            title="Access rules"
            description="Agent policies that name this agent. Nothing else is reachable."
          />
          <CardBody>
            {d.policies.length === 0 ? (
              <EmptyState
                icon={<ShieldCheck className="h-6 w-6" />}
                title="No access yet"
                description="Use Give access to grant a precise API surface on chosen applications."
              />
            ) : (
              <ul className="space-y-3">
                {d.policies.map((p) => (
                  <li key={p.id} className="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={p.effect === 'allow' ? 'success' : 'danger'}>{p.effect}</Badge>
                      <span className="font-medium">{p.name}</span>
                      {!p.enabled && <Badge>paused</Badge>}
                      {shared(p) && <Badge tone="warning">{shared(p)}</Badge>}
                      {write && (
                        <span className="ml-auto flex gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            loading={ruleBusy === p.id}
                            onClick={() => (shared(p) ? setPauseRule(p) : void toggleRule(p.id, !p.enabled))}
                          >
                            {p.enabled ? 'Pause' : 'Resume'}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => setRemoveRule(p)}>
                            Remove
                          </Button>
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-slate-600 dark:text-slate-400">{p.description}</p>
                  </li>
                ))}
              </ul>
            )}
          </CardBody>
        </Card>
      </div>
      <Card>
        <CardHeader
          title="Delegations"
          description="Users who let this agent act on their behalf (bounded by their own access)."
        />
        <CardBody>
          {d.delegations.length === 0 ? (
            <p className="text-sm text-slate-500">No delegations.</p>
          ) : (
            <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">
              {d.delegations.map((x) => {
                const active = !x.revoked_at && new Date(x.expires_at) > new Date();
                return (
                  <li key={x.id} className="flex flex-wrap items-center gap-3 py-2">
                    <span className="font-medium">{x.user_email}</span>
                    <span className="text-slate-500">
                      {x.actions.join(', ')} · {x.applications.length} app(s) ·{' '}
                      {active ? `until ${formatDateTime(x.expires_at)}` : x.revoked_at ? 'revoked' : 'expired'}
                    </span>
                    {x.note && <span className="text-slate-500">“{x.note}”</span>}
                    <span className="flex-1" />
                    {active && write && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          setAsk({
                            title: `End ${x.user_email}'s delegation?`,
                            text: 'The agent can no longer act for them. They can delegate again.',
                            label: 'End delegation',
                            go: async () => {
                              try {
                                await http.del(`/api/agents/${d.id}/delegations/${x.id}`);
                                toast.success('Delegation revoked');
                                await q.reload();
                              } catch (e) {
                                toast.error(e);
                              }
                            },
                          })
                        }
                      >
                        Revoke
                      </Button>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader
          title="Recent activity"
          description="Every request is attributed to the agent (and to the user it acted for)."
        />
        <CardBody>
          {d.activity.length === 0 ? (
            <p className="text-sm text-slate-500">No activity yet.</p>
          ) : (
            <ul className="divide-y divide-slate-100 font-mono text-xs dark:divide-slate-800">
              {d.activity.map((e, i) => (
                <li key={i} className="flex flex-wrap gap-x-3 py-1.5">
                  <span className="text-slate-500">{formatDateTime(e.occurred_at)}</span>
                  <Badge tone={e.result === 'success' ? 'success' : e.result === 'denied' ? 'danger' : 'neutral'}>
                    {e.result}
                  </Badge>
                  <span>{e.action}</span>
                  {e.details?.method && (
                    <span>
                      {e.details.method} {e.target_label}
                      {e.details.path}
                    </span>
                  )}
                  {e.details?.onBehalfOf && <span className="text-slate-500">for {e.details.onBehalfOf}</span>}
                  {e.result === 'denied' && e.reason && (
                    <span className="text-rose-600 dark:text-rose-400">{e.reason}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </CardBody>
      </Card>
      <AccessRuleModal
        key={String(rule)}
        agent={d}
        open={rule}
        onClose={() => setRule(false)}
        onDone={() => {
          setRule(false);
          void q.reload();
        }}
      />
      <SecretReveal cred={secret} ownKey={!!d.require_dpop} onClose={() => setSecret(null)} />
      <ConfirmDialog
        open={disable}
        onClose={() => setDisable(false)}
        tone={d.status === 'active' ? 'danger' : 'primary'}
        title={d.status === 'active' ? `Disable ${d.name}?` : `Enable ${d.name}?`}
        description={
          d.status === 'active'
            ? 'Its tokens are revoked and its live connections closed immediately.'
            : 'It can request tokens again; its access rules apply as before.'
        }
        confirmLabel={d.status === 'active' ? 'Disable' : 'Enable'}
        reasonLabel={d.status === 'active' ? 'Reason' : undefined}
        onConfirm={async ({ text }) => {
          try {
            await http.patch(`/api/agents/${d.id}`, {
              status: d.status === 'active' ? 'disabled' : 'active',
              ...(text.trim() ? { reason: text.trim() } : {}),
            });
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={ownKey !== null}
        onClose={() => setOwnKey(null)}
        tone={ownKey ? 'primary' : 'danger'}
        title={ownKey ? `Require ${d.name}'s own key?` : `Let ${d.name} work without its own key?`}
        confirmLabel={ownKey ? 'Require it' : 'Allow it'}
        description={
          ownKey
            ? "Tokens without a key end now, and so do this agent's open connections. Make sure the agent already signs its requests, or it stops working."
            : 'From now on a copied token works for anyone until it expires.'
        }
        onConfirm={async () => {
          try {
            await http.patch(`/api/agents/${d.id}`, { requireDpop: ownKey });
            toast.success(ownKey ? 'Own key required' : 'Own key no longer required');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!removeRule}
        onClose={() => setRemoveRule(null)}
        title={`Remove "${removeRule?.name}"?`}
        confirmLabel="Remove rule"
        description={
          removeRule && shared(removeRule)
            ? `This rule is not only about ${d.name}: ${shared(removeRule)}. ${removeRule.effect === 'deny' ? 'What it blocks opens for all of them.' : 'All of them lose this access on their next request.'}`
            : removeRule?.effect === 'deny'
              ? 'What it blocks may open for this agent on its next request.'
              : 'The agent loses this access on its next request.'
        }
        onConfirm={async () => {
          try {
            await http.del(`/api/policies/${removeRule!.id}`);
            toast.success('Rule removed');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!pauseRule}
        onClose={() => setPauseRule(null)}
        title={`${pauseRule?.enabled ? 'Pause' : 'Resume'} "${pauseRule?.name}"?`}
        confirmLabel={pauseRule?.enabled ? 'Pause for all of them' : 'Resume for all of them'}
        description={`This rule is not only about ${d.name}: ${pauseRule ? shared(pauseRule) : ''}. The change applies to all of them at once.`}
        onConfirm={() => toggleRule(pauseRule!.id, !pauseRule!.enabled)}
      />
      <ConfirmDialog
        open={!!revokeCred}
        onClose={() => setRevokeCred(null)}
        title="Revoke this credential?"
        description="Tokens issued with it stop working immediately. Make sure the agent already uses the new one."
        confirmLabel="Revoke"
        onConfirm={async () => {
          try {
            await http.del(`/api/agents/${d.id}/credentials/${revokeCred}`);
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={remove}
        onClose={() => setRemove(false)}
        title={`Delete ${d.name}?`}
        confirmLabel="Delete agent"
        requireText="delete"
        description="Its credentials, tokens and everything people lent it end at once. This can't be undone."
        onConfirm={async () => {
          try {
            await http.del(`/api/agents/${id}`);
            toast.success('Agent deleted');
            void nav('/admin/agents');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
