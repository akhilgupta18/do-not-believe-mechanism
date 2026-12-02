import { useState, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import { KeyRound, Plus, ShieldCheck } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { AppRow } from '../../lib/types';
import { toDraft } from '../../lib/policyDraft';
import type { Policy } from '../../lib/types';
import { Badge, Button, Card, CardBody, CardHeader, ConfirmDialog, EmptyState, Field, Input, Modal, Skeleton, Switch, useToast } from '../../components/ui';
import { ErrorBanner, FieldGroup, KeyValue, Notice, PageHeader } from '../../components/common';
import { MultiSelect } from '../../components/MultiSelect';
import { SecretReveal, type NewCredential } from './Agents';

interface Detail {
  id: string; name: string; description: string; kind: string; status: 'active' | 'disabled'; disabled_reason: string | null; token_ttl_seconds: number; last_used_at: string | null; created_at: string;
  credentials: { id: string; client_id: string; created_at: string; last_used_at: string | null; revoked_at: string | null }[];
  delegations: { id: string; user_email: string; applications: string[]; actions: string[]; note: string; expires_at: string; revoked_at: string | null }[];
  policies: { id: string; name: string; effect: string; enabled: boolean; description: string }[];
  activity: { occurred_at: string; action: string; result: string; reason: string | null; target_label: string | null; details: { method?: string; path?: string; onBehalfOf?: string } | null }[];
}
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

/** A focused builder for the common agent policy: which apps, which API surface, how fast, delegated or not. */
function AccessRuleModal({ agent, open, onClose, onDone }: { agent: Detail; open: boolean; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const apps = useApiQuery<{ items: AppRow[] }>(open ? '/api/apps' : null, { limit: 500 });
  const [f, setF] = useState({ apps: [] as string[], methods: ['GET'], paths: '', ips: '', rpm: '120', delegatedOnly: false, logAll: true });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  // Methods and paths describe HTTP: on an SSH, database or other TCP app such a rule would never match.
  const chosen = (apps.data?.items ?? []).filter((a) => f.apps.includes(a.id));
  const tcpOnly = chosen.length > 0 && chosen.every((a) => a.app_type !== 'web');
  const mixed = !tcpOnly && chosen.some((a) => a.app_type !== 'web');
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (mixed) { setErrors({ apps: 'Web apps and TCP apps (SSH, databases…) need separate rules: methods and paths apply only to web apps.' }); return; }
    if (!f.apps.length) { setErrors({ apps: 'Choose at least one application.' }); return; }
    // No methods would mean "any method" to the engine: never what unticking every box intends.
    if (!tcpOnly && !f.methods.length) { setErrors({ methods: 'Choose at least one HTTP method.' }); return; }
    const pathPrefixes = f.paths.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const sourceIpRanges = f.ips.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    setBusy(true);
    try {
      await http.post('/api/policies', {
        name: `${agent.name} → ${f.apps.length} app${f.apps.length > 1 ? 's' : ''}`, effect: 'allow', subjects: { agents: [agent.id] }, targets: { applications: f.apps },
        conditions: { ...(tcpOnly ? {} : { apiRules: { methods: f.methods, ...(pathPrefixes.length ? { pathPrefixes } : {}) } }), ...(sourceIpRanges.length ? { sourceIpRanges } : {}), ...(f.delegatedOnly ? { delegatedOnly: true } : {}) },
        obligations: { requestsPerMinute: Number(f.rpm) || undefined, logRequests: f.logAll ? 'all' : 'writes' },
      });
      toast.success('Access rule created', 'It applies to the agent\'s next request.');
      onDone();
    } catch (err) { if (isApiError(err)) setErrors(err.fields); toast.error(err); } finally { setBusy(false); }
  };
  return (
    <Modal open={open} onClose={onClose} title={`Give ${agent.name} access`} description="Agents get exactly this API surface: nothing else, and never critical apps unless named here."
      footer={<><Button variant="secondary" onClick={onClose}>Cancel</Button><Button type="submit" form="rule-form" loading={busy}>Create rule</Button></>}>
      <form id="rule-form" onSubmit={submit} className="space-y-4" noValidate>
        <FieldGroup legend="Applications" error={errors.apps}>
          <MultiSelect label="Applications" value={f.apps} onChange={(v) => setF({ ...f, apps: v })} invalid={!!errors.apps}
            options={(apps.data?.items ?? []).map((a) => ({ value: a.id, label: a.name, hint: `${a.sensitivity} · ${a.app_type}` }))} />
        </FieldGroup>
        {tcpOnly ? <Notice>This gives the agent TCP connections to {chosen.length === 1 ? 'this app' : 'these apps'}; HTTP methods and paths don't apply.</Notice> : <><FieldGroup legend="HTTP methods" hint="GET/HEAD are reads; anything else is a write." error={errors.methods}>
          <div className="flex flex-wrap gap-3">{METHODS.map((m) => (
            <label key={m} className="inline-flex items-center gap-1.5 text-sm"><input type="checkbox" checked={f.methods.includes(m)} onChange={(e) => setF({ ...f, methods: e.target.checked ? [...f.methods, m] : f.methods.filter((x) => x !== m) })} />{m}</label>
          ))}</div>
        </FieldGroup>
        <Field label="Allowed path prefixes" hint="Space- or comma-separated, e.g. /api/tickets /api/search. Empty = every path." error={errors['conditions.apiRules.pathPrefixes']}>
          <Input value={f.paths} onChange={(e) => setF({ ...f, paths: e.target.value })} placeholder="/api/tickets" />
        </Field></>}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Source networks (CIDR)" hint="Optional, e.g. 10.20.0.0/16" error={errors['conditions.sourceIpRanges.0']}><Input value={f.ips} onChange={(e) => setF({ ...f, ips: e.target.value })} placeholder="10.20.0.0/16" /></Field>
          <Field label="Requests per minute"><Input type="number" min={1} value={f.rpm} onChange={(e) => setF({ ...f, rpm: e.target.value })} /></Field>
        </div>
        <Switch checked={f.delegatedOnly} onChange={(v) => setF({ ...f, delegatedOnly: v })} label="Only on behalf of a user" description="The agent may act only with a user's delegation, bounded by that user's own access." />
        <Switch checked={f.logAll} onChange={(v) => setF({ ...f, logAll: v })} label="Log every request" description="Off: only writes and denials are written to the audit log." />
      </form>
    </Modal>
  );
}

export default function AgentDetailPage() {
  const { id = '' } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<Detail>(`/api/agents/${id}`);
  const [rule, setRule] = useState(false);
  const [secret, setSecret] = useState<NewCredential | null>(null);
  const [disable, setDisable] = useState(false);
  const [revokeCred, setRevokeCred] = useState<string | null>(null);
  const d = q.data;
  useDocumentTitle(d?.name ?? 'Agent');
  const write = can('agents:write');
  const [ruleBusy, setRuleBusy] = useState<string | null>(null);
  const [removeRule, setRemoveRule] = useState<{ id: string; name: string } | null>(null);
  // Pause/resume sends the FULL policy back (PATCH replaces the definition): every agent restriction is kept.
  const toggleRule = async (id: string, enabled: boolean) => {
    setRuleBusy(id);
    try {
      const p = await http.get<Policy & Record<string, unknown>>(`/api/policies/${id}`);
      await http.patch(`/api/policies/${id}`, { ...toDraft(p), enabled });
      toast.success(enabled ? 'Rule resumed' : 'Rule paused', 'It applies to the agent\'s next request.');
      await q.reload();
    } catch (e) { toast.error(e); } finally { setRuleBusy(null); }
  };
  if (q.error && !d) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!d) return <Skeleton className="h-64" />;
  const live = d.credentials.filter((c) => !c.revoked_at);
  return (
    <div className="space-y-6">
      <PageHeader title={d.name} description={d.description || (d.kind === 'ai_agent' ? 'AI agent' : 'Service account')}
        actions={write && <>
          <Button variant={d.status === 'active' ? 'danger' : 'secondary'} onClick={() => setDisable(true)}>{d.status === 'active' ? 'Disable agent' : 'Enable agent'}</Button>
          <Button onClick={() => setRule(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>Give access</Button>
        </>} />
      {d.status === 'disabled' && <Notice tone="danger" title="This agent is disabled">{d.disabled_reason ?? 'It cannot obtain tokens or reach any application.'}</Notice>}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader title="Identity" />
          <CardBody>
            <KeyValue items={[['Status', d.status === 'active' ? <Badge tone="success" dot>Active</Badge> : <Badge tone="danger" dot>Disabled</Badge>], ['Token lifetime', `${Math.round(d.token_ttl_seconds / 60)} min`], ['Last used', d.last_used_at ? timeAgo(d.last_used_at) : 'never'], ['Created', formatDateTime(d.created_at)]]} />
            <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex items-center justify-between"><p className="text-sm font-medium">Client credentials</p>
                {write && live.length < 2 && <Button size="sm" variant="secondary" icon={<KeyRound className="h-4 w-4" aria-hidden />} onClick={async () => { try { setSecret(await http.post<NewCredential>(`/api/agents/${d.id}/credentials`)); await q.reload(); } catch (e) { toast.error(e); } }}>Rotate</Button>}</div>
              {d.credentials.map((c) => (
                <div key={c.id} className="flex items-center justify-between gap-2 text-xs">
                  <code className={c.revoked_at ? 'text-slate-400 line-through' : ''}>{c.client_id}</code>
                  {!c.revoked_at && write && live.length > 1 ? <Button size="sm" variant="ghost" onClick={() => setRevokeCred(c.id)}>Revoke</Button> : <span className="text-slate-500">{c.revoked_at ? 'revoked' : c.last_used_at ? `used ${timeAgo(c.last_used_at)}` : 'unused'}</span>}
                </div>
              ))}
            </div>
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader title="Access rules" description="Agent policies that name this agent. Nothing else is reachable." />
          <CardBody>
            {d.policies.length === 0 ? <EmptyState icon={<ShieldCheck className="h-6 w-6" />} title="No access yet" description="Use Give access to grant a precise API surface on chosen applications." /> : (
              <ul className="space-y-3">{d.policies.map((p) => (
                <li key={p.id} className="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
                  <div className="flex flex-wrap items-center gap-2"><Badge tone={p.effect === 'allow' ? 'success' : 'danger'}>{p.effect}</Badge><span className="font-medium">{p.name}</span>{!p.enabled && <Badge>paused</Badge>}
                    {write && <span className="ml-auto flex gap-1">
                      <Button size="sm" variant="ghost" loading={ruleBusy === p.id} onClick={() => toggleRule(p.id, !p.enabled)}>{p.enabled ? 'Pause' : 'Resume'}</Button>
                      <Button size="sm" variant="ghost" onClick={() => setRemoveRule(p)}>Remove</Button>
                    </span>}
                  </div>
                  <p className="mt-1 text-slate-600 dark:text-slate-400">{p.description}</p>
                </li>
              ))}</ul>
            )}
          </CardBody>
        </Card>
      </div>
      <Card>
        <CardHeader title="Delegations" description="Users who let this agent act on their behalf (bounded by their own access)." />
        <CardBody>
          {d.delegations.length === 0 ? <p className="text-sm text-slate-500">No delegations.</p> : (
            <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">{d.delegations.map((x) => {
              const active = !x.revoked_at && new Date(x.expires_at) > new Date();
              return (
                <li key={x.id} className="flex flex-wrap items-center gap-3 py-2">
                  <span className="font-medium">{x.user_email}</span><span className="text-slate-500">{x.actions.join(', ')} · {x.applications.length} app(s) · {active ? `until ${formatDateTime(x.expires_at)}` : x.revoked_at ? 'revoked' : 'expired'}</span>
                  {x.note && <span className="text-slate-500">“{x.note}”</span>}
                  <span className="flex-1" />
                  {active && write && <Button size="sm" variant="ghost" onClick={async () => { try { await http.del(`/api/agents/${d.id}/delegations/${x.id}`); toast.success('Delegation revoked'); await q.reload(); } catch (e) { toast.error(e); } }}>Revoke</Button>}
                </li>
              );
            })}</ul>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Recent activity" description="Every request is attributed to the agent (and to the user it acted for)." />
        <CardBody>
          {d.activity.length === 0 ? <p className="text-sm text-slate-500">No activity yet.</p> : (
            <ul className="divide-y divide-slate-100 font-mono text-xs dark:divide-slate-800">{d.activity.map((e, i) => (
              <li key={i} className="flex flex-wrap gap-x-3 py-1.5">
                <span className="text-slate-500">{formatDateTime(e.occurred_at)}</span>
                <Badge tone={e.result === 'success' ? 'success' : e.result === 'denied' ? 'danger' : 'neutral'}>{e.result}</Badge>
                <span>{e.action}</span>
                {e.details?.method && <span>{e.details.method} {e.target_label}{e.details.path}</span>}
                {e.details?.onBehalfOf && <span className="text-slate-500">for {e.details.onBehalfOf}</span>}
                {e.result === 'denied' && e.reason && <span className="text-rose-600 dark:text-rose-400">{e.reason}</span>}
              </li>
            ))}</ul>
          )}
        </CardBody>
      </Card>
      <AccessRuleModal agent={d} open={rule} onClose={() => setRule(false)} onDone={() => { setRule(false); void q.reload(); }} />
      <SecretReveal cred={secret} onClose={() => setSecret(null)} />
      <ConfirmDialog open={disable} onClose={() => setDisable(false)} tone={d.status === 'active' ? 'danger' : 'primary'}
        title={d.status === 'active' ? `Disable ${d.name}?` : `Enable ${d.name}?`}
        description={d.status === 'active' ? 'Its tokens are revoked and its live connections closed immediately.' : 'It can request tokens again; its access rules apply as before.'}
        confirmLabel={d.status === 'active' ? 'Disable' : 'Enable'} reasonLabel={d.status === 'active' ? 'Reason' : undefined}
        onConfirm={async ({ text }) => { try { await http.patch(`/api/agents/${d.id}`, { status: d.status === 'active' ? 'disabled' : 'active', ...(text.trim() ? { reason: text.trim() } : {}) }); await q.reload(); } catch (e) { toast.error(e); throw e; } }} />
      <ConfirmDialog open={!!removeRule} onClose={() => setRemoveRule(null)} title={`Remove "${removeRule?.name}"?`} confirmLabel="Remove rule"
        description="The agent loses this access on its next request."
        onConfirm={async () => { try { await http.del(`/api/policies/${removeRule!.id}`); toast.success('Rule removed'); await q.reload(); } catch (e) { toast.error(e); throw e; } }} />
      <ConfirmDialog open={!!revokeCred} onClose={() => setRevokeCred(null)} title="Revoke this credential?" description="Tokens issued with it stop working immediately. Make sure the agent already uses the new one." confirmLabel="Revoke"
        onConfirm={async () => { try { await http.del(`/api/agents/${d.id}/credentials/${revokeCred}`); await q.reload(); } catch (e) { toast.error(e); throw e; } }} />
    </div>
  );
}
