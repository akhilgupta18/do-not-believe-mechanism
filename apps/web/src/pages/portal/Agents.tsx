import { useState, type FormEvent } from 'react';
import { Bot } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDateTime } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  Field,
  Select,
  Textarea,
  useToast,
} from '../../components/ui';
import { ErrorBanner, FieldGroup, Notice, PageHeader } from '../../components/common';
import { usePortal } from '../../layouts/PortalLayout';
import { MultiSelect } from '../../components/MultiSelect';

interface Data {
  agents: { id: string; name: string; description: string; kind: string }[];
  delegations: {
    id: string;
    agent_id: string;
    agent_name: string;
    applications: string[];
    actions: string[];
    note: string;
    ask?: boolean;
    created_at: string;
    expires_at: string;
    revoked_at: string | null;
  }[];
}
interface PortalApp {
  id: string;
  name: string;
  entitled: boolean;
  appType: string;
}

/** Users let an AI agent act on their behalf — only for apps they can use themselves, for a limited time. */
export default function PortalAgentsPage() {
  useDocumentTitle('AI agents');
  const { session } = useSession();
  const portal = usePortal() as ReturnType<typeof usePortal> | null;
  const toast = useToast();
  const q = useApiQuery<Data>('/api/portal/agents');
  const apps = useApiQuery<{ items: PortalApp[] }>('/api/portal/apps');
  const [f, setF] = useState({ agentId: '', apps: [] as string[], actions: ['read'], hours: '8', note: '', ask: true });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [lastGrant, setLastGrant] = useState<string | null>(null);
  const [revokeDel, setRevokeDel] = useState<{ id: string; agent_name: string } | null>(null);
  const mine = (apps.data?.items ?? []).filter((a) => a.entitled);
  const appName = (id: string) => apps.data?.items.find((a) => a.id === id)?.name ?? id;
  const weak = session?.user?.authStrength === 'password';

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!f.agentId) errs.agentId = 'Choose the agent.';
    if (!f.apps.length) errs.applications = 'Choose at least one app.';
    if (!f.actions.length) errs.actions = 'Choose what it may do.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      const r = await http.post<{ id: string }>('/api/portal/delegations', {
        agentId: f.agentId,
        applications: f.apps,
        actions: f.actions,
        expiresInHours: Number(f.hours),
        note: f.note.trim(),
        ask: f.actions.includes('write') && f.ask,
      });
      toast.success('Delegation granted', 'Give the agent its delegation id; you can revoke it here at any time.');
      setLastGrant(r.id);
      setF({ ...f, apps: [], note: '' });
      await q.reload();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI agents"
        description="Let an approved agent work on your behalf — only in apps you can use yourself, only for what you choose, and only until it expires."
      />
      {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}
      {apps.error && !apps.data ? (
        <ErrorBanner error={apps.error} title="Your apps could not be loaded" onRetry={apps.reload} />
      ) : null}
      <Card>
        <CardHeader
          title="Delegate access"
          description="The agent still needs its own access rule from your security team; your delegation can only narrow it."
        />
        <CardBody>
          {weak && (
            <Notice tone="warning" className="mb-4" title="Sign in with MFA first">
              Delegating access requires a sign-in with MFA or a passkey.
            </Notice>
          )}
          {!q.data ? (
            q.error ? null : (
              <p className="text-sm text-slate-500" role="status">
                Loading…
              </p>
            )
          ) : q.data.agents.length === 0 ? (
            <EmptyState
              icon={<Bot className="h-6 w-6" />}
              title="No agents available"
              description={
                portal?.me.data?.guest
                  ? "Guests can't lend their access to an agent."
                  : 'Your security team has not set up any agents yet.'
              }
            />
          ) : (
            <form onSubmit={submit} className="grid gap-4 md:grid-cols-2" noValidate>
              <Field label="Agent" required error={errors.agentId}>
                <Select
                  value={f.agentId}
                  onChange={(e) => setF({ ...f, agentId: e.target.value })}
                  placeholder="Choose an agent…"
                  options={q.data!.agents.map((a) => ({ value: a.id, label: a.name }))}
                />
              </Field>
              <Field label="For how long">
                <Select
                  value={f.hours}
                  onChange={(e) => setF({ ...f, hours: e.target.value })}
                  options={[
                    ['1', '1 hour'],
                    ['8', '8 hours'],
                    ['24', '1 day'],
                    ['168', '1 week'],
                    ['720', '30 days'],
                  ].map(([value, label]) => ({ value: value!, label: label! }))}
                />
              </Field>
              <FieldGroup legend="Apps" error={errors.applications} className="md:col-span-2">
                <MultiSelect
                  label="Apps"
                  value={f.apps}
                  onChange={(v) => setF({ ...f, apps: v })}
                  invalid={!!errors.applications}
                  emptyText={apps.error ? 'Your apps could not be loaded.' : 'You have no apps to delegate.'}
                  options={mine.map((a) => ({ value: a.id, label: a.name, hint: a.appType }))}
                />
              </FieldGroup>
              <FieldGroup legend="It may" error={errors.actions}>
                <div className="flex gap-4">
                  {[
                    ['read', 'Read'],
                    ['write', 'Change things'],
                    ['connect', 'Open TCP connections'],
                  ].map(([v, l]) => (
                    <label key={v} className="inline-flex items-center gap-1.5 text-sm">
                      <input
                        type="checkbox"
                        checked={f.actions.includes(v!)}
                        onChange={(e) =>
                          setF({
                            ...f,
                            actions: e.target.checked ? [...f.actions, v!] : f.actions.filter((x) => x !== v),
                          })
                        }
                      />
                      {l}
                    </label>
                  ))}
                </div>
              </FieldGroup>
              {f.actions.includes('write') && (
                <div className="md:col-span-2">
                  <Checkbox
                    checked={f.ask}
                    onChange={(ask) => setF({ ...f, ask })}
                    label="Ask me before each change"
                    description="You see what it wants to send and approve it here. Recommended. TCP connections are not possible then."
                  />
                </div>
              )}
              <Field label="Note (optional)">
                <Textarea
                  rows={1}
                  value={f.note}
                  maxLength={300}
                  onChange={(e) => setF({ ...f, note: e.target.value })}
                  placeholder="e.g. triage my tickets this week"
                />
              </Field>
              <div className="md:col-span-2">
                <Button type="submit" loading={busy} disabled={weak}>
                  Grant
                </Button>
              </div>
            </form>
          )}
          {lastGrant && <CodeBlock className="mt-4" label="Delegation id (give this to the agent)" code={lastGrant} />}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="My delegations" />
        <CardBody>
          {!q.data ? null : q.data.delegations.length === 0 ? (
            <p className="text-sm text-slate-500">You have not delegated anything.</p>
          ) : (
            <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">
              {q.data!.delegations.map((d) => {
                const active = !d.revoked_at && new Date(d.expires_at) > new Date();
                return (
                  <li key={d.id} className="flex flex-wrap items-center gap-3 py-3">
                    <span className="font-medium">{d.agent_name}</span>
                    <span className="text-slate-600 dark:text-slate-400">
                      {d.actions.join(', ')} · {d.applications.map(appName).join(', ')}
                      {d.ask ? ' · asks before changes' : ''}
                    </span>
                    {active ? (
                      <Badge tone="success" dot>
                        until {formatDateTime(d.expires_at)}
                      </Badge>
                    ) : (
                      <Badge>{d.revoked_at ? 'revoked' : 'expired'}</Badge>
                    )}
                    <span className="flex-1" />
                    {active && (
                      <Button size="sm" variant="secondary" onClick={() => setRevokeDel(d)}>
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
      <ConfirmDialog
        open={!!revokeDel}
        onClose={() => setRevokeDel(null)}
        title={`Revoke ${revokeDel?.agent_name}'s access?`}
        confirmLabel="Revoke"
        description="The agent loses this access immediately: its next request is refused."
        onConfirm={async () => {
          try {
            await http.del(`/api/portal/delegations/${revokeDel!.id}`);
            toast.success('Revoked', "The agent's next request will be refused.");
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
