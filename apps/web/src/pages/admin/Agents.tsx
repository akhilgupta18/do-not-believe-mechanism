import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Bot, OctagonX, Plus } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { timeAgo } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  SkeletonRows,
  Switch,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Textarea,
  useToast,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';

export interface AgentRow {
  id: string;
  name: string;
  description: string;
  kind: 'ai_agent' | 'service';
  status: 'active' | 'disabled';
  disabled_reason: string | null;
  token_ttl_seconds: number;
  require_dpop?: boolean;
  last_used_at: string | null;
  created_at: string;
  owner_email: string | null;
  active_tokens: number;
  active_delegations: number;
}
export interface NewCredential {
  id: string;
  clientId: string;
  clientSecret: string;
}

/** One-time display of a freshly created client secret. */
export function SecretReveal({
  cred,
  ownKey,
  onClose,
}: {
  cred: NewCredential | null;
  ownKey: boolean;
  onClose: () => void;
}) {
  return (
    <Modal
      open={!!cred}
      shownOnce
      onClose={onClose}
      title="Store this client secret now"
      description="It is shown once. Put it in your secret manager; the agent exchanges it for short-lived access tokens."
      footer={<Button onClick={onClose}>I have stored it</Button>}
    >
      {cred && (
        <div className="space-y-3">
          <CodeBlock label="client_id" code={cred.clientId} />
          <CodeBlock label="client_secret" code={cred.clientSecret} />
          {ownKey ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              This agent signs every request with a key of its own, so plain <code>curl</code> calls don't work. The
              guide “AI agents” (docs/guides/ai-agents.md) has a small file for Node.js and one for Python that do it
              for you.
            </p>
          ) : (
            <>
              <CodeBlock
                label="Get a token"
                wrap
                code={`curl -s -u '${cred.clientId}:<client_secret>' -d grant_type=client_credentials ${window.location.origin}/oauth2/token`}
              />
              <CodeBlock
                label="Call an app (keeps the app's own Authorization header)"
                wrap
                code={`curl -H "Proxy-Authorization: Bearer $ACCESS_TOKEN" https://<app>.<apps-domain>/api/...`}
              />
            </>
          )}
        </div>
      )}
    </Modal>
  );
}

function CreateModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (id: string, c: NewCredential, ownKey: boolean) => void;
}) {
  const toast = useToast();
  const [f, setF] = useState({ name: '', description: '', kind: 'ai_agent', ttl: '900', ownKey: true });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!f.name.trim()) {
      setErrors({ name: 'Give the agent a name people will recognise in the audit log.' });
      return;
    }
    setBusy(true);
    try {
      const r = await http.post<{ id: string; credential: NewCredential }>('/api/agents', {
        name: f.name.trim(),
        description: f.description.trim(),
        kind: f.kind,
        tokenTtlSeconds: Number(f.ttl),
        requireDpop: f.ownKey,
      });
      setF({ name: '', description: '', kind: 'ai_agent', ttl: '900', ownKey: true });
      setErrors({});
      onCreated(r.id, r.credential, f.ownKey);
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
      title="New agent"
      description="A non-human identity for an AI agent or an automated service. It gets nothing until a policy grants access."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="agent-form" loading={busy}>
            Create agent
          </Button>
        </>
      }
    >
      <form id="agent-form" onSubmit={submit} className="space-y-4" noValidate>
        <Field label="Name" required error={errors.name}>
          <Input
            value={f.name}
            onChange={(e) => setF({ ...f, name: e.target.value })}
            maxLength={80}
            placeholder="Support copilot"
          />
        </Field>
        <Field label="Purpose">
          <Textarea
            value={f.description}
            onChange={(e) => setF({ ...f, description: e.target.value })}
            rows={2}
            maxLength={500}
            placeholder="What it does and who runs it"
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Type">
            <Select
              value={f.kind}
              onChange={(e) => setF({ ...f, kind: e.target.value })}
              options={[
                { value: 'ai_agent', label: 'AI agent' },
                { value: 'service', label: 'Service account' },
              ]}
            />
          </Field>
          <Field label="Token lifetime" hint="Short is safer: tokens are re-checked on every request anyway.">
            <Select
              value={f.ttl}
              onChange={(e) => setF({ ...f, ttl: e.target.value })}
              options={[
                ['300', '5 minutes'],
                ['900', '15 minutes'],
                ['3600', '1 hour'],
              ].map(([value, label]) => ({ value: value!, label: label! }))}
            />
          </Field>
        </div>
        <Switch
          checked={f.ownKey}
          onChange={(ownKey) => setF({ ...f, ownKey })}
          label="Require the agent's own key (DPoP)"
          description="The agent signs every request, so a copied token is useless to anyone else. Turn this off only for software that can't do it."
        />
      </form>
    </Modal>
  );
}

export default function AgentsPage() {
  useDocumentTitle('Agents');
  const { can } = useSession();
  const toast = useToast();
  const list = useApiQuery<{ killSwitch: { suspended: boolean; reason: string | null }; items: AgentRow[] }>(
    '/api/agents',
  );
  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<{ cred: NewCredential; ownKey: boolean } | null>(null);
  const [kill, setKill] = useState(false);
  const ks = list.data?.killSwitch;
  const write = can('agents:write');
  return (
    <div className="space-y-6">
      <PageHeader
        title="Agents"
        description="Service accounts and AI agents: OAuth client credentials, per-API policies, delegations from users, and kill switches."
        actions={
          write && (
            <>
              <Button
                variant={ks?.suspended ? 'secondary' : 'danger'}
                onClick={() => setKill(true)}
                icon={<OctagonX className="h-4 w-4" aria-hidden />}
              >
                {ks?.suspended ? 'Resume agents' : 'Kill switch'}
              </Button>
              <Button onClick={() => setCreating(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
                New agent
              </Button>
            </>
          )
        }
      />
      {ks?.suspended && (
        <Notice tone="danger" title="All agent access is suspended">
          {ks.reason ?? 'The organization-wide kill switch is on.'} No agent can obtain tokens or reach any application
          until it is lifted.
        </Notice>
      )}
      <Card>
        {list.error ? (
          <div className="p-4">
            <ErrorBanner error={list.error} onRetry={list.reload} />
          </div>
        ) : null}
        {list.error && !list.data ? null : list.loading && !list.data ? (
          <SkeletonRows cols={5} />
        ) : (list.data?.items.length ?? 0) === 0 ? (
          <EmptyState
            icon={<Bot className="h-6 w-6" />}
            title="No agents yet"
            description="Create one for each AI agent or automation that needs private applications. Each gets its own identity, policies and audit trail."
          />
        ) : (
          <Table caption="Agents">
            <THead>
              <TR>
                <TH>Agent</TH>
                <TH>Status</TH>
                <TH>Live tokens</TH>
                <TH>Delegations</TH>
                <TH>Last used</TH>
              </TR>
            </THead>
            <TBody>
              {list.data!.items.map((a) => (
                <TR key={a.id}>
                  <TD>
                    <Link to={`/admin/agents/${a.id}`} className="font-medium hover:underline">
                      {a.name}
                    </Link>
                    <p className="text-xs text-slate-500">
                      {a.kind === 'ai_agent' ? 'AI agent' : 'Service account'}
                      {a.owner_email ? ` · owner ${a.owner_email}` : ''}
                    </p>
                  </TD>
                  <TD>
                    {a.status === 'active' ? (
                      <Badge tone="success" dot>
                        Active
                      </Badge>
                    ) : (
                      <Badge tone="danger" dot title={a.disabled_reason ?? undefined}>
                        Disabled
                      </Badge>
                    )}
                    {a.require_dpop === false && (
                      <span className="ml-2">
                        <Badge tone="warning" title="Its tokens work for anyone who has a copy">
                          No own key
                        </Badge>
                      </span>
                    )}
                  </TD>
                  <TD className="tabular-nums">{a.active_tokens}</TD>
                  <TD className="tabular-nums">{a.active_delegations}</TD>
                  <TD>{a.last_used_at ? timeAgo(a.last_used_at) : 'never'}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      <CreateModal
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(_id, cred, ownKey) => {
          setCreating(false);
          setSecret({ cred, ownKey });
          void list.reload();
          toast.success('Agent created', 'Next: give it access with an agent policy on its page.');
        }}
      />
      <SecretReveal cred={secret?.cred ?? null} ownKey={!!secret?.ownKey} onClose={() => setSecret(null)} />
      <ConfirmDialog
        open={kill}
        onClose={() => setKill(false)}
        tone={ks?.suspended ? 'primary' : 'danger'}
        title={ks?.suspended ? 'Resume agent access?' : 'Suspend ALL agent access now?'}
        description={
          ks?.suspended
            ? 'Agents can request tokens again. Their policies apply as before.'
            : 'Every agent token is revoked, live agent tunnels are closed, and no agent can obtain new tokens until you resume.'
        }
        confirmLabel={ks?.suspended ? 'Resume' : 'Suspend all agents'}
        reasonLabel={ks?.suspended ? undefined : 'Reason (shown to admins and in the audit log)'}
        reasonPlaceholder="e.g. investigating incident 42"
        onConfirm={async ({ text }) => {
          try {
            await http.post('/api/agents/kill-switch', {
              suspended: !ks?.suspended,
              ...(text.trim() ? { reason: text.trim() } : {}),
            });
            toast.success(ks?.suspended ? 'Agent access resumed' : 'All agent access suspended');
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
