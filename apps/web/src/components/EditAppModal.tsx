import { useEffect, useState, type FormEvent } from 'react';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import type { AppDetail, ConnectorGroup, Sensitivity } from '../lib/types';
import { Button, Field, Input, Modal, Select, Switch, Textarea, useToast } from './ui';
import { DATABASES, WEB_PROTOCOL_HINT, WEB_PROTOCOLS } from '../lib/apps';
import { Notice } from './common';
import { UserSelect } from './UserPicker';

const HOST_RE =
  /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$|^\d{1,3}(\.\d{1,3}){3}$/;
const ALIAS_RE = /^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$/;

interface Form {
  name: string;
  description: string;
  environment: string;
  internalHost: string;
  internalPort: string;
  publicAlias: string;
  sensitivity: Sensitivity;
  connectorGroupId: string;
  ownerUserId: string;
  mcpServer: boolean;
  mcpPath: string;
  /** One per line. */
  signInPaths: string;
  protocol: string;
}

const fromApp = (a: AppDetail): Form => ({
  name: a.name,
  description: a.description,
  environment: a.environment,
  internalHost: a.internal_host,
  internalPort: String(a.internal_port),
  publicAlias: a.public_alias,
  sensitivity: a.sensitivity,
  connectorGroupId: a.connector_group_id ?? '',
  ownerUserId: a.owner_user_id ?? '',
  mcpServer: !!a.mcp,
  mcpPath: a.mcp_path ?? '/mcp',
  signInPaths: (a.sign_in_paths ?? []).join('\n'),
  protocol: a.protocol,
});
// The API's rule: `/`, or plain segments between slashes (no dot segments, no encoding).
const mcpPathOk = (p: string) =>
  p.startsWith('/') &&
  p
    .slice(1)
    .split('/')
    .every((seg, i, all) =>
      seg === '' ? i === all.length - 1 : seg !== '.' && seg !== '..' && /^[\w.~-]+$/.test(seg),
    );

const lines = (text: string) =>
  text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

const SHOWN = [
  'name',
  'description',
  'internalHost',
  'internalPort',
  'protocol',
  'publicAlias',
  'sensitivity',
  'connectorGroupId',
  'mcpPath',
  'signInPaths',
  'ownerUserId',
];

/** Edit an application's configuration after the onboarding wizard. Sends only changed fields. */
export function EditAppModal({
  app,
  open,
  onClose,
  onSaved,
}: {
  app: AppDetail;
  open: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { can, session } = useSession();
  const toast = useToast();
  const isAdmin = can('apps:write');
  // Once live, an app's target, connector group and sensitivity are security-admin only (anti-retargeting).
  const locked = !isAdmin && app.status !== 'draft';
  const lockHint = 'Only a security admin can change this once the app is published.';
  const groups = useApiQuery<{ items: ConnectorGroup[] }>(
    open && can('connectors:read') ? '/api/connector-groups' : null,
  );
  const [f, setF] = useState<Form>(() => fromApp(app));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (open) {
      setF(fromApp(app));
      setErrors({});
    }
  }, [open, app]);
  const set = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));

  const orig = fromApp(app);
  const changed = (Object.keys(f) as (keyof Form)[]).filter((k) => f[k] !== orig[k]);
  const aliasChanged = f.publicAlias !== orig.publicAlias;
  const sensitivityLowered =
    ['low', 'medium', 'high', 'critical'].indexOf(f.sensitivity) <
    ['low', 'medium', 'high', 'critical'].indexOf(orig.sensitivity);

  const validate = (): Record<string, string> => {
    const e: Record<string, string> = {};
    if (!f.name.trim()) e.name = 'Enter a name.';
    if (!HOST_RE.test(f.internalHost.trim())) e.internalHost = 'Enter a hostname or IP only (no http:// or path).';
    const port = Number(f.internalPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) e.internalPort = 'Enter a port between 1 and 65535.';
    if (!ALIAS_RE.test(f.publicAlias)) e.publicAlias = 'Use lowercase letters, numbers and dashes.';
    if (f.mcpServer && !mcpPathOk(f.mcpPath.trim()))
      e.mcpPath = 'A path such as /mcp: letters, digits and . _ ~ - between slashes.';
    if (lines(f.signInPaths).some((p) => !/^\/(?!\/)\S*$/.test(p)))
      e.signInPaths = 'Only the part after the name, such as /saml/acs, without https://…';
    else if (lines(f.signInPaths).length > 5) e.signInPaths = 'At most 5 addresses.';
    return e;
  };

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    const e = validate();
    setErrors(e);
    if (Object.keys(e).length || !changed.length) return;
    const body: Record<string, unknown> = {};
    for (const k of changed) {
      if (k === 'internalPort') body.internalPort = Number(f.internalPort);
      else if (k === 'connectorGroupId') body.connectorGroupId = f.connectorGroupId || null;
      else if (k === 'ownerUserId') body.ownerUserId = f.ownerUserId || null;
      else if (k === 'signInPaths') body.signInPaths = lines(f.signInPaths);
      else body[k] = typeof f[k] === 'string' ? (f[k] as string).trim() : f[k];
    }
    setSaving(true);
    try {
      const r = await http.patch<{ requestsWithdrawn?: number; note?: string } | undefined>(
        `/api/apps/${app.id}`,
        body,
      );
      if (r?.note) toast.toast({ variant: 'info', title: 'Please note', description: r.note });
      toast.success(
        `${f.name} updated`,
        changed.includes('internalHost') || changed.includes('internalPort') || changed.includes('connectorGroupId')
          ? 'Run "Test connectivity" to check the new address.'
          : undefined,
      );
      onSaved();
      onClose();
    } catch (err) {
      const fields = isApiError(err) ? err.fields : {};
      const line = Object.keys(fields).find((k) => k.startsWith('signInPaths.')); // the API names the line
      if (line) {
        fields.signInPaths = `Line ${Number(line.split('.')[1]) + 1}: ${fields[line]}`;
        delete fields[line];
      }
      setErrors(fields);
      // A field without a place for its message here (the MCP switch) must not fail without a word.
      if (!Object.keys(fields).length || Object.keys(fields).some((k) => !SHOWN.includes(k))) toast.error(err);
    } finally {
      setSaving(false);
    }
  };

  const appUrl = (session?.appUrlTemplate ?? 'https://{alias}.apps.example.com/').replace(
    '{alias}',
    f.publicAlias || '<alias>',
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={`Edit ${app.name}`}
      description="Changes apply immediately and are recorded in the audit log."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="edit-app" loading={saving} disabled={!changed.length}>
            Save changes
          </Button>
        </>
      }
    >
      <form id="edit-app" onSubmit={submit} className="space-y-4" noValidate>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" required error={errors.name}>
            <Input value={f.name} onChange={(e) => set({ name: e.target.value })} maxLength={80} />
          </Field>
          <Field label="Environment">
            <Select
              value={f.environment}
              onChange={(e) => set({ environment: e.target.value })}
              options={[
                { value: 'production', label: 'Production' },
                { value: 'staging', label: 'Staging' },
                { value: 'development', label: 'Development' },
              ]}
            />
          </Field>
        </div>
        <Field label="Description" error={errors.description}>
          <Textarea
            value={f.description}
            onChange={(e) => set({ description: e.target.value })}
            maxLength={500}
            rows={2}
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field
            label="Internal host"
            required
            className="sm:col-span-2"
            hint={locked ? lockHint : 'As seen from the connector.'}
            error={errors.internalHost}
          >
            <Input disabled={locked} value={f.internalHost} onChange={(e) => set({ internalHost: e.target.value })} />
          </Field>
          <Field label="Port" required error={errors.internalPort}>
            <Input
              disabled={locked}
              inputMode="numeric"
              value={f.internalPort}
              onChange={(e) => set({ internalPort: e.target.value.replace(/\D/g, '').slice(0, 5) })}
            />
          </Field>
        </div>
        {app.app_type === 'web' && (
          <Field label="Connection" hint={locked ? lockHint : WEB_PROTOCOL_HINT} error={errors.protocol}>
            <Select
              disabled={locked}
              value={f.protocol}
              onChange={(e) => set({ protocol: e.target.value })}
              options={WEB_PROTOCOLS}
            />
          </Field>
        )}
        {app.app_type === 'database' && (
          <Field
            label="Database"
            hint={locked ? lockHint : 'DNB can sign in to PostgreSQL, MySQL and MariaDB by itself.'}
            error={errors.protocol}
          >
            <Select
              disabled={locked}
              value={f.protocol}
              onChange={(e) => set({ protocol: e.target.value })}
              options={
                DATABASES.some((d) => d.value === app.protocol)
                  ? DATABASES
                  : [{ value: app.protocol, label: app.protocol }, ...DATABASES]
              }
            />
          </Field>
        )}
        <Field
          label="Public alias"
          required
          hint={app.app_type === 'web' ? `Users reach it at ${appUrl}` : undefined}
          error={errors.publicAlias}
        >
          <Input
            value={f.publicAlias}
            onChange={(e) => set({ publicAlias: e.target.value.toLowerCase() })}
            maxLength={42}
          />
        </Field>
        {aliasChanged && app.app_type === 'web' && (
          <Notice tone="warning" title="The app's address will change">
            Bookmarks to the old address stop working, and open sessions must relaunch from the portal.
          </Notice>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label="Sensitivity"
            error={errors.sensitivity}
            hint={locked ? lockHint : 'Sets mandatory guardrails such as MFA level and device posture.'}
          >
            <Select
              disabled={locked}
              value={f.sensitivity}
              onChange={(e) => set({ sensitivity: e.target.value as Sensitivity })}
              options={[
                { value: 'low', label: 'Low' },
                { value: 'medium', label: 'Medium' },
                { value: 'high', label: 'High' },
                { value: 'critical', label: 'Critical' },
              ]}
            />
          </Field>
          <Field label="Connector group" error={errors.connectorGroupId} hint={locked ? lockHint : undefined}>
            <Select
              disabled={locked}
              value={f.connectorGroupId}
              onChange={(e) => set({ connectorGroupId: e.target.value })}
              placeholder="Not assigned"
              options={(groups.data?.items ?? []).map((g) => ({
                value: g.id,
                label: `${g.name}${g.health === 'healthy' ? '' : ` (${g.health.replace('_', ' ')})`}`,
              }))}
            />
          </Field>
        </div>
        {app.app_type === 'web' && (
          <Switch
            checked={f.mcpServer}
            disabled={locked}
            onChange={(v) => set({ mcpServer: v })}
            label="This is an MCP server"
            description={
              locked
                ? lockHint
                : "Only AI agents reach it, one message at a time. DNB checks every tool call against the agent's tool rules, records it, and shows the agent only the tools it may use."
            }
          />
        )}
        {app.app_type === 'web' && f.mcpServer && (
          <Field
            label="MCP endpoint"
            hint={
              locked ? lockHint : 'The one path the server answers MCP on. Agents reach no other path of this server.'
            }
            error={errors.mcpPath}
          >
            <Input
              disabled={locked}
              value={f.mcpPath}
              onChange={(e) => set({ mcpPath: e.target.value })}
              placeholder="/mcp"
            />
          </Field>
        )}
        {app.app_type === 'web' && !f.mcpServer && (
          <Field
            label="Sign-in addresses"
            hint={
              locked
                ? lockHint
                : 'Only if the app has its own single sign-on with SAML or OIDC form_post: where its provider sends people back, one per line, such as /saml/acs. Leave empty otherwise.'
            }
            error={errors.signInPaths}
          >
            <Textarea
              disabled={locked}
              value={f.signInPaths}
              onChange={(e) => set({ signInPaths: e.target.value })}
              rows={2}
            />
          </Field>
        )}
        {orig.mcpServer && !f.mcpServer && (
          <Notice tone="warning" title="Agents would no longer be limited to their tools">
            Without the MCP setting, agents reach this server with their HTTP rules only, and tool calls are not
            checked.
          </Notice>
        )}
        {sensitivityLowered && (
          <Notice tone="warning" title="Lowering sensitivity relaxes guardrails">
            Users may be able to reach this app with weaker sign-in or device posture than before.
          </Notice>
        )}
        {isAdmin && (
          <Field label="Owner" hint="Owners manage this app and review who has access." error={errors.ownerUserId}>
            {can('users:read') ? (
              <UserSelect
                value={f.ownerUserId}
                onChange={(ownerUserId) => set({ ownerUserId })}
                placeholder="No owner"
                status="active"
              />
            ) : (
              <Input disabled value={app.owner_name ?? 'No owner'} readOnly />
            )}
          </Field>
        )}
      </form>
    </Modal>
  );
}
