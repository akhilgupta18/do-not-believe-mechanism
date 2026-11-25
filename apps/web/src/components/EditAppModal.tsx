import { useEffect, useState, type FormEvent } from 'react';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import type { AppDetail, ConnectorGroup, Sensitivity, UserRow } from '../lib/types';
import { Button, Field, Input, Modal, Select, Textarea, useToast } from './ui';
import { Notice } from './common';

const HOST_RE = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$|^\d{1,3}(\.\d{1,3}){3}$/;
const ALIAS_RE = /^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$/;

interface Form {
  name: string; description: string; environment: string; internalHost: string; internalPort: string;
  publicAlias: string; sensitivity: Sensitivity; connectorGroupId: string; ownerUserId: string;
}

const fromApp = (a: AppDetail): Form => ({
  name: a.name, description: a.description, environment: a.environment, internalHost: a.internal_host, internalPort: String(a.internal_port),
  publicAlias: a.public_alias, sensitivity: a.sensitivity, connectorGroupId: a.connector_group_id ?? '', ownerUserId: a.owner_user_id ?? '',
});

/** Edit an application's configuration after the onboarding wizard. Sends only changed fields. */
export function EditAppModal({ app, open, onClose, onSaved }: { app: AppDetail; open: boolean; onClose: () => void; onSaved: () => void }) {
  const { can, session } = useSession();
  const toast = useToast();
  const isAdmin = can('apps:write');
  // Once live, an app's target, connector group and sensitivity are security-admin only (anti-retargeting).
  const locked = !isAdmin && app.status !== 'draft';
  const lockHint = 'Only a security admin can change this once the app is published.';
  const users = useApiQuery<{ items: UserRow[] }>(open && isAdmin && can('users:read') ? '/api/users' : null, { status: 'active', limit: 500 });
  const groups = useApiQuery<{ items: ConnectorGroup[] }>(open && can('connectors:read') ? '/api/connector-groups' : null);
  const [f, setF] = useState<Form>(() => fromApp(app));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (open) { setF(fromApp(app)); setErrors({}); } }, [open, app]);
  const set = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));

  const orig = fromApp(app);
  const changed = (Object.keys(f) as (keyof Form)[]).filter((k) => f[k] !== orig[k]);
  const aliasChanged = f.publicAlias !== orig.publicAlias;
  const sensitivityLowered = ['low', 'medium', 'high', 'critical'].indexOf(f.sensitivity) < ['low', 'medium', 'high', 'critical'].indexOf(orig.sensitivity);

  const validate = (): Record<string, string> => {
    const e: Record<string, string> = {};
    if (!f.name.trim()) e.name = 'Enter a name.';
    if (!HOST_RE.test(f.internalHost.trim())) e.internalHost = 'Enter a hostname or IP only (no http:// or path).';
    const port = Number(f.internalPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) e.internalPort = 'Enter a port between 1 and 65535.';
    if (!ALIAS_RE.test(f.publicAlias)) e.publicAlias = 'Use lowercase letters, numbers and dashes.';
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
      else body[k] = typeof f[k] === 'string' ? (f[k] as string).trim() : f[k];
    }
    setSaving(true);
    try {
      await http.patch(`/api/apps/${app.id}`, body);
      toast.success(`${f.name} updated`, changed.includes('internalHost') || changed.includes('internalPort') || changed.includes('connectorGroupId') ? 'Run "Test connectivity" to check the new address.' : undefined);
      onSaved();
      onClose();
    } catch (err) {
      if (isApiError(err) && Object.keys(err.fields).length) setErrors(err.fields);
      else toast.error(err);
    } finally { setSaving(false); }
  };

  const appUrl = (session?.appUrlTemplate ?? 'https://{alias}.apps.example.com/').replace('{alias}', f.publicAlias || '<alias>');

  return (
    <Modal open={open} onClose={onClose} size="lg" title={`Edit ${app.name}`} description="Changes apply immediately and are recorded in the audit log."
      footer={<>
        <Button variant="secondary" onClick={onClose}>Cancel</Button>
        <Button type="submit" form="edit-app" loading={saving} disabled={!changed.length}>Save changes</Button>
      </>}>
      <form id="edit-app" onSubmit={submit} className="space-y-4" noValidate>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" required error={errors.name}><Input value={f.name} onChange={(e) => set({ name: e.target.value })} maxLength={80} /></Field>
          <Field label="Environment">
            <Select value={f.environment} onChange={(e) => set({ environment: e.target.value })} options={[{ value: 'production', label: 'Production' }, { value: 'staging', label: 'Staging' }, { value: 'development', label: 'Development' }]} />
          </Field>
        </div>
        <Field label="Description" error={errors.description}><Textarea value={f.description} onChange={(e) => set({ description: e.target.value })} maxLength={500} rows={2} /></Field>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label="Internal host" required className="sm:col-span-2" hint={locked ? lockHint : "As seen from the connector."} error={errors.internalHost}><Input disabled={locked} value={f.internalHost} onChange={(e) => set({ internalHost: e.target.value })} /></Field>
          <Field label="Port" required error={errors.internalPort}><Input disabled={locked} inputMode="numeric" value={f.internalPort} onChange={(e) => set({ internalPort: e.target.value.replace(/\D/g, '').slice(0, 5) })} /></Field>
        </div>
        <Field label="Public alias" required hint={app.app_type === 'web' ? `Users reach it at ${appUrl}` : undefined} error={errors.publicAlias}>
          <Input value={f.publicAlias} onChange={(e) => set({ publicAlias: e.target.value.toLowerCase() })} maxLength={42} />
        </Field>
        {aliasChanged && app.app_type === 'web' && <Notice tone="warning" title="The app's address will change">Bookmarks to the old address stop working, and open sessions must relaunch from the portal.</Notice>}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Sensitivity" hint={locked ? lockHint : "Sets mandatory guardrails such as MFA level and device posture."}>
            <Select disabled={locked} value={f.sensitivity} onChange={(e) => set({ sensitivity: e.target.value as Sensitivity })} options={[{ value: 'low', label: 'Low' }, { value: 'medium', label: 'Medium' }, { value: 'high', label: 'High' }, { value: 'critical', label: 'Critical' }]} />
          </Field>
          <Field label="Connector group" error={errors.connectorGroupId} hint={locked ? lockHint : undefined}>
            <Select disabled={locked} value={f.connectorGroupId} onChange={(e) => set({ connectorGroupId: e.target.value })} placeholder="Not assigned"
              options={(groups.data?.items ?? []).map((g) => ({ value: g.id, label: `${g.name}${g.health === 'healthy' ? '' : ` (${g.health.replace('_', ' ')})`}` }))} />
          </Field>
        </div>
        {sensitivityLowered && <Notice tone="warning" title="Lowering sensitivity relaxes guardrails">Users may be able to reach this app with weaker sign-in or device posture than before.</Notice>}
        {isAdmin && (
          <Field label="Owner" hint="Owners manage this app and review who has access." error={errors.ownerUserId}>
            <Select value={f.ownerUserId} onChange={(e) => set({ ownerUserId: e.target.value })} placeholder="No owner"
              options={(users.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.display_name} (${u.email})` }))} />
          </Field>
        )}
      </form>
    </Modal>
  );
}
