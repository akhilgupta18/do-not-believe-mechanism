import { useUnsavedWarning } from '../../lib/unsaved';
import { DATABASES, WEB_PROTOCOL_HINT, WEB_PROTOCOL_PORT, WEB_PROTOCOLS } from '../../lib/apps';
import { useRef, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  Boxes,
  CheckCircle2,
  Cpu,
  Database,
  Globe,
  Network,
  Plus,
  Rocket,
  Server,
  Terminal,
  XCircle,
} from 'lucide-react';
import { POLICY_TEMPLATES } from '@dnb/policy';
import { askReauth, http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import {
  APP_TYPE_DESCRIPTION,
  APP_TYPE_LABEL,
  CONNECTOR_STATUS_LABEL,
  CONNECTOR_STATUS_TONE,
  DEFAULT_PORT,
  GLOSSARY,
  SENSITIVITY_TONE,
} from '../../lib/labels';
import { describeGuardrail, SENSITIVITY_INFO } from '../../lib/policyText';
import { slugify } from '../../lib/format';
import type { AppType, ConnectorGroup, GroupRow, Sensitivity } from '../../lib/types';
import {
  Select,
  Badge,
  Button,
  Card,
  CardBody,
  Checkbox,
  Field,
  Input,
  Skeleton,
  Stepper,
  Term,
  Textarea,
  useToast,
  cx,
} from '../../components/ui';
import { ErrorBanner, FieldGroup, KeyValue, Notice, PageHeader } from '../../components/common';
import { MultiSelect } from '../../components/MultiSelect';
import { UserSelect } from '../../components/UserPicker';

export const WIZARD_STEPS = [
  'Choose type',
  'Internal address',
  'Owner',
  'Sensitivity',
  'Connector group',
  'Who should access',
  'Test connectivity',
  'Review & publish',
];

export const HOST_RE =
  /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$|^\d{1,3}(\.\d{1,3}){3}$/;
export const ALIAS_RE = /^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$/;

const TYPE_ICON: Record<AppType, ReactNode> = {
  web: <Globe className="h-5 w-5" />,
  ssh: <Terminal className="h-5 w-5" />,
  tcp: <Network className="h-5 w-5" />,
  database: <Database className="h-5 w-5" />,
  kubernetes: <Boxes className="h-5 w-5" />,
  generic: <Server className="h-5 w-5" />,
};
const DEFAULT_ICON: Record<AppType, string> = {
  web: '🌐',
  ssh: '🖥️',
  tcp: '🔌',
  database: '🗄️',
  kubernetes: '☸️',
  generic: '🔒',
};
/** API field → wizard step that owns it (to surface server validation errors in the right place). */
const FIELD_STEP: Record<string, number> = {
  appType: 0,
  name: 0,
  description: 0,
  internalHost: 1,
  internalPort: 1,
  protocol: 1,
  publicAlias: 1,
  ownerUserId: 2,
  sensitivity: 3,
  connectorGroupId: 4,
};

interface State {
  appType: AppType | null;
  name: string;
  description: string;
  host: string;
  port: string;
  portTouched: boolean;
  protocol: string;
  alias: string;
  aliasTouched: boolean;
  ownerUserId: string;
  sensitivity: Sensitivity | null;
  connectorGroupId: string;
  groupIds: string[];
  templateId: string;
  skipAccess: boolean;
}

/** `groupLater`: there is no connector group and this person can't create one, so the app is saved as a draft without it. */
export function validateStep(step: number, s: State, groupLater = false): Record<string, string> {
  const e: Record<string, string> = {};
  if (step === 0) {
    if (!s.appType) e.appType = 'Choose what kind of application this is.';
    if (!s.name.trim()) e.name = 'Give the application a name.';
    else if (s.name.trim().length > 80) e.name = 'Use at most 80 characters.';
  }
  if (step === 1) {
    const h = s.host.trim();
    if (!h) e.internalHost = 'Enter the internal hostname or IP address.';
    else if (/^[a-z]+:\/\//i.test(h) || h.includes('/'))
      e.internalHost = 'Enter a hostname or IP address only (no http:// or path), e.g. wiki.corp.internal';
    else if (!HOST_RE.test(h)) e.internalHost = "That doesn't look like a valid hostname or IP address.";
    const p = Number(s.port);
    if (!s.port || !Number.isInteger(p) || p < 1 || p > 65535) e.internalPort = 'Enter a port between 1 and 65535.';
    if (!ALIAS_RE.test(s.alias)) e.publicAlias = 'Use lowercase letters, numbers and dashes, e.g. team-wiki';
  }
  if (step === 3 && !s.sensitivity) e.sensitivity = 'Choose a sensitivity tier.';
  if (step === 4 && !s.connectorGroupId && !groupLater)
    e.connectorGroupId = 'Choose a connector group (or create one) so the app can be reached.';
  if (step === 5 && !s.skipAccess) {
    if (!s.groupIds.length) e.groupIds = 'Pick at least one group, or choose "Skip, I\'ll do it later".';
    if (!templatesFor(s.appType).some((t) => t.id === s.templateId)) e.templateId = 'Pick an access template.';
  }
  return e;
}

/** Nothing on an SSH, database or other raw connection can be made read-only: such a rule would let nobody in. */
const templatesFor = (type: State['appType']) =>
  POLICY_TEMPLATES.filter(
    (t) =>
      t.draft.effect === 'allow' &&
      (!type || type === 'web' || !(t.draft.obligations?.readOnly || t.draft.obligations?.browserIsolation)),
  );

function ChoiceCard({
  selected,
  onSelect,
  title,
  description,
  icon,
  children,
  name,
  value,
}: {
  selected: boolean;
  onSelect: () => void;
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  children?: ReactNode;
  name: string;
  value: string;
}) {
  return (
    <label
      className={cx(
        'relative flex cursor-pointer flex-col rounded-xl border p-4 transition focus-within:ring-2 focus-within:ring-indigo-500',
        selected
          ? 'border-indigo-600 bg-indigo-50/60 ring-1 ring-indigo-600 dark:border-indigo-400 dark:bg-indigo-500/10 dark:ring-indigo-400'
          : 'border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600',
      )}
    >
      <input type="radio" name={name} value={value} checked={selected} onChange={onSelect} className="sr-only" />
      <span className="flex items-center gap-3">
        {icon && (
          <span
            className={cx(
              'rounded-lg p-2',
              selected
                ? 'bg-indigo-600 text-white'
                : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300',
            )}
            aria-hidden
          >
            {icon}
          </span>
        )}
        <span className="font-semibold">{title}</span>
        {selected && <CheckCircle2 className="ml-auto h-5 w-5 text-indigo-600 dark:text-indigo-400" aria-hidden />}
      </span>
      {description && <span className="mt-2 text-sm text-slate-600 dark:text-slate-400">{description}</span>}
      {children}
    </label>
  );
}

export default function AppWizardPage() {
  useDocumentTitle('Register application');
  const { session, can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const me = session?.user;
  const [step, setStep] = useState(0);
  const [maxStep, setMaxStep] = useState(0);
  const [s, setS] = useState<State>({
    appType: null,
    name: '',
    description: '',
    host: '',
    port: '',
    portTouched: false,
    protocol: 'https',
    alias: '',
    aliasTouched: false,
    ownerUserId: me?.id ?? '',
    sensitivity: null,
    connectorGroupId: '',
    groupIds: [],
    templateId: 'standard-workforce',
    skipAccess: false,
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [appId, setAppId] = useState<string | null>(null);
  const [savedBody, setSavedBody] = useState<string>('');
  const [test, setTest] = useState<{
    ok: boolean;
    message: string;
    /** Not tried at all. */ untested?: boolean;
  } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [newGroup, setNewGroup] = useState({ open: false, name: '', location: '' });

  const cgroups = useApiQuery<{ items: ConnectorGroup[] }>(can('connectors:read') ? '/api/connector-groups' : null);
  const groups = useApiQuery<{ items: GroupRow[] }>(can('groups:read') ? '/api/groups' : null);
  // What this organization really requires for each sensitivity (null: switched off).
  const catalog = useApiQuery<{
    items: { id: string }[];
    guardrails?: Record<Sensitivity, Parameters<typeof describeGuardrail>[0]> | null;
  }>('/api/apps');
  const requires = (t: Sensitivity) =>
    catalog.data?.guardrails
      ? describeGuardrail(catalog.data.guardrails[t])
      : catalog.data
        ? ['No minimum requirements (switched off in Settings)']
        : [];
  useUnsavedWarning(!!(s.name || s.host));
  /** The rule at the end needs a sign-in of the last 30 minutes: better now than after eight steps. */
  const [started] = useState(() => Date.now());
  const oldSignIn = can('policies:write') && !!me && started - Date.parse(me.sessionStartedAt) > 15 * 60_000;
  const canPolicy = can('policies:write') || can('policies:request');
  const templates = templatesFor(s.appType);

  const set = (patch: Partial<State>) => setS((x) => ({ ...x, ...patch }));
  // Only the first default; the person may clear the owner afterwards
  useEffect(() => {
    if (!s.ownerUserId && me) set({ ownerUserId: me.id });
  }, [me]);

  // Every app gets its own origin, isolated from this console.
  const preview = (session?.appUrlTemplate ?? 'https://{alias}.apps.example.com/').replace(
    '{alias}',
    s.alias || '<alias>',
  );

  const body = useMemo(
    () => ({
      name: s.name.trim(),
      description: s.description.trim(),
      appType: s.appType,
      internalHost: s.host.trim(),
      internalPort: Number(s.port),
      publicAlias: s.alias,
      sensitivity: s.sensitivity ?? 'medium',
      ownerUserId: s.ownerUserId || undefined,
      connectorGroupId: s.connectorGroupId || null,
      icon: s.appType ? DEFAULT_ICON[s.appType] : '',
      ...(s.appType === 'web' || s.appType === 'database' ? { protocol: s.protocol } : {}),
    }),
    [s],
  );

  // A result is about the address that was tested.
  useEffect(() => {
    setTest(null);
  }, [s.appType, s.host, s.port, s.protocol, s.connectorGroupId]);

  const goto = (i: number) => {
    setErrors({});
    setError(null);
    setStep(i);
    setMaxStep((m) => Math.max(m, i));
  };
  const next = () => {
    const e = validateStep(step, s, groupLater);
    setErrors(e);
    if (Object.keys(e).length) return;
    goto(step + 1);
  };

  const applyApiError = (err: unknown) => {
    setError(err);
    if (isApiError(err)) {
      const f = err.fields;
      const keys = Object.keys(f);
      if (keys.length) {
        const target = Math.min(...keys.map((k) => FIELD_STEP[k] ?? step));
        setErrors(f);
        setStep(target);
      }
    }
  };

  /** Create the app as a draft (once), or PATCH it if the user went back and changed something. */
  const ensureApp = async (): Promise<string> => {
    const json = JSON.stringify(body);
    if (appId) {
      if (json !== savedBody) {
        const { ownerUserId: _o, ...rest } = body;
        await http.patch(`/api/apps/${appId}`, can('apps:write') ? body : rest);
        setSavedBody(json);
      }
      return appId;
    }
    const r = await http.post<{ id: string; signingSecret?: string }>('/api/apps', body);
    setAppId(r.id);
    setSavedBody(json);
    if (r.signingSecret) createdSecret.current = r.signingSecret;
    return r.id;
  };

  const where = useRef('');
  where.current = [s.host, s.port, s.protocol, s.connectorGroupId].join('|');
  useEffect(() => {
    setTest(null);
  }, [where.current]);
  const runTest = async () => {
    setBusy('test');
    setError(null);
    setTest(null);
    try {
      const id = await ensureApp();
      const tried = where.current;
      const r = await http.post<{ ok: boolean; message: string }>(`/api/apps/${id}/test-connectivity`);
      if (tried === where.current) setTest(r); // gone back and changed meanwhile: it says nothing about the new address
    } catch (err) {
      // An owner's draft is tested once a security admin has approved its address: say so where the result goes.
      if (isApiError(err) && (err.details as { reason?: string } | undefined)?.reason === 'ADDRESS_NOT_APPROVED')
        setTest({ ok: false, untested: true, message: err.message });
      else applyApiError(err);
    } finally {
      setBusy(null);
    }
  };

  const createNewGroup = async () => {
    if (!newGroup.name.trim()) {
      setErrors({ newGroupName: 'Enter a name for the group.' });
      return;
    }
    setBusy('group');
    try {
      const r = await http.post<{ id: string }>('/api/connector-groups', {
        name: newGroup.name.trim(),
        location: newGroup.location.trim(),
      });
      await cgroups.reload();
      set({ connectorGroupId: r.id });
      setNewGroup({ open: false, name: '', location: '' });
      toast.success('Connector group created', 'Deploy a connector into it from the Connectors page.');
    } catch (err) {
      setErrors(isApiError(err) && err.code === 'CONFLICT' ? { newGroupName: err.message } : {});
      toast.error(err);
    } finally {
      setBusy(null);
    }
  };

  const createdSecret = useRef<string | null>(null);
  /** What was created on an earlier try: a retry changes it instead of leaving the first choice behind. */
  const created = useRef<{ id: string; as: string } | null>(null);
  const finish = async (publish: boolean) => {
    setBusy(publish ? 'publish' : 'draft');
    setError(null);
    try {
      const id = await ensureApp();
      let policyNote = '';
      const wanted = !s.skipAccess && s.groupIds.length > 0 && canPolicy;
      const choice = JSON.stringify([s.groupIds, s.templateId, body]); // a request is withdrawn by the server when the app changes
      if (created.current && (!wanted || created.current.as !== choice)) {
        await http
          .del(`/api/policies/${created.current.id}`)
          // Gone, or no longer the owner's to take back: the server withdrew the request because the app changed, or somebody decided it.
          .catch((e: unknown) => {
            if (!isApiError(e) || !(e.status === 404 || (e.status === 403 && !can('policies:write')))) throw e;
          });
        created.current = null;
      }
      if (wanted && !created.current) {
        // Never another one in its place: what is published is what was chosen.
        const t = templates.find((x) => x.id === s.templateId);
        if (!t)
          throw new Error('Choose an access template again: the one chosen before does not fit this type of app.');
        const groupNames = (groups.data?.items ?? [])
          .filter((g) => s.groupIds.includes(g.id))
          .map((g) => g.name)
          .join(', ');
        const policy = {
          ...t.draft,
          name: `${groupNames} → ${s.name.trim()}`.slice(0, 120),
          description: `${t.name}: ${t.description}`,
          subjects: { groups: s.groupIds },
          targets: { applications: [id] },
          conditions: t.draft.conditions ?? {},
          obligations: t.draft.obligations ?? {},
        };
        if (can('policies:write')) {
          created.current = { id: (await http.post<{ id: string }>('/api/policies', policy)).id, as: choice };
          policyNote = 'Access policy created.';
        } else {
          created.current = { id: (await http.post<{ id: string }>('/api/policies/requests', policy)).id, as: choice };
          policyNote = 'Policy request sent to your security team for approval.';
        }
      }
      if (publish) {
        const r = await http.post<{ ok: boolean; warning?: string }>(`/api/apps/${id}/publish`);
        toast.success(`${s.name} is published`, [policyNote, r.warning].filter(Boolean).join(' ') || undefined);
      } else toast.success(`${s.name} saved as draft`, policyNote || undefined);
      // Hand the one-time signing secret to the app page (router state, never the URL).
      void nav(`/admin/apps/${id}`, {
        state: createdSecret.current ? { signingSecret: createdSecret.current } : undefined,
      });
    } catch (err) {
      // The dialog about the sign-in says that nothing was changed, but the draft is there.
      if (isApiError(err) && err.code === 'REAUTH_REQUIRED')
        toast.toast({
          title: `${s.name} is saved as a draft`,
          description:
            "Only the rule is missing. Confirm it's you with a passkey and press the button again. If you sign in again instead, open the draft under Applications and add the rule there.",
          variant: 'info',
        });
      else applyApiError(err);
    } finally {
      setBusy(null);
    }
  };

  const groupOpts = cgroups.data?.items ?? [];
  const groupLater = !!cgroups.data && groupOpts.length === 0 && !can('connectors:write');
  const otherOwner = useApiQuery<{ display_name: string }>(
    step === 7 && s.ownerUserId && s.ownerUserId !== me?.id && can('users:read') ? `/api/users/${s.ownerUserId}` : null,
  );
  const selectedGroup = groupOpts.find((g) => g.id === s.connectorGroupId);
  const ownerName =
    s.ownerUserId === me?.id ? `${me?.displayName} (you)` : (otherOwner.data?.display_name ?? s.ownerUserId);

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/apps', label: 'Applications' }}
        title="Register a private application"
        description="Eight short steps. Nothing is exposed until you publish and a policy grants access (default deny)."
      />
      <Stepper steps={WIZARD_STEPS} current={step} onSelect={(i) => goto(i)} maxReachable={maxStep} />
      <Card>
        <CardBody className="space-y-6">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-indigo-600 dark:text-indigo-400">
              Step {step + 1} of {WIZARD_STEPS.length}
            </p>
            <h2 className="mt-1 text-lg font-semibold">{WIZARD_STEPS[step]}</h2>
          </div>
          {error ? <ErrorBanner error={error} /> : null}

          {step === 0 && (
            <div className="space-y-6">
              {oldSignIn && (
                <Notice title="Confirm it's you before you start">
                  The last step creates a rule that gives people access, which needs a sign-in of the last 30 minutes.
                  Doing it now saves you from typing all this twice.{' '}
                  <button
                    type="button"
                    className="link"
                    onClick={() => askReauth('Creating a rule that gives access needs a recent sign-in.')}
                  >
                    Confirm now
                  </button>
                </Notice>
              )}
              <FieldGroup legend="What kind of application is it?" error={errors.appType}>
                <div
                  className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
                  role="radiogroup"
                  aria-label="Application type"
                >
                  {(Object.keys(APP_TYPE_LABEL) as AppType[]).map((t) => (
                    <ChoiceCard
                      key={t}
                      name="appType"
                      value={t}
                      selected={s.appType === t}
                      icon={TYPE_ICON[t]}
                      title={APP_TYPE_LABEL[t]}
                      description={APP_TYPE_DESCRIPTION[t]}
                      onSelect={() =>
                        set({
                          appType: t,
                          // A template that this type doesn't offer has to be chosen again.
                          ...(templatesFor(t).some((x) => x.id === s.templateId) ? {} : { templateId: '' }),
                          protocol: t === 'database' ? 'postgres' : 'https',
                          port: s.portTouched ? s.port : String(DEFAULT_PORT[t]),
                        })
                      }
                    />
                  ))}
                </div>
              </FieldGroup>
              <div className="grid gap-4 md:grid-cols-2">
                <Field label="Application name" required error={errors.name} hint="Shown to users in the portal.">
                  <Input
                    value={s.name}
                    maxLength={80}
                    placeholder="Team Wiki"
                    onChange={(e) =>
                      set({ name: e.target.value, alias: s.aliasTouched ? s.alias : slugify(e.target.value) })
                    }
                  />
                </Field>
                <Field label="Description" error={errors.description} hint="Optional. Helps users recognise the app.">
                  <Textarea
                    rows={2}
                    value={s.description}
                    maxLength={500}
                    onChange={(e) => set({ description: e.target.value })}
                  />
                </Field>
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Where does the connector find this app inside your network? The address is never exposed to users.
              </p>
              <div className="grid gap-4 md:grid-cols-[1fr_10rem]">
                <Field
                  label="Internal hostname or IP"
                  required
                  error={errors.internalHost}
                  hint="As resolved from the connector, e.g. wiki.corp.internal or 10.0.4.12"
                >
                  <Input
                    value={s.host}
                    onChange={(e) => set({ host: e.target.value })}
                    placeholder="wiki.corp.internal"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </Field>
                <Field
                  label="Port"
                  required
                  error={errors.internalPort}
                  hint={s.appType ? `Default for ${APP_TYPE_LABEL[s.appType]}: ${DEFAULT_PORT[s.appType]}` : undefined}
                >
                  <Input
                    inputMode="numeric"
                    value={s.port}
                    onChange={(e) => set({ port: e.target.value.replace(/\D/g, '').slice(0, 5), portTouched: true })}
                  />
                </Field>
              </div>
              {s.appType === 'web' && (
                <Field label="Connection" error={errors.protocol} hint={WEB_PROTOCOL_HINT} className="max-w-xs">
                  <Select
                    value={s.protocol}
                    onChange={(e) =>
                      set({
                        protocol: e.target.value,
                        port: s.portTouched ? s.port : WEB_PROTOCOL_PORT[e.target.value]!,
                      })
                    }
                    options={WEB_PROTOCOLS}
                  />
                </Field>
              )}
              {s.appType === 'database' && (
                <Field
                  label="Database"
                  error={errors.protocol}
                  hint="DNB can sign in to PostgreSQL, MySQL and MariaDB by itself. Others work with their own passwords."
                  className="max-w-xs"
                >
                  <Select
                    value={s.protocol}
                    onChange={(e) => {
                      const d = DATABASES.find((x) => x.value === e.target.value)!;
                      set({ protocol: d.value, port: s.portTouched || !d.port ? s.port : d.port });
                    }}
                    options={DATABASES}
                  />
                </Field>
              )}
              <Field
                label="Public alias"
                required
                error={errors.publicAlias}
                hint="Lowercase letters, numbers and dashes. Used in the app's address."
              >
                <Input
                  value={s.alias}
                  onChange={(e) => set({ alias: e.target.value.toLowerCase(), aliasTouched: true })}
                  placeholder="team-wiki"
                  spellCheck={false}
                />
              </Field>
              <div className="rounded-lg border border-dashed border-slate-300 p-3 dark:border-slate-700">
                <p className="text-xs font-medium text-slate-500">
                  {s.appType === 'web' || !s.appType ? 'Users will open it at' : 'Users will connect with'}
                </p>
                <p
                  className="mt-1 break-all font-mono text-sm text-indigo-700 dark:text-indigo-300"
                  data-testid="alias-preview"
                >
                  {s.appType && s.appType !== 'web' ? `dnb connect ${s.alias || '<alias>'}  ·  ${preview}` : preview}
                </p>
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="max-w-lg space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                The owner is responsible for the app: they can check health, view access logs and request policy
                changes.
              </p>
              {can('apps:write') && can('users:read') ? (
                <Field label="Application owner" error={errors.ownerUserId}>
                  <UserSelect
                    value={s.ownerUserId}
                    onChange={(ownerUserId) => set({ ownerUserId })}
                    status="active"
                    meId={me?.id}
                  />
                </Field>
              ) : (
                <Notice title={`Owner: ${me?.displayName ?? 'you'}`}>
                  Application owners register apps they own. A security admin can transfer ownership later.
                </Notice>
              )}
            </div>
          )}

          {step === 3 && (
            <FieldGroup
              legend={
                <>
                  How sensitive is this app? <Term tip={GLOSSARY.sensitivity}>What does this do?</Term>
                </>
              }
              error={errors.sensitivity}
              hint="Each tier enforces tenant guardrails on top of any policy — so a too-permissive policy can't expose a critical app."
            >
              <div className="grid gap-3 md:grid-cols-2" role="radiogroup" aria-label="Sensitivity">
                {(['low', 'medium', 'high', 'critical'] as Sensitivity[]).map((t) => (
                  <ChoiceCard
                    key={t}
                    name="sensitivity"
                    value={t}
                    selected={s.sensitivity === t}
                    title={
                      <span className="flex items-center gap-2">
                        {SENSITIVITY_INFO[t]!.title} <Badge tone={SENSITIVITY_TONE[t]}>{t}</Badge>
                      </span>
                    }
                    description={`e.g. ${SENSITIVITY_INFO[t]!.example}`}
                    onSelect={() => set({ sensitivity: t })}
                  >
                    <ul className="mt-3 space-y-1 text-sm">
                      {requires(t).map((r) => (
                        <li key={r} className="flex items-start gap-2">
                          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" aria-hidden />
                          {r}
                        </li>
                      ))}
                    </ul>
                  </ChoiceCard>
                ))}
              </div>
            </FieldGroup>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Pick the <Term tip={GLOSSARY.connectorGroup}>connector group</Term> running in the same network as the
                app.
              </p>
              {cgroups.error && !cgroups.data ? (
                <ErrorBanner
                  error={cgroups.error}
                  title="Connector groups could not be loaded"
                  onRetry={cgroups.reload}
                />
              ) : cgroups.loading && !cgroups.data ? (
                <Skeleton className="h-24" />
              ) : groupLater ? (
                <Notice tone="warning" title="No connector groups yet">
                  Only an administrator can create one. Continue and save this app as a draft; once there is a connector
                  group, open the app, choose it under Edit, and publish.
                </Notice>
              ) : groupOpts.length === 0 ? (
                <Notice tone="warning" title="No connector groups yet">
                  Create one below, then deploy a connector into it from the Connectors page.
                </Notice>
              ) : (
                <FieldGroup legend="Connector group" error={errors.connectorGroupId}>
                  <div className="grid gap-3 md:grid-cols-2" role="radiogroup" aria-label="Connector group">
                    {groupOpts.map((g) => (
                      <ChoiceCard
                        key={g.id}
                        name="cg"
                        value={g.id}
                        selected={s.connectorGroupId === g.id}
                        icon={<Cpu className="h-5 w-5" />}
                        title={g.name}
                        description={`${g.location || 'No location'} · ${g.connectors.length} connector(s) · ${g.app_count} app(s)`}
                        onSelect={() => set({ connectorGroupId: g.id })}
                      >
                        <span className="mt-3">
                          <Badge tone={CONNECTOR_STATUS_TONE[g.health] ?? 'neutral'} dot>
                            {CONNECTOR_STATUS_LABEL[g.health] ?? g.health}
                          </Badge>
                        </span>
                      </ChoiceCard>
                    ))}
                  </div>
                </FieldGroup>
              )}
              {selectedGroup && selectedGroup.health !== 'healthy' && (
                <Notice tone="warning">
                  This group has no healthy connector right now. You can continue, but the connectivity test will fail
                  until one is online.
                </Notice>
              )}
              {can('connectors:write') &&
                (newGroup.open ? (
                  <div className="grid gap-3 rounded-xl border border-slate-200 p-4 dark:border-slate-700 md:grid-cols-[1fr_1fr_auto] md:items-end">
                    <Field label="New group name" error={errors.newGroupName}>
                      <Input
                        value={newGroup.name}
                        onChange={(e) => setNewGroup({ ...newGroup, name: e.target.value })}
                        placeholder="London office"
                      />
                    </Field>
                    <Field label="Location (optional)">
                      <Input
                        value={newGroup.location}
                        onChange={(e) => setNewGroup({ ...newGroup, location: e.target.value })}
                        placeholder="eu-west-2"
                      />
                    </Field>
                    <div className="flex gap-2">
                      <Button onClick={createNewGroup} loading={busy === 'group'}>
                        Create
                      </Button>
                      <Button variant="ghost" onClick={() => setNewGroup({ open: false, name: '', location: '' })}>
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <Button
                    variant="secondary"
                    icon={<Plus className="h-4 w-4" aria-hidden />}
                    onClick={() => setNewGroup({ ...newGroup, open: true })}
                  >
                    Create a new connector group
                  </Button>
                ))}
            </div>
          )}

          {step === 5 && (
            <div className="space-y-5">
              {!canPolicy ? (
                <Notice>You can't create policies. Ask a security admin to grant access after publishing.</Notice>
              ) : (
                <>
                  <p className="text-sm text-slate-600 dark:text-slate-400">
                    Choose who gets access and on what terms.{' '}
                    {!can('policies:write') &&
                      'As an application owner, this is sent as a policy request for approval.'}{' '}
                    The policy is created right after the app.
                  </p>
                  <Checkbox
                    checked={s.skipAccess}
                    onChange={(v) => set({ skipAccess: v })}
                    label="Skip, I'll do it later"
                    description="Without a policy nobody can open the app (default deny)."
                  />
                  {!s.skipAccess && (
                    <>
                      <FieldGroup legend="Groups" error={errors.groupIds}>
                        <MultiSelect
                          label="Groups"
                          invalid={!!errors.groupIds}
                          options={(groups.data?.items ?? []).map((g) => ({
                            value: g.id,
                            label: g.name,
                            hint: `${g.member_count} members`,
                          }))}
                          value={s.groupIds}
                          onChange={(v) => set({ groupIds: v })}
                        />
                      </FieldGroup>
                      <FieldGroup legend="Access template" error={errors.templateId}>
                        <div className="grid gap-3 md:grid-cols-2" role="radiogroup" aria-label="Access template">
                          {templates.map((t) => (
                            <ChoiceCard
                              key={t.id}
                              name="tpl"
                              value={t.id}
                              selected={s.templateId === t.id}
                              title={t.name}
                              description={t.description}
                              onSelect={() => set({ templateId: t.id })}
                            >
                              <span className="mt-2 text-xs text-slate-500">Recommended for: {t.recommendedFor}</span>
                            </ChoiceCard>
                          ))}
                        </div>
                      </FieldGroup>
                    </>
                  )}
                </>
              )}
            </div>
          )}

          {step === 6 && !s.connectorGroupId && (
            <Notice title="Nothing to test yet">
              The test needs a connector group. Skip it for now, and run it from the app page once a group is chosen.
            </Notice>
          )}
          {step === 6 && s.connectorGroupId && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                We'll save the app as a <strong>draft</strong> (if not saved yet) and ask a connector in{' '}
                <strong>{selectedGroup?.name ?? 'the selected group'}</strong> to reach{' '}
                <code className="font-mono">
                  {s.host}:{s.port}
                </code>
                .
              </p>
              <Button onClick={runTest} loading={busy === 'test'} icon={<Network className="h-4 w-4" aria-hidden />}>
                {test ? 'Run test again' : 'Test connectivity'}
              </Button>
              {test &&
                (test.ok ? (
                  <Notice tone="success" icon={<CheckCircle2 className="h-5 w-5" />} title="Connection succeeded">
                    {test.message}
                  </Notice>
                ) : test.untested ? (
                  <Notice tone="warning" title="Not tested yet">
                    {test.message}
                  </Notice>
                ) : (
                  <Notice tone="danger" icon={<XCircle className="h-5 w-5" />} title="Connection failed">
                    <p>{test.message}</p>
                    <p className="mt-2 font-medium">Troubleshooting</p>
                    <ul className="list-disc space-y-1 pl-5">
                      <li>Is a connector in this group online? Check the Connectors page.</li>
                      <li>
                        Can the connector host resolve <code className="font-mono">{s.host}</code> (DNS)?
                      </li>
                      <li>Do firewall rules allow the connector to reach port {s.port}?</li>
                      <li>
                        You can continue and publish anyway; users will see the app as unavailable until it's reachable.
                      </li>
                    </ul>
                  </Notice>
                ))}
              {appId && (
                <p className="text-xs text-slate-500">
                  Saved as draft · ID <span className="font-mono">{appId}</span>
                </p>
              )}
            </div>
          )}

          {step === 7 && (
            <div className="space-y-5">
              <KeyValue
                items={[
                  ['Name', `${s.name}`],
                  ['Type', s.appType ? APP_TYPE_LABEL[s.appType] : '—'],
                  [
                    'Internal address',
                    <code key="a" className="font-mono">
                      {s.appType === 'web' ? `${s.protocol}://` : ''}
                      {s.host}:{s.port}
                    </code>,
                  ],
                  [
                    'Public address',
                    <code key="p" className="break-all font-mono">
                      {preview}
                    </code>,
                  ],
                  ['Owner', ownerName],
                  [
                    'Sensitivity',
                    s.sensitivity
                      ? `${SENSITIVITY_INFO[s.sensitivity]!.title} — ${requires(s.sensitivity).join(', ')}`
                      : '—',
                  ],
                  ['Connector group', selectedGroup?.name ?? '—'],
                  [
                    'Access',
                    s.skipAccess || !canPolicy || !s.groupIds.length
                      ? 'No policy yet (nobody can access it)'
                      : `${(groups.data?.items ?? [])
                          .filter((g) => s.groupIds.includes(g.id))
                          .map((g) => g.name)
                          .join(', ')} · ${templates.find((t) => t.id === s.templateId)?.name}`,
                  ],
                  [
                    'Connectivity',
                    test ? (
                      test.ok ? (
                        <Badge key="t" tone="success" dot>
                          Reachable
                        </Badge>
                      ) : (
                        <Badge key="t" tone="danger" dot>
                          Failed
                        </Badge>
                      )
                    ) : (
                      <Badge key="t">Not tested</Badge>
                    ),
                  ],
                ]}
              />
              {!s.connectorGroupId && (
                <Notice tone="warning" title="Save as a draft for now">
                  Publishing needs a connector group, and there is none yet. Ask an administrator to create one.
                </Notice>
              )}
              {(s.skipAccess || !canPolicy || !s.groupIds.length) && (
                <Notice tone="warning">
                  Published apps without an allow policy are invisible to users. You can add a policy from the app page.
                </Notice>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-5 dark:border-slate-800">
            <Button
              variant="ghost"
              onClick={() => goto(step - 1)}
              disabled={step === 0}
              icon={<ArrowLeft className="h-4 w-4" aria-hidden />}
            >
              Back
            </Button>
            {step < WIZARD_STEPS.length - 1 ? (
              <Button onClick={next} disabled={busy === 'test'}>
                {step === 6 && !test ? 'Skip test' : 'Continue'} <ArrowRight className="h-4 w-4" aria-hidden />
              </Button>
            ) : (
              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" onClick={() => finish(false)} loading={busy === 'draft'} disabled={!!busy}>
                  Save as draft
                </Button>
                <Button
                  onClick={() => finish(true)}
                  loading={busy === 'publish'}
                  disabled={!!busy || !s.connectorGroupId}
                  icon={<Rocket className="h-4 w-4" aria-hidden />}
                >
                  Publish
                </Button>
              </div>
            )}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}
