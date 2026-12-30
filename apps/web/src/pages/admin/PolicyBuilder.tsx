import { useUnsavedWarning } from '../../lib/unsaved';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  FlaskConical,
  Gauge,
  LayoutTemplate,
  Save,
  Sparkles,
  Trash2,
  Wand2,
} from 'lucide-react';
import { describePolicy } from '@dnb/policy';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { DEVICE_REQ_LABEL, GLOSSARY, outcomeLabel } from '../../lib/labels';
import { cleanDraft, emptyDraft, jsonProblem, parseCountries, toDraft, validateDraft } from '../../lib/policyDraft';
import type {
  AppRow,
  DeviceRow,
  GroupRow,
  ImpactResponse,
  ParseResponse,
  PolicyDraft,
  PolicyItem,
  PolicyTemplate,
  Sensitivity,
  SimulateResponse,
  UserDetail,
} from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  ConfirmDialog,
  Field,
  Input,
  Select,
  Skeleton,
  Switch,
  TabPanel,
  Tabs,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Term,
  Textarea,
  useToast,
  cx,
} from '../../components/ui';
import { ErrorBanner, FieldGroup, Notice, OutcomeBadge, PageHeader } from '../../components/common';
import { DecisionDetails } from '../../components/DecisionDetails';
import { MultiSelect } from '../../components/MultiSelect';
import { UserMultiSelect, UserSelect, useUserPicker } from '../../components/UserPicker';
import { PolicyBadges } from './Policies';

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const SENS: Sensitivity[] = ['low', 'medium', 'high', 'critical'];

/** What the policy names but nobody can choose any more is still shown, so that it can be taken out. */
function withGone<T extends { value: string; label: string }>(
  options: T[],
  chosen: string[] | undefined,
  known: boolean,
  what: string,
): (T | { value: string; label: string; hint?: string })[] {
  return known
    ? [
        ...options,
        ...(chosen ?? [])
          .filter((id) => !options.some((o) => o.value === id))
          .map((id) => ({ value: id, label: `${what} (${id})` })),
      ]
    : options;
}

function CountriesInput({
  label,
  value,
  onChange,
  error,
  hint,
  placeholder,
}: {
  label: string;
  value: string[] | undefined;
  onChange: (v: string[] | undefined) => void;
  error?: string;
  hint?: string;
  placeholder?: string;
}) {
  const [text, setText] = useState((value ?? []).join(', '));
  useEffect(() => {
    if (parseCountries(text).join(',') !== (value ?? []).join(',')) setText((value ?? []).join(', '));
    // Take the outside value only when it changes, not while the person is typing
  }, [value]);
  return (
    <Field label={label} error={error} hint={hint}>
      <Input
        value={text}
        placeholder={placeholder}
        onChange={(e) => {
          setText(e.target.value);
          const l = parseCountries(e.target.value);
          onChange(l.length ? l : undefined);
        }}
      />
    </Field>
  );
}

function Section({ title, children, description }: { title: ReactNode; description?: ReactNode; children: ReactNode }) {
  return (
    <section className="space-y-4 border-t border-slate-200 pt-5 first:border-0 first:pt-0 dark:border-slate-800">
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        {description && <p className="text-xs text-slate-500 dark:text-slate-400">{description}</p>}
      </div>
      {children}
    </section>
  );
}

export default function PolicyBuilderPage() {
  const { id } = useParams();
  const isNew = !id;
  const [params] = useSearchParams();
  const { can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  useDocumentTitle(isNew ? 'New policy' : 'Edit policy');
  const canWrite = can('policies:write');
  const requestOnly = !canWrite && can('policies:request');

  const existing = useApiQuery<PolicyItem>(id ? `/api/policies/${id}` : null);
  const groupsQ = useApiQuery<{ items: GroupRow[] }>(can('groups:read') ? '/api/groups' : null);
  const appsQ = useApiQuery<{ items: AppRow[] }>(can('apps:read') ? '/api/apps' : null);
  const templatesQ = useApiQuery<{ items: PolicyTemplate[] }>('/api/policies/templates');

  const [draft, setDraft] = useState<PolicyDraft>(() => {
    const d = emptyDraft();
    const app = params.get('app');
    if (app) d.targets = { applications: [app] };
    return d;
  });
  const people = useUserPicker(can('users:read'), draft.subjects.users ?? []);
  const [loaded, setLoaded] = useState(isNew);
  /** The version this draft was made from: saving is refused if someone else changed the policy meanwhile. */
  const [baseVersion, setBaseVersion] = useState<number | undefined>(undefined);
  const [mode, setMode] = useState<'simple' | 'advanced'>('simple');
  const [json, setJson] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [apiErrors, setApiErrors] = useState<Record<string, string>>({});
  const [saveError, setSaveError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Natural language
  const [nl, setNl] = useState('');
  const [parse, setParse] = useState<ParseResponse | null>(null);
  const [parsing, setParsing] = useState(false);
  const [showTemplates, setShowTemplates] = useState(isNew);

  // Simulation / impact
  const [sim, setSim] = useState({ userId: '', appId: '', deviceId: '', authStrength: 'mfa', country: '', risk: '' });
  const [simResult, setSimResult] = useState<(SimulateResponse & { of: string }) | null>(null);
  const [simBusy, setSimBusy] = useState(false);
  const [showTrace, setShowTrace] = useState(false);
  const [impact, setImpact] = useState<(ImpactResponse & { forDraft: string }) | null>(null);
  const [impactBusy, setImpactBusy] = useState(false);
  const simUser = useApiQuery<UserDetail>(sim.userId && can('users:read') ? `/api/users/${sim.userId}` : null);

  useEffect(() => {
    if (existing.data && !loaded) {
      setDraft(toDraft(existing.data as never));
      setBaseVersion(existing.data.version);
      setLoaded(true);
    }
  }, [existing.data, loaded]);

  const refs = useMemo(
    () => ({
      groups: (groupsQ.data?.items ?? []).map((g) => ({ id: g.id, name: g.name })),
      apps: (appsQ.data?.items ?? []).map((a) => ({ id: a.id, name: a.name })),
      users: [...people.known.values()].map((u) => ({ id: u.id, name: u.display_name })),
    }),
    [groupsQ.data, appsQ.data, people.known],
  );

  const clean = useMemo(() => cleanDraft(draft), [draft]);
  const errors = useMemo(() => ({ ...validateDraft(draft), ...apiErrors }), [draft, apiErrors]);
  const valid = Object.keys(validateDraft(draft)).length === 0;
  const preview = useMemo(() => {
    const hasWho = !!(
      clean.subjects.everyone ||
      clean.subjects.groups?.length ||
      clean.subjects.users?.length ||
      clean.subjects.roles?.length ||
      clean.subjects.agents?.length ||
      clean.subjects.allAgents
    );
    const hasApps = !!(clean.targets.all || clean.targets.applications?.length || clean.targets.sensitivities?.length);
    if (!hasWho || !hasApps)
      return `Choose ${!hasWho ? 'who this applies to' : ''}${!hasWho && !hasApps ? ' and ' : ''}${!hasApps ? 'which applications' : ''} to see a summary.`;
    return describePolicy(clean, refs);
  }, [clean, refs]);
  const draftKey = JSON.stringify(clean);
  const original = existing.data;
  /** What a simulation was about: with another person, app or rule its answer says nothing. */
  const simKey = JSON.stringify([sim, valid ? clean : null]);
  const [startedAs, setStartedAs] = useState<string | null>(null);
  useEffect(() => {
    if (loaded && startedAs === null) setStartedAs(draftKey);
  }, [loaded, draftKey, startedAs]);
  useUnsavedWarning(startedAs !== null && startedAs !== draftKey && (isNew || canWrite));
  const needsImpact =
    !isNew && canWrite && original?.status === 'active' && (original.mode === 'enforce' || clean.mode === 'enforce');
  const impactFresh = impact?.forDraft === draftKey;
  const badJson = mode === 'advanced' && !!jsonError;
  // The API names the exact place ("conditions.allowedCountries.0"): it belongs to the field around it.
  const err = (k: string) =>
    (showErrors || apiErrors[k] ? errors[k] : undefined) ??
    Object.entries(apiErrors).find(([path]) => path.startsWith(`${k}.`))?.[1];

  const update = (fn: (d: PolicyDraft) => PolicyDraft) => {
    setDraft((d) => fn(structuredClone(d)));
    setApiErrors({});
  };
  const cond = (patch: Partial<PolicyDraft['conditions']>) =>
    update((d) => ({ ...d, conditions: { ...d.conditions, ...patch } }));

  const switchMode = (m: string) => {
    if (m === 'advanced') {
      setJson(JSON.stringify(clean, null, 2));
      setJsonError(null);
    }
    setMode(m as 'simple' | 'advanced');
  };
  const onJson = (text: string) => {
    setJson(text);
    try {
      const v = JSON.parse(text) as PolicyDraft;
      if (!v || typeof v !== 'object' || !v.subjects || !v.targets)
        throw new Error('The policy needs "subjects" and "targets" objects.');
      if (v.effect !== 'allow' && v.effect !== 'deny') throw new Error('"effect" must be "allow" or "deny".');
      const problem = jsonProblem(v as never);
      if (problem) throw new Error(problem);
      setDraft(toDraft(v as never));
      setJsonError(null);
    } catch (e) {
      setJsonError(e instanceof Error ? e.message : 'Invalid JSON');
    }
  };

  const runParse = async () => {
    if (nl.trim().length < 3) return;
    setParsing(true);
    setParse(null);
    try {
      setParse(await http.post<ParseResponse>('/api/policies/parse', { text: nl.trim() }));
    } catch (e) {
      toast.error(e);
    } finally {
      setParsing(false);
    }
  };
  /** What the sentence said and the form doesn't: stays on the page, or it would be saved without it. */
  const [leftOut, setLeftOut] = useState<string[]>([]);
  const useParse = () => {
    if (!parse?.draft) return;
    setLeftOut(parse.warnings);
    // A policy that exists keeps whether it is on, how it works and its place: the sentence is about who and what.
    setDraft((d) => ({
      ...toDraft({ ...parse.draft } as never),
      ...(original
        ? { name: d.name, description: d.description, enabled: d.enabled, mode: d.mode, priority: d.priority }
        : {}),
    }));
    setMode('simple');
    setParse(null);
    toast.success('Applied to the form', 'Review the details below before saving.');
  };
  const applyTemplate = (t: PolicyTemplate) => {
    update((d) => ({
      ...d,
      ...t.draft,
      ...(original ? { enabled: d.enabled, mode: d.mode, priority: d.priority } : {}),
      name: d.name || t.name,
      description: d.description || t.description,
      conditions: { ...(t.draft.conditions ?? {}) },
      obligations: { ...(t.draft.obligations ?? {}) },
      subjects: d.subjects,
      targets: d.targets,
    }));
    setMode('simple');
    setJsonError(null); // the JSON on screen would still be the old policy
    setShowTemplates(false);
    toast.success(`Template "${t.name}" applied`, 'Now choose who and which apps.');
  };

  const runSim = async () => {
    if (!sim.userId || !sim.appId) return;
    if (badJson) {
      setShowErrors(true);
      toast.error(
        new Error('Correct the JSON first: the simulation would be about the last version that could be read.'),
        'Simulation not run',
      );
      return;
    }
    setSimBusy(true);
    setSimResult(null);
    try {
      const r = await http.post<SimulateResponse>('/api/policies/simulate', {
        userId: sim.userId,
        appId: sim.appId,
        deviceId: sim.deviceId || null,
        authStrength: sim.authStrength,
        country: sim.country || undefined,
        riskScore: sim.risk === '' ? undefined : Number(sim.risk),
        ...(valid ? { draft: clean, replacePolicyId: id } : {}),
      });
      setSimResult({ ...r, of: simKey });
    } catch (e) {
      toast.error(e, 'Simulation failed');
    } finally {
      setSimBusy(false);
    }
  };
  const [deleteImpact, setDeleteImpact] = useState<ImpactResponse | null>(null);
  const askDelete = () => {
    setDeleting(true);
    setDeleteImpact(null);
    http.post<ImpactResponse>('/api/policies/impact', { deletePolicyId: id }).then(setDeleteImpact, () => undefined); // a help, not a condition
  };
  const runImpact = async () => {
    if (!valid || badJson) {
      setShowErrors(true);
      return;
    }
    setImpactBusy(true);
    try {
      const r = await http.post<ImpactResponse>('/api/policies/impact', { draft: clean, replacePolicyId: id });
      setImpact({ ...r, forDraft: draftKey });
    } catch (e) {
      toast.error(e, 'Impact preview failed');
    } finally {
      setImpactBusy(false);
    }
  };

  const save = async () => {
    setShowErrors(true);
    setSaveError(null);
    // The draft is the last text that could be read, not what is on the screen.
    if (badJson) {
      toast.toast({
        variant: 'error',
        title: 'The JSON has an error',
        description: 'Nothing was saved. Fix it, or go back to the simple form.',
      });
      return;
    }
    if (!valid) {
      toast.toast({ variant: 'error', title: 'Fix the highlighted fields first' });
      return;
    }
    if (needsImpact && !impactFresh) {
      toast.toast({
        variant: 'error',
        title: 'Preview impact first',
        description: 'Changes to an enforced policy need an impact preview before saving.',
      });
      return;
    }
    setSaving(true);
    try {
      if (isNew && requestOnly) {
        await http.post('/api/policies/requests', clean);
        toast.success('Policy request submitted', 'A security admin will review it.');
        void nav('/admin/policies?tab=requested');
      } else if (isNew) {
        const r = await http.post<{ id: string; warning?: string }>('/api/policies', clean);
        toast.success('Policy created');
        if (r.warning) toast.error(new Error(r.warning), 'Check this policy');
        void nav(`/admin/policies/${r.id}`, { replace: true });
        setLoaded(false);
        void existing.reload();
      } else {
        const r = await http.patch<{ version: number; warning?: string }>(`/api/policies/${id}`, {
          ...clean,
          version: baseVersion,
        });
        setBaseVersion(r.version);
        setStartedAs(draftKey);
        toast.success(`Policy saved (v${r.version})`);
        if (r.warning) toast.error(new Error(r.warning), 'Check this policy');
        void existing.reload();
      }
    } catch (e) {
      setSaveError(e);
      if (isApiError(e)) setApiErrors(e.fields);
    } finally {
      setSaving(false);
    }
  };

  if (!isNew && existing.error && !existing.data)
    return <ErrorBanner error={existing.error} onRetry={existing.reload} />;
  if (!isNew && !loaded)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-72" />
        <Skeleton className="h-96" />
      </div>
    );

  const changedElsewhere =
    !isNew &&
    isApiError(saveError) &&
    (saveError.details as { reason?: string } | undefined)?.reason === 'POLICY_CHANGED';
  const loadLatest = async () => {
    try {
      const p = await http.get<PolicyItem>(`/api/policies/${id}`);
      // Back to the form: the JSON editor still holds the discarded text, and typing in it would bring that back.
      setDraft(toDraft(p as never));
      setBaseVersion(p.version);
      existing.setData(() => p);
      setStartedAs(null);
      setMode('simple');
      setJsonError(null);
      setSaveError(null);
      setApiErrors({});
      setShowErrors(false);
      setImpact(null);
    } catch (e) {
      toast.error(e, 'Your changes are still here: the latest version could not be loaded');
    }
  };

  const readOnly = !isNew && !canWrite;
  const ownAppsOnly = !can('apps:write') && !can('audit:read');
  const trace = simResult?.decision.trace; // not sent to app owners
  const s = draft.subjects;
  const t = draft.targets;
  const c = draft.conditions;
  const whoMode = s.everyone ? 'everyone' : 'specific';
  const whatMode = t.all ? 'all' : t.sensitivities ? 'tiers' : 'apps';
  const devices: DeviceRow[] | UserDetail['devices'] = simUser.data?.devices ?? [];

  // Agent access rules have their own editor (API surface, source networks, rate limits): this builder
  // is for people. Point there instead of showing an empty "who" that could be saved over the rule.
  const agentRule = !isNew && !!(s.agents?.length || s.allAgents);
  if (agentRule) {
    const one = s.agents?.length === 1 ? s.agents[0] : undefined;
    return (
      <div className="space-y-6">
        <PageHeader back={{ to: '/admin/policies', label: 'Policies' }} title={draft.name || 'Agent access rule'} />
        <Notice title="This is an AI agent access rule">
          It is managed on the agent's page, where its applications, API methods and paths, source networks and request
          budget are shown.
          <div className="mt-3">
            {one ? (
              <Link className="font-medium underline" to={`/admin/agents/${one}`}>
                Open the agent
              </Link>
            ) : (
              <Link className="font-medium underline" to="/admin/agents">
                Open Agents
              </Link>
            )}
          </div>
        </Notice>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/policies', label: 'Policies' }}
        title={isNew ? (requestOnly ? 'Request a policy' : 'New policy') : draft.name || 'Policy'}
        description={
          isNew
            ? 'Describe it in plain English, start from a template, or build it field by field. Always simulate before you save.'
            : original && (
                <span className="inline-flex flex-wrap items-center gap-2">
                  <PolicyBadges p={original} />{' '}
                  <span>
                    Version {original.version} · status {original.status}
                  </span>
                </span>
              )
        }
        actions={
          !readOnly && (
            <>
              {!isNew && canWrite && (
                <Button variant="ghost" onClick={askDelete} icon={<Trash2 className="h-4 w-4" aria-hidden />}>
                  Delete
                </Button>
              )}
              <Button onClick={save} loading={saving} icon={<Save className="h-4 w-4" aria-hidden />}>
                {requestOnly ? 'Submit request' : isNew ? 'Create policy' : 'Save changes'}
              </Button>
            </>
          )
        }
      />

      {requestOnly && isNew && (
        <Notice title="This will be sent for approval">
          As an application owner you can request policies for apps you own. A security admin reviews and approves them.
        </Notice>
      )}
      {readOnly && <Notice>You have read-only access to policies.</Notice>}
      {leftOut.length > 0 && (
        <Notice tone="warning" title="Not everything in your sentence is in the form">
          <ul className="list-disc pl-5">
            {leftOut.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
          <Button size="sm" variant="ghost" onClick={() => setLeftOut([])}>
            I have checked it
          </Button>
        </Notice>
      )}
      {saveError ? <ErrorBanner error={saveError} title="The policy couldn't be saved" /> : null}
      {changedElsewhere && (
        <Button variant="secondary" onClick={loadLatest}>
          Discard my changes and load the latest version
        </Button>
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="space-y-6">
          {!readOnly && (
            <Card>
              <CardHeader
                title={
                  <span className="inline-flex items-center gap-2">
                    <Sparkles className="h-4 w-4 text-indigo-500" aria-hidden />
                    Describe it
                  </span>
                }
                description='Write the rule in plain English, e.g. "Allow Engineering to access GitLab from managed devices with MFA".'
              />
              <CardBody className="space-y-3">
                <Field label="Policy in plain English">
                  <Textarea
                    rows={2}
                    value={nl}
                    onChange={(e) => setNl(e.target.value)}
                    placeholder="Allow Finance to access Payroll with security keys during business hours"
                    maxLength={500}
                  />
                </Field>
                <Button
                  variant="subtle"
                  onClick={runParse}
                  loading={parsing}
                  disabled={nl.trim().length < 3}
                  icon={<Wand2 className="h-4 w-4" aria-hidden />}
                >
                  Translate
                </Button>
                {parse && (
                  <div
                    className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-700"
                    aria-live="polite"
                  >
                    <p className="text-sm font-semibold">Here's what I understood</p>
                    {parse.understood.length > 0 && (
                      <ul className="space-y-1" aria-label="Understood">
                        {parse.understood.map((u) => (
                          <li key={u} className="flex items-start gap-2 text-sm">
                            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" aria-hidden />
                            {u}
                          </li>
                        ))}
                      </ul>
                    )}
                    {parse.warnings.length > 0 && (
                      <ul className="space-y-1" aria-label="Warnings">
                        {parse.warnings.map((w) => (
                          <li key={w} className="flex items-start gap-2 text-sm text-amber-800 dark:text-amber-300">
                            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                            {w}
                          </li>
                        ))}
                      </ul>
                    )}
                    {parse.summary && (
                      <p className="rounded-lg bg-slate-50 p-2 text-sm italic dark:bg-slate-800/60">{parse.summary}</p>
                    )}
                    <div className="flex gap-2">
                      <Button size="sm" onClick={useParse} disabled={!parse.draft}>
                        Use this
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setParse(null)}>
                        Discard
                      </Button>
                    </div>
                  </div>
                )}
              </CardBody>
            </Card>
          )}

          {!readOnly && (
            <Card>
              <button
                type="button"
                onClick={() => setShowTemplates((x) => !x)}
                aria-expanded={showTemplates}
                className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left"
              >
                <span>
                  <span className="inline-flex items-center gap-2 font-semibold">
                    <LayoutTemplate className="h-4 w-4 text-indigo-500" aria-hidden />
                    Templates
                  </span>
                  <span className="block text-sm text-slate-500">
                    Proven starting points. Applying one keeps your "who" and "which apps".
                  </span>
                </span>
                <ChevronDown
                  className={cx('h-5 w-5 text-slate-400 transition-transform', showTemplates && 'rotate-180')}
                  aria-hidden
                />
              </button>
              {showTemplates && (
                <div className="grid gap-3 border-t border-slate-200 p-5 dark:border-slate-800 md:grid-cols-2">
                  {templatesQ.loading && !templatesQ.data ? (
                    <Skeleton className="h-24" />
                  ) : (
                    (templatesQ.data?.items ?? []).map((tp) => (
                      <div
                        key={tp.id}
                        className="flex flex-col rounded-xl border border-slate-200 p-4 dark:border-slate-700"
                      >
                        <div className="flex items-center gap-2">
                          <p className="font-medium">{tp.name}</p>
                          <Badge tone={tp.draft.effect === 'allow' ? 'success' : 'danger'}>{tp.draft.effect}</Badge>
                        </div>
                        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{tp.description}</p>
                        <p className="mt-1 text-xs text-slate-500">For: {tp.recommendedFor}</p>
                        <Button
                          size="sm"
                          variant="secondary"
                          className="mt-3 self-start"
                          onClick={() => applyTemplate(tp)}
                        >
                          Use template
                        </Button>
                      </div>
                    ))
                  )}
                </div>
              )}
            </Card>
          )}

          <Card>
            <div className="px-5 pt-3">
              <Tabs
                idBase="pb"
                value={mode}
                onChange={switchMode}
                tabs={[
                  { id: 'simple', label: 'Simple' },
                  { id: 'advanced', label: 'Advanced (JSON)' },
                ]}
              />
            </div>
            {mode === 'simple' ? (
              <TabPanel id="simple" idBase="pb">
                <fieldset disabled={readOnly} className="space-y-0 p-5">
                  <Section title="Basics">
                    <div className="grid gap-4 md:grid-cols-2">
                      <Field label="Name" required error={err('name')}>
                        <Input
                          value={draft.name}
                          onChange={(e) => update((d) => ({ ...d, name: e.target.value }))}
                          maxLength={120}
                          placeholder="Engineering → GitLab"
                        />
                      </Field>
                      <Field
                        label="Priority"
                        error={err('priority')}
                        hint="When several allow policies apply, the lowest number decides (with its obligations). Deny always wins."
                      >
                        <Input
                          type="number"
                          min={0}
                          max={10000}
                          value={Number.isNaN(draft.priority) ? '' : draft.priority}
                          onChange={(e) =>
                            update((d) => ({
                              ...d,
                              priority: e.target.value === '' ? Number.NaN : Number(e.target.value),
                            }))
                          }
                        />
                      </Field>
                    </div>
                    <Field label="Description">
                      <Textarea
                        rows={2}
                        value={draft.description ?? ''}
                        onChange={(e) => update((d) => ({ ...d, description: e.target.value }))}
                        maxLength={1000}
                      />
                    </Field>
                    <div className="grid gap-4 md:grid-cols-2">
                      <Field label="Effect">
                        <Select
                          value={draft.effect}
                          onChange={(e) => update((d) => ({ ...d, effect: e.target.value as 'allow' | 'deny' }))}
                          options={[
                            { value: 'allow', label: 'Allow — grant access when requirements are met' },
                            { value: 'deny', label: 'Deny — block (always wins)' },
                          ]}
                        />
                      </Field>
                      <Field label={<Term tip={GLOSSARY.monitorMode}>Mode</Term>}>
                        <Select
                          value={draft.mode}
                          onChange={(e) => update((d) => ({ ...d, mode: e.target.value as 'enforce' | 'monitor' }))}
                          options={[
                            { value: 'enforce', label: 'Enforce' },
                            { value: 'monitor', label: 'Monitor only (log what would happen)' },
                          ]}
                        />
                      </Field>
                    </div>
                    <Switch
                      checked={draft.enabled}
                      onChange={(v) => update((d) => ({ ...d, enabled: v }))}
                      label="Enabled"
                      description="Disabled policies are kept but never evaluated."
                    />
                  </Section>

                  <Section title="Who" description="Who this policy applies to.">
                    <FieldGroup legend="Applies to" error={err('subjects')}>
                      <div className="flex flex-wrap gap-4">
                        <label className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="radio"
                            name="who"
                            checked={whoMode === 'everyone'}
                            onChange={() => update((d) => ({ ...d, subjects: { everyone: true } }))}
                            className="accent-indigo-600"
                          />
                          Everyone
                        </label>
                        <label className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="radio"
                            name="who"
                            checked={whoMode === 'specific'}
                            onChange={() => update((d) => ({ ...d, subjects: { groups: [], users: [] } }))}
                            className="accent-indigo-600"
                          />
                          Specific groups or users
                        </label>
                      </div>
                    </FieldGroup>
                    {whoMode === 'specific' && (
                      <div className="grid gap-4 md:grid-cols-2 [&>*]:min-w-0">
                        <FieldGroup legend="Groups">
                          <MultiSelect
                            label="Groups"
                            options={withGone(
                              refs.groups.map((g) => ({ value: g.id, label: g.name })),
                              s.groups,
                              !!groupsQ.data,
                              'Deleted group',
                            )}
                            value={s.groups ?? []}
                            onChange={(v) => update((d) => ({ ...d, subjects: { ...d.subjects, groups: v } }))}
                          />
                        </FieldGroup>
                        <FieldGroup legend="Users">
                          <UserMultiSelect
                            label="Users"
                            picker={people}
                            value={s.users ?? []}
                            onChange={(v) => update((d) => ({ ...d, subjects: { ...d.subjects, users: v } }))}
                          />
                        </FieldGroup>
                      </div>
                    )}
                  </Section>

                  <Section title="Which apps">
                    <FieldGroup legend="Applies to" error={err('targets')}>
                      <div className="flex flex-wrap gap-4">
                        <label className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="radio"
                            name="what"
                            checked={whatMode === 'apps'}
                            onChange={() => update((d) => ({ ...d, targets: { applications: [] } }))}
                            className="accent-indigo-600"
                          />
                          Specific applications
                        </label>
                        <label className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="radio"
                            name="what"
                            checked={whatMode === 'tiers'}
                            onChange={() => update((d) => ({ ...d, targets: { sensitivities: ['high'] } }))}
                            className="accent-indigo-600"
                            disabled={requestOnly}
                          />
                          Sensitivity tiers
                        </label>
                        <label className="inline-flex items-center gap-2 text-sm">
                          <input
                            type="radio"
                            name="what"
                            checked={whatMode === 'all'}
                            onChange={() => update((d) => ({ ...d, targets: { all: true } }))}
                            className="accent-indigo-600"
                            disabled={requestOnly}
                          />
                          All applications
                        </label>
                      </div>
                    </FieldGroup>
                    {whatMode === 'apps' && (
                      <MultiSelect
                        label="Applications"
                        options={withGone(
                          (appsQ.data?.items ?? [])
                            .filter((a) => a.status !== 'decommissioned')
                            .map((a) => ({ value: a.id, label: a.name, hint: a.sensitivity })),
                          t.applications,
                          !!appsQ.data,
                          ownAppsOnly
                            ? "Another team's application, or one no longer in use"
                            : 'Application no longer in use',
                        )}
                        value={t.applications ?? []}
                        onChange={(v) => update((d) => ({ ...d, targets: { applications: v } }))}
                      />
                    )}
                    {whatMode === 'tiers' && (
                      <div className="flex flex-wrap gap-4">
                        {SENS.map((x) => (
                          <Checkbox
                            key={x}
                            label={`${x[0]!.toUpperCase()}${x.slice(1)}`}
                            checked={!!t.sensitivities?.includes(x)}
                            onChange={(v) =>
                              update((d) => ({
                                ...d,
                                targets: {
                                  ...d.targets,
                                  sensitivities: v
                                    ? [...(d.targets.sensitivities ?? []), x]
                                    : (d.targets.sensitivities ?? []).filter((y) => y !== x),
                                },
                              }))
                            }
                          />
                        ))}
                      </div>
                    )}
                  </Section>

                  <Section
                    title="Requirements"
                    description={
                      draft.effect === 'deny'
                        ? 'For a deny policy, these are mandatory requirements: access is blocked unless all are met. With none, it always blocks.'
                        : 'All must be met for access to be granted.'
                    }
                  >
                    <div className="grid gap-4 md:grid-cols-2">
                      <Field label={<Term tip={GLOSSARY.authStrength}>Sign-in strength</Term>}>
                        <Select
                          value={c.minAuthStrength ?? ''}
                          onChange={(e) =>
                            cond({
                              minAuthStrength: (e.target.value ||
                                undefined) as PolicyDraft['conditions']['minAuthStrength'],
                            })
                          }
                          options={[
                            { value: '', label: 'Any sign-in' },
                            { value: 'password', label: 'Password' },
                            { value: 'mfa', label: 'MFA' },
                            { value: 'phishing_resistant', label: 'Security key (phishing-resistant)' },
                          ]}
                        />
                      </Field>
                      <Field
                        label={
                          <>
                            Device <Term tip={GLOSSARY.posture}>posture</Term>
                          </>
                        }
                      >
                        <Select
                          value={c.device ?? 'any'}
                          onChange={(e) => cond({ device: e.target.value as PolicyDraft['conditions']['device'] })}
                          options={Object.entries(DEVICE_REQ_LABEL).map(([value, label]) => ({ value, label }))}
                        />
                      </Field>
                    </div>
                    <div className="grid gap-3 md:grid-cols-2">
                      <Checkbox
                        label="Require a company-managed device"
                        checked={!!c.requireManagedDevice}
                        onChange={(v) => cond({ requireManagedDevice: v || undefined })}
                      />
                      <Checkbox
                        label={
                          <>
                            Unmanaged devices get <Term tip={GLOSSARY.browserIsolation}>browser isolation</Term> instead
                            of deny
                          </>
                        }
                        checked={!!c.allowUnmanagedViaIsolation}
                        onChange={(v) => cond({ allowUnmanagedViaIsolation: v || undefined })}
                        description="Recommended for low-sensitivity web apps only."
                      />
                    </div>
                    <div className="grid gap-4 md:grid-cols-2">
                      <CountriesInput
                        label="Only from countries"
                        value={c.allowedCountries}
                        onChange={(v) => cond({ allowedCountries: v })}
                        error={err('conditions.allowedCountries')}
                        placeholder="US, DE"
                        hint="2-letter codes; empty = anywhere"
                      />
                      <CountriesInput
                        label="Block countries"
                        value={c.blockedCountries}
                        onChange={(v) => cond({ blockedCountries: v })}
                        error={err('conditions.blockedCountries')}
                        placeholder="KP, IR"
                      />
                    </div>
                    <div className="grid gap-4 md:grid-cols-2">
                      <Field
                        label={<Term tip={GLOSSARY.riskScore}>Maximum risk score</Term>}
                        error={err('conditions.maxRiskScore')}
                        hint="0–100; empty = no limit"
                      >
                        <Input
                          type="number"
                          min={0}
                          max={100}
                          value={c.maxRiskScore ?? ''}
                          onChange={(e) =>
                            cond({ maxRiskScore: e.target.value === '' ? undefined : Number(e.target.value) })
                          }
                        />
                      </Field>
                      <Field
                        label="Maximum sign-in age (minutes)"
                        error={err('conditions.maxSessionAgeMinutes')}
                        hint="Forces re-authentication; empty = session lifetime"
                      >
                        <Input
                          type="number"
                          min={1}
                          value={c.maxSessionAgeMinutes ?? ''}
                          onChange={(e) =>
                            cond({ maxSessionAgeMinutes: e.target.value === '' ? undefined : Number(e.target.value) })
                          }
                        />
                      </Field>
                    </div>
                    <Checkbox
                      label="Only during business hours"
                      checked={!!c.timeWindow}
                      onChange={(v) =>
                        cond({
                          timeWindow: v
                            ? {
                                days: [1, 2, 3, 4, 5],
                                startHour: 8,
                                endHour: 18,
                                timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
                              }
                            : undefined,
                        })
                      }
                    />
                    {c.timeWindow && (
                      <FieldGroup
                        legend="Allowed time window"
                        error={err('conditions.timeWindow')}
                        className="rounded-lg border border-slate-200 p-4 dark:border-slate-700"
                      >
                        <div className="flex flex-wrap gap-3">
                          {DAYS.map((dname, i) => (
                            <Checkbox
                              key={dname}
                              label={dname}
                              checked={c.timeWindow!.days.includes(i)}
                              onChange={(v) =>
                                cond({
                                  timeWindow: {
                                    ...c.timeWindow!,
                                    days: v
                                      ? [...c.timeWindow!.days, i].sort((a, b) => a - b)
                                      : c.timeWindow!.days.filter((x) => x !== i),
                                  },
                                })
                              }
                            />
                          ))}
                        </div>
                        <div className="grid gap-3 sm:grid-cols-3">
                          <Field label="From hour">
                            <Input
                              type="number"
                              min={0}
                              max={23}
                              value={c.timeWindow.startHour}
                              step={1}
                              onChange={(e) =>
                                cond({
                                  timeWindow: {
                                    ...c.timeWindow!,
                                    startHour: Math.min(23, Math.max(0, Math.trunc(Number(e.target.value) || 0))),
                                  },
                                })
                              }
                            />
                          </Field>
                          <Field label="Until hour">
                            <Input
                              type="number"
                              min={1}
                              max={24}
                              value={c.timeWindow.endHour}
                              step={1}
                              onChange={(e) =>
                                cond({
                                  timeWindow: {
                                    ...c.timeWindow!,
                                    endHour: Math.min(24, Math.max(1, Math.trunc(Number(e.target.value) || 1))),
                                  },
                                })
                              }
                            />
                          </Field>
                          <Field label="Timezone">
                            <Input
                              value={c.timeWindow.timezone}
                              onChange={(e) => cond({ timeWindow: { ...c.timeWindow!, timezone: e.target.value } })}
                              placeholder="Europe/Berlin"
                            />
                          </Field>
                        </div>
                      </FieldGroup>
                    )}
                  </Section>

                  <Section title="Obligations" description="Restrictions applied to granted sessions.">
                    <div className="grid gap-3 md:grid-cols-2">
                      <Checkbox
                        label="Read-only access"
                        description="Only read actions (e.g. GET requests) are allowed."
                        checked={!!draft.obligations?.readOnly}
                        onChange={(v) =>
                          update((d) => ({ ...d, obligations: { ...d.obligations, readOnly: v || undefined } }))
                        }
                      />
                      <Checkbox
                        label="Always use an isolated browser"
                        checked={!!draft.obligations?.browserIsolation}
                        onChange={(v) =>
                          update((d) => ({ ...d, obligations: { ...d.obligations, browserIsolation: v || undefined } }))
                        }
                      />
                    </div>
                  </Section>
                </fieldset>
              </TabPanel>
            ) : (
              <TabPanel id="advanced" idBase="pb" className="space-y-3 p-5">
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Edit the exact policy object sent to the API. Changes sync to the Simple view when valid.
                </p>
                <Field label="Policy JSON" error={jsonError ?? undefined}>
                  <Textarea
                    rows={22}
                    value={json}
                    onChange={(e) => onJson(e.target.value)}
                    spellCheck={false}
                    className="font-mono text-xs"
                    readOnly={readOnly}
                  />
                </Field>
                {!jsonError && (
                  <p className="inline-flex items-center gap-1 text-xs text-emerald-700 dark:text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                    Valid JSON
                  </p>
                )}
              </TabPanel>
            )}
          </Card>
        </div>

        <div className="space-y-6 xl:sticky xl:top-20 xl:self-start">
          <Card>
            <CardHeader title="In plain English" description="Updates as you edit." />
            <CardBody className="space-y-3">
              <p
                className="text-sm leading-relaxed text-slate-800 dark:text-slate-200"
                data-testid="policy-preview"
                aria-live="polite"
              >
                {readOnly && original?.summary ? original.summary : preview}
              </p>
              {showErrors && !valid && (
                <ul className="space-y-1 text-xs text-rose-700 dark:text-rose-400" aria-label="Problems">
                  {Object.values(validateDraft(draft)).map((m) => (
                    <li key={m}>• {m}</li>
                  ))}
                </ul>
              )}
              {draft.mode === 'monitor' && (
                <Notice tone="info">
                  Monitor mode: the decision is logged as <em>policy.monitor_mismatch</em> when it differs, but never
                  enforced.
                </Notice>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title={
                <span className="inline-flex items-center gap-2">
                  <FlaskConical className="h-4 w-4 text-indigo-500" aria-hidden />
                  Simulate
                </span>
              }
              description={
                valid
                  ? 'Evaluate this draft together with all other active policies.'
                  : 'Draft is incomplete — simulating current policies only.'
              }
            />
            <CardBody className="space-y-3">
              <Field label="User">
                {can('users:read') ? (
                  <UserSelect
                    guests
                    value={sim.userId}
                    onChange={(userId) => setSim({ ...sim, userId, deviceId: '' })}
                    placeholder="Choose a user…"
                  />
                ) : (
                  <Select value="" disabled placeholder="You can't list users" />
                )}
              </Field>
              <Field label="Application">
                <Select
                  value={sim.appId}
                  onChange={(e) => setSim({ ...sim, appId: e.target.value })}
                  placeholder="Choose an app…"
                  options={(appsQ.data?.items ?? []).map((a) => ({ value: a.id, label: a.name }))}
                />
              </Field>
              <Field label="Device" hint={sim.userId ? undefined : 'Pick a user to list their devices.'}>
                <Select
                  value={sim.deviceId}
                  onChange={(e) => setSim({ ...sim, deviceId: e.target.value })}
                  placeholder="No device (unregistered)"
                  disabled={!sim.userId}
                  options={devices.map((d) => ({
                    value: d.id,
                    label: `${d.name} — ${d.posture_status}${d.managed ? ', managed' : ''}`,
                  }))}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Sign-in">
                  <Select
                    value={sim.authStrength}
                    onChange={(e) => setSim({ ...sim, authStrength: e.target.value })}
                    options={[
                      { value: 'password', label: 'Password' },
                      { value: 'mfa', label: 'MFA' },
                      { value: 'phishing_resistant', label: 'Security key' },
                    ]}
                  />
                </Field>
                <Field label="Country">
                  <Input
                    value={sim.country}
                    onChange={(e) => setSim({ ...sim, country: e.target.value.toUpperCase().slice(0, 2) })}
                    placeholder="US"
                  />
                </Field>
              </div>
              <Field label="Risk score override" hint="Empty = the user's real risk">
                <Input
                  type="number"
                  min={0}
                  max={100}
                  value={sim.risk}
                  onChange={(e) => setSim({ ...sim, risk: e.target.value })}
                />
              </Field>
              <Button
                variant="secondary"
                className="w-full"
                onClick={runSim}
                loading={simBusy}
                disabled={!sim.userId || !sim.appId}
              >
                Run simulation
              </Button>
              {simResult && simResult.of !== simKey && (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  Something changed since the last simulation: run it again.
                </p>
              )}
              {simResult?.of === simKey && (
                <div
                  className="space-y-3 rounded-xl border border-slate-200 p-4 dark:border-slate-700"
                  aria-live="polite"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">Outcome:</span>
                    <OutcomeBadge outcome={simResult.decision.outcome} />
                    {simResult.riskScore !== undefined && (
                      <span className="text-xs text-slate-500">risk {simResult.riskScore}</span>
                    )}
                  </div>
                  <DecisionDetails reasons={simResult.decision.reasons} remediation={simResult.decision.remediation} />
                  {simResult.decision.monitor.length > 0 && (
                    <p className="text-xs text-sky-700 dark:text-sky-300">
                      Monitor-mode:{' '}
                      {simResult.decision.monitor
                        .map((m) => `${m.policyName} would ${outcomeLabel(m.wouldDecide).toLowerCase()}`)
                        .join('; ')}
                    </p>
                  )}
                  {trace && (
                    <button
                      type="button"
                      onClick={() => setShowTrace((x) => !x)}
                      aria-expanded={showTrace}
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                    >
                      Evaluation trace{' '}
                      <ChevronDown
                        className={cx('h-3.5 w-3.5 transition-transform', showTrace && 'rotate-180')}
                        aria-hidden
                      />
                    </button>
                  )}
                  {trace && showTrace && (
                    <ol className="space-y-2 text-xs">
                      {trace.map((tr) => (
                        <li key={tr.policyId} className="rounded-lg bg-slate-50 p-2 dark:bg-slate-800/60">
                          <p className="font-medium">
                            {tr.policyName}{' '}
                            <span className="text-slate-500">
                              ({tr.effect}, {tr.mode})
                            </span>
                          </p>
                          <p className="text-slate-500">
                            Subject {tr.subjectMatched ? 'matched' : 'not matched'} · target{' '}
                            {tr.targetMatched ? 'matched' : 'not matched'} ·{' '}
                            {tr.satisfied ? 'satisfied' : 'not satisfied'}
                          </p>
                          {tr.conditions.length > 0 && (
                            <ul className="mt-1 space-y-0.5">
                              {tr.conditions.map((cr, i) => (
                                <li
                                  key={i}
                                  className={
                                    cr.passed
                                      ? 'text-emerald-700 dark:text-emerald-400'
                                      : 'text-rose-700 dark:text-rose-400'
                                  }
                                >
                                  {cr.passed ? '✓' : '✗'} {cr.message}
                                </li>
                              ))}
                            </ul>
                          )}
                        </li>
                      ))}
                      {trace.length === 0 && (
                        <li className="text-slate-500">No policies were evaluated (pre-check decided).</li>
                      )}
                    </ol>
                  )}
                </div>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title={
                <span className="inline-flex items-center gap-2">
                  <Gauge className="h-4 w-4 text-indigo-500" aria-hidden />
                  Impact
                </span>
              }
              description={
                needsImpact
                  ? 'Required before saving changes to an enforced policy.'
                  : ownAppsOnly
                    ? 'See who gains or loses access to your apps.'
                    : 'See who gains or loses access across all users and published apps.'
              }
            />
            <CardBody className="space-y-3">
              <Button
                variant={needsImpact && !impactFresh ? 'primary' : 'secondary'}
                className="w-full"
                onClick={runImpact}
                loading={impactBusy}
              >
                Preview impact
              </Button>
              {(needsImpact || impact) && !impactFresh && (
                <p className="text-xs text-amber-700 dark:text-amber-300">
                  {impact
                    ? 'The draft changed since the last preview — run it again.'
                    : 'Run an impact preview to enable saving.'}
                </p>
              )}
              {impact && (
                <div className="space-y-3">
                  <div className="grid grid-cols-3 gap-2 text-center">
                    <div className="rounded-lg bg-emerald-50 p-2 dark:bg-emerald-500/10">
                      <p className="text-lg font-semibold tabular-nums text-emerald-700 dark:text-emerald-300">
                        {impact.gained}
                      </p>
                      <p className="text-xs">gain access</p>
                    </div>
                    <div className="rounded-lg bg-rose-50 p-2 dark:bg-rose-500/10">
                      <p className="text-lg font-semibold tabular-nums text-rose-700 dark:text-rose-300">
                        {impact.lost}
                      </p>
                      <p className="text-xs">lose access</p>
                    </div>
                    <div className="rounded-lg bg-slate-100 p-2 dark:bg-slate-800">
                      <p className="text-lg font-semibold tabular-nums">{impact.changed}</p>
                      <p className="text-xs">changed</p>
                    </div>
                  </div>
                  <p className="text-xs text-slate-500">
                    {impact.evaluated} user-app pairs evaluated. {impact.assumptions}
                  </p>
                  {impact.changes.length > 0 && (
                    <div className="max-h-72 overflow-auto rounded-lg border border-slate-200 dark:border-slate-700">
                      <Table caption="Access changes">
                        <THead>
                          <tr>
                            <TH>User</TH>
                            <TH>App</TH>
                            <TH>Before → after</TH>
                          </tr>
                        </THead>
                        <TBody>
                          {impact.changes.map((ch, i) => (
                            <TR key={i}>
                              <TD className="text-xs">{ch.email}</TD>
                              <TD className="text-xs">{ch.app}</TD>
                              <TD className="text-xs">
                                <span className="whitespace-nowrap">
                                  {outcomeLabel(ch.before)} → <strong>{outcomeLabel(ch.after)}</strong>
                                </span>
                              </TD>
                            </TR>
                          ))}
                        </TBody>
                      </Table>
                    </div>
                  )}
                </div>
              )}
            </CardBody>
          </Card>
        </div>
      </div>

      <ConfirmDialog
        open={deleting}
        onClose={() => setDeleting(false)}
        title="Delete this policy?"
        confirmLabel="Delete policy"
        requireText={original && /^[\x20-\x7e]+$/.test(original.name) ? original.name : 'delete'}
        description={`${original?.effect === 'deny' ? 'This policy blocks access. Without it, whoever another policy allows gets in from their next request.' : "Access granted by this policy ends at each user's next request."}${deleteImpact ? ` ${deleteImpact.gained} would gain access and ${deleteImpact.lost} would lose it (people and apps counted one by one). ${deleteImpact.assumptions}` : ''}`}
        onConfirm={async () => {
          try {
            await http.del(`/api/policies/${id}`);
            toast.success('Policy deleted');
            void nav('/admin/policies');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
