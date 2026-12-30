import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, ChevronDown, Circle, CircleDashed, HelpCircle } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import type { Onboarding, OnboardingStep } from '../../lib/types';
import {
  Badge,
  Button,
  ButtonLink,
  Card,
  CardBody,
  Field,
  Input,
  ProgressBar,
  Skeleton,
  useToast,
  cx,
} from '../../components/ui';
import { ErrorBanner, PageHeader } from '../../components/common';

/** Steps the platform can't detect by itself and that may be marked complete / skipped. */
const MANUAL = new Set(['identity', 'test_access', 'audit', 'users', 'organization']);

function OrgForm({
  initial,
  onSaved,
  autoFocus,
}: {
  initial: Onboarding['organization'];
  onSaved: () => void;
  autoFocus?: boolean;
}) {
  const toast = useToast();
  const [name, setName] = useState(initial?.name ?? '');
  const [domain, setDomain] = useState(initial?.domain ?? '');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (autoFocus) ref.current?.focus();
  }, [autoFocus]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (name.trim().length < 2) errs.name = 'Enter at least 2 characters.';
    if (domain && !/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain.trim())) errs.domain = 'Enter a domain like example.com';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      await http.put('/api/onboarding/organization', { name: name.trim(), domain: domain.trim() || null });
      toast.success('Organization saved');
      onSaved();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      onSubmit={submit}
      className="mt-3 grid gap-3 rounded-lg border border-slate-200 p-4 dark:border-slate-800 sm:grid-cols-[1fr_1fr_auto] sm:items-end"
      noValidate
    >
      <Field label="Organization name" error={errors.name}>
        <Input ref={ref} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Corp" />
      </Field>
      <Field
        label="Primary email domain"
        error={errors.domain}
        hint="For display only. To let people sign in with just their email, verify the domain in Settings → Email domains."
      >
        <Input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="acme.example" />
      </Field>
      <Button type="submit" loading={busy}>
        Save
      </Button>
    </form>
  );
}

function StepRow({
  step,
  index,
  canWrite,
  onVerdict,
  org,
  onOrgSaved,
  focusOrganization,
}: {
  step: OnboardingStep;
  index: number;
  canWrite: boolean;
  onVerdict: (key: string, v: 'complete' | 'skip' | 'reset') => Promise<void>;
  org: Onboarding['organization'];
  onOrgSaved: () => void;
  focusOrganization?: boolean;
}) {
  const mayAddIdp = useSession().can('*'); // the wizard is for super admins; the others see the list
  const [help, setHelp] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const done = step.status === 'complete';
  const skipped = step.status === 'skipped';
  const act = async (v: 'complete' | 'skip' | 'reset') => {
    setBusy(v);
    try {
      await onVerdict(step.key, v);
    } finally {
      setBusy(null);
    }
  };
  const Icon = done ? CheckCircle2 : skipped ? CircleDashed : Circle;
  return (
    <li className="px-5 py-4" data-testid={`step-${step.key}`}>
      <div className="flex flex-wrap items-start gap-4">
        <Icon
          className={cx(
            'mt-0.5 h-6 w-6 shrink-0',
            done ? 'text-emerald-600' : skipped ? 'text-slate-400' : 'text-slate-300 dark:text-slate-600',
          )}
          aria-hidden
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold">
              <span className="sr-only">Step {index + 1}: </span>
              {step.title}
            </h3>
            {done ? (
              <Badge tone="success" dot>
                {step.automatic ? 'Complete (detected)' : 'Complete'}
              </Badge>
            ) : skipped ? (
              <Badge tone="neutral">Skipped</Badge>
            ) : (
              <Badge tone="warning" dot>
                To do
              </Badge>
            )}
          </div>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{step.description}</p>
          <button
            type="button"
            onClick={() => setHelp((h) => !h)}
            aria-expanded={help}
            aria-controls={`help-${step.key}`}
            className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
          >
            <HelpCircle className="h-3.5 w-3.5" aria-hidden /> Troubleshooting{' '}
            <ChevronDown className={cx('h-3.5 w-3.5 transition-transform', help && 'rotate-180')} aria-hidden />
          </button>
          {help && (
            <p
              id={`help-${step.key}`}
              className="mt-2 rounded-lg bg-slate-50 p-3 text-sm text-slate-700 dark:bg-slate-800/60 dark:text-slate-300"
            >
              {step.help}
            </p>
          )}
          {step.key === 'organization' && canWrite && (
            <OrgForm initial={org} onSaved={onOrgSaved} autoFocus={focusOrganization} />
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {step.key !== 'organization' &&
            (step.href.startsWith('/admin') || step.href.startsWith('/portal') ? (
              <ButtonLink
                to={step.key === 'identity' && !mayAddIdp ? '/admin/identity-providers' : step.href}
                size="sm"
                variant={done ? 'secondary' : 'primary'}
              >
                Go
              </ButtonLink>
            ) : (
              <a href={step.href} className="text-sm">
                Go
              </a>
            ))}
          {canWrite && !step.automatic && MANUAL.has(step.key) && !done && !skipped && (
            <>
              <Button size="sm" variant="secondary" onClick={() => act('complete')} loading={busy === 'complete'}>
                Mark complete
              </Button>
              <Button size="sm" variant="ghost" onClick={() => act('skip')} loading={busy === 'skip'}>
                Skip
              </Button>
            </>
          )}
          {canWrite && !step.automatic && (done || skipped) && (
            <Button size="sm" variant="ghost" onClick={() => act('reset')} loading={busy === 'reset'}>
              Undo
            </Button>
          )}
        </div>
      </div>
    </li>
  );
}

export default function OnboardingPage({ focusOrganization }: { focusOrganization?: boolean }) {
  useDocumentTitle('Onboarding');
  const { can, refresh } = useSession();
  const mayAddIdp = can('*');
  const toast = useToast();
  const q = useApiQuery<Onboarding>('/api/onboarding');
  const verdict = async (key: string, v: 'complete' | 'skip' | 'reset') => {
    try {
      await http.post(`/api/onboarding/${key}/${v}`);
      await q.reload();
    } catch (e) {
      toast.error(e);
    }
  };
  const d = q.data;
  const next = d?.steps.find((s) => s.key === d.nextStep);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Get started"
        description="Set up do-not-believe access in eight steps. Progress is detected automatically from your configuration wherever possible."
      />
      {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}
      <Card>
        <CardBody>
          {!d ? (
            <Skeleton className="h-10" />
          ) : (
            <div className="flex flex-wrap items-center gap-4">
              <div className="min-w-56 flex-1">
                <p className="text-sm font-medium">
                  <span className="text-2xl font-semibold tabular-nums">{d.percent}%</span> complete · {d.completed} of{' '}
                  {d.total} steps
                </p>
                <div className="mt-2">
                  <ProgressBar value={d.percent} label="Onboarding progress" />
                </div>
              </div>
              {next ? (
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Next up:{' '}
                  <Link
                    className="link"
                    to={next.key === 'identity' && !mayAddIdp ? '/admin/identity-providers' : next.href}
                  >
                    {next.title}
                  </Link>
                </p>
              ) : (
                <Badge tone="success" dot>
                  All done — nice work!
                </Badge>
              )}
            </div>
          )}
        </CardBody>
      </Card>
      <Card>
        {!d ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-14" />
            ))}
          </div>
        ) : (
          <ol className="divide-y divide-slate-100 dark:divide-slate-800" aria-label="Onboarding steps">
            {d.steps.map((s, i) => (
              <StepRow
                key={s.key}
                step={s}
                index={i}
                canWrite={can('onboarding:write')}
                onVerdict={verdict}
                org={d.organization}
                onOrgSaved={() => {
                  void q.reload();
                  void refresh();
                }}
                focusOrganization={focusOrganization}
              />
            ))}
          </ol>
        )}
      </Card>
    </div>
  );
}
