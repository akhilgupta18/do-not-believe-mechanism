import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowLeft, Moon, Search, ShieldCheck, Sun } from 'lucide-react';
import { ApiError, errorMessage } from '../lib/api';
import { useTheme } from '../lib/theme';
import { formatDateTime, initials } from '../lib/format';
import {
  APP_STATUS_TONE,
  AUTH_STRENGTH_LABEL,
  AUTH_STRENGTH_TONE,
  CONNECTOR_STATUS_LABEL,
  CONNECTOR_STATUS_TONE,
  GLOSSARY,
  POSTURE_LABEL,
  POSTURE_TONE,
  SENSITIVITY_LABEL,
  SENSITIVITY_TONE,
  outcomeLabel,
  outcomeTone,
  RESULT_TONE,
} from '../lib/labels';
import type { AuthStrength, PostureStatus, Sensitivity } from '../lib/types';
import { Badge, Button, cx, Term } from './ui';

export function Logo({ compact }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
      <span
        className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-xs"
        aria-hidden
      >
        <ShieldCheck className="h-5 w-5" />
      </span>
      {!compact && <span className="text-[15px] tracking-tight">Do Not Believe Access</span>}
    </span>
  );
}

/** How somebody proves more than a password. The authenticator app is only one way. */
export function SecondFactor({ app, passkeys, idp }: { app: boolean; passkeys: number; idp: boolean }) {
  const has = [passkeys > 0 && 'Passkey', app && 'Authenticator app'].filter(Boolean).join(', ');
  return has ? (
    <Badge tone="success">{has}</Badge>
  ) : idp ? (
    <Badge tone="neutral">At the identity provider</Badge>
  ) : (
    <Badge tone="warning">None</Badge>
  );
}

/** A list that refreshes by itself, and couldn't: said, or it would be taken for the state now. */
export function StaleNote({ since }: { since: number | null }) {
  return since ? (
    <Notice tone="warning">
      Not updated since {formatDateTime(since)}: the server can't be reached. This may no longer be how things are.
    </Notice>
  ) : null;
}

export function PageHeader({
  title,
  description,
  actions,
  back,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  back?: { to: string; label: string };
  children?: ReactNode;
}) {
  return (
    <div className="mb-6">
      {back && (
        <Link
          to={back.to}
          className="mb-2 inline-flex items-center gap-1 text-sm text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden /> {back.label}
        </Link>
      )}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white sm:text-2xl">{title}</h1>
          {description && <p className="mt-1 max-w-3xl text-sm text-slate-600 dark:text-slate-400">{description}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

/** Inline error panel; always shows the request ID reference when available. */
export function ErrorBanner({
  error,
  title,
  onRetry,
  className,
}: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  className?: string;
}) {
  if (!error) return null;
  if (error instanceof ApiError && error.code === 'APPROVAL_REQUIRED')
    return (
      <Notice title="Sent for approval" className={className}>
        {error.message}{' '}
        <Link className="link" to="/admin/approvals">
          Open Approvals
        </Link>
      </Notice>
    );
  const rid = error instanceof ApiError ? error.requestId : undefined;
  return (
    <div
      role="alert"
      className={cx(
        'flex items-start gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-200',
        className,
      )}
    >
      <AlertCircle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{title ?? errorMessage(error)}</p>
        {title && <p className="mt-0.5">{errorMessage(error)}</p>}
        {rid && <p className="mt-1 font-mono text-xs opacity-80">Reference: {rid}</p>}
      </div>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Notice({
  tone = 'info',
  title,
  children,
  icon,
  className,
}: {
  tone?: 'info' | 'warning' | 'success' | 'danger';
  title?: ReactNode;
  children?: ReactNode;
  icon?: ReactNode;
  className?: string;
}) {
  const styles = {
    info: 'border-indigo-200 bg-indigo-50 text-indigo-900 dark:border-indigo-500/30 dark:bg-indigo-500/10 dark:text-indigo-100',
    warning:
      'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-100',
    success:
      'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-100',
    danger: 'border-rose-200 bg-rose-50 text-rose-900 dark:border-rose-500/30 dark:bg-rose-500/10 dark:text-rose-100',
  }[tone];
  return (
    <div
      className={cx('flex items-start gap-3 rounded-xl border p-4 text-sm', styles, className)}
      role={tone === 'danger' ? 'alert' : 'status'}
    >
      {icon && (
        <span className="mt-0.5 shrink-0" aria-hidden>
          {icon}
        </span>
      )}
      <div className="min-w-0 flex-1">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className={cx(!!title && 'mt-1', 'space-y-1')}>{children}</div>}
      </div>
    </div>
  );
}

export function SearchInput({
  value,
  onChange,
  placeholder = 'Search…',
  label = 'Search',
  className,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  label?: string;
  className?: string;
}) {
  return (
    <div className={cx('relative', className)}>
      <Search
        className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
        aria-hidden
      />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={label}
        className="input-base pl-9"
      />
    </div>
  );
}

export function ThemeToggle({ className }: { className?: string }) {
  const { resolved, toggle } = useTheme();
  const next = resolved === 'dark' ? 'light' : 'dark';
  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={`Switch to ${next} mode`}
      title={`Switch to ${next} mode`}
      className={cx(
        'inline-flex h-9 w-9 items-center justify-center rounded-lg text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800',
        className,
      )}
    >
      {resolved === 'dark' ? <Sun className="h-5 w-5" aria-hidden /> : <Moon className="h-5 w-5" aria-hidden />}
    </button>
  );
}

export function Avatar({ name, className }: { name: string | null | undefined; className?: string }) {
  return (
    <span
      className={cx(
        'inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-indigo-100 text-xs font-semibold text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-200',
        className,
      )}
      aria-hidden
    >
      {initials(name)}
    </span>
  );
}

// ---- Status badges ------------------------------------------------------------------------------
export const PostureBadge = ({ status }: { status: PostureStatus | null | undefined }) => {
  const s = (status ?? 'unknown') as PostureStatus;
  return (
    <Badge tone={POSTURE_TONE[s] ?? 'neutral'} dot>
      {POSTURE_LABEL[s] ?? s}
    </Badge>
  );
};
export const AuthStrengthBadge = ({ strength }: { strength: AuthStrength }) => (
  <Badge tone={AUTH_STRENGTH_TONE[strength] ?? 'neutral'} dot title={GLOSSARY.authStrength}>
    Signed in: {AUTH_STRENGTH_LABEL[strength] ?? strength}
  </Badge>
);
export const OutcomeBadge = ({ outcome }: { outcome: string | null | undefined }) => (
  <Badge tone={outcomeTone(outcome)} dot>
    {outcomeLabel(outcome)}
  </Badge>
);
export const SensitivityBadge = ({ value }: { value: Sensitivity }) => (
  <Badge tone={SENSITIVITY_TONE[value] ?? 'neutral'}>{SENSITIVITY_LABEL[value] ?? value} sensitivity</Badge>
);
export const AppStatusBadge = ({ status }: { status: string }) => (
  <Badge tone={APP_STATUS_TONE[status] ?? 'neutral'} dot>
    {status.charAt(0).toUpperCase() + status.slice(1)}
  </Badge>
);
export const ConnectorStatusBadge = ({ status }: { status: string }) => (
  <Badge tone={CONNECTOR_STATUS_TONE[status] ?? 'neutral'} dot>
    {CONNECTOR_STATUS_LABEL[status] ?? status}
  </Badge>
);
export const ResultBadge = ({ result }: { result: string }) => (
  <Badge tone={RESULT_TONE[result] ?? 'neutral'} dot>
    {result.charAt(0).toUpperCase() + result.slice(1)}
  </Badge>
);
export function AppHealthBadge({ health, healthyConnectors }: { health: string | null; healthyConnectors?: number }) {
  if (healthyConnectors === 0)
    return (
      <Badge tone="danger" dot>
        No healthy connector
      </Badge>
    );
  if (health === 'healthy')
    return (
      <Badge tone="success" dot>
        Reachable
      </Badge>
    );
  if (health === 'unreachable')
    return (
      <Badge tone="danger" dot>
        Unreachable
      </Badge>
    );
  return (
    <Badge tone="neutral" dot>
      Not tested
    </Badge>
  );
}

export const PostureTerm = ({ children = 'posture' }: { children?: ReactNode }) => (
  <Term tip={GLOSSARY.posture}>{children}</Term>
);

/** Generic wrapper for "loading / error / content" states. */
export function Loadable<T>({
  state,
  skeleton,
  children,
}: {
  state: { data: T | undefined; error: unknown; loading: boolean; reload: () => void };
  skeleton: ReactNode;
  children: (d: T) => ReactNode;
}) {
  if (state.error && !state.data) return <ErrorBanner error={state.error} onRetry={state.reload} />;
  if (state.loading && !state.data) return <>{skeleton}</>;
  if (!state.data) return <>{skeleton}</>;
  return <>{children(state.data)}</>;
}

export function KeyValue({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-[max-content_1fr]">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="font-medium text-slate-500 dark:text-slate-400">{k}</dt>
          <dd className="min-w-0 wrap-break-word text-slate-900 dark:text-slate-100">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <pre className="max-h-80 overflow-auto rounded-lg bg-slate-100 p-3 text-xs text-slate-800 dark:bg-slate-950 dark:text-slate-200">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function FieldGroup({
  legend,
  hint,
  error,
  children,
  className,
}: {
  legend: ReactNode;
  hint?: ReactNode;
  error?: string | null;
  children: ReactNode;
  className?: string;
}) {
  return (
    <fieldset className={cx('space-y-2', className)}>
      <legend className="text-sm font-medium text-slate-800 dark:text-slate-200">{legend}</legend>
      {hint && <p className="text-xs text-slate-500 dark:text-slate-400">{hint}</p>}
      {children}
      {error && (
        <p role="alert" className="text-xs font-medium text-rose-600 dark:text-rose-400">
          {error}
        </p>
      )}
    </fieldset>
  );
}
