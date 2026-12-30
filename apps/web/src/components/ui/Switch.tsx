import { useId, type ReactNode } from 'react';
import { cx } from './cx';

export function Switch({
  checked,
  onChange,
  label,
  description,
  disabled,
  id,
  srLabel,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label?: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  id?: string;
  srLabel?: string;
}) {
  const gen = useId();
  const sid = id ?? `sw-${gen}`;
  const descId = description ? `${sid}-desc` : undefined;
  return (
    <div className="flex items-start gap-3">
      <button
        id={sid}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={srLabel}
        aria-labelledby={label && !srLabel ? `${sid}-label` : undefined}
        aria-describedby={descId}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cx(
          'relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-50',
          checked ? 'bg-indigo-600 dark:bg-indigo-500' : 'bg-slate-300 dark:bg-slate-700',
        )}
      >
        <span
          className={cx(
            'inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform',
            checked ? 'translate-x-[18px]' : 'translate-x-0.5',
          )}
        />
      </button>
      {(label || description) && (
        <div className="min-w-0">
          {label && (
            <label
              htmlFor={sid}
              id={`${sid}-label`}
              className="block text-sm font-medium text-slate-800 dark:text-slate-200"
            >
              {label}
            </label>
          )}
          {description && (
            <span id={descId} className="block text-xs text-slate-500 dark:text-slate-400">
              {description}
            </span>
          )}
        </div>
      )}
    </div>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  description,
  disabled,
  id,
  name,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  id?: string;
  name?: string;
}) {
  const gen = useId();
  const cid = id ?? `cb-${gen}`;
  return (
    <div className="flex items-start gap-2.5">
      <input
        id={cid}
        name={name}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={description ? `${cid}-d` : undefined}
        className="mt-0.5 h-4 w-4 shrink-0 rounded-sm border-slate-300 text-indigo-600 accent-indigo-600 focus-visible:ring-2 focus-visible:ring-indigo-500 dark:border-slate-600"
      />
      <div className="min-w-0">
        <label htmlFor={cid} className="block text-sm text-slate-800 dark:text-slate-200">
          {label}
        </label>
        {description && (
          <span id={`${cid}-d`} className="block text-xs text-slate-500 dark:text-slate-400">
            {description}
          </span>
        )}
      </div>
    </div>
  );
}
