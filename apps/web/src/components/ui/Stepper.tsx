import { Check } from 'lucide-react';
import { cx } from './cx';

export function Stepper({
  steps,
  current,
  onSelect,
  maxReachable,
}: {
  steps: string[];
  current: number;
  onSelect?: (i: number) => void;
  maxReachable?: number;
}) {
  return (
    <nav aria-label="Progress">
      <ol className="flex flex-wrap gap-x-1 gap-y-2">
        {steps.map((s, i) => {
          const done = i < current;
          const active = i === current;
          const reachable = onSelect && i <= (maxReachable ?? current);
          const inner = (
            <>
              <span
                className={cx(
                  'flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold',
                  done
                    ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                    : active
                      ? 'border-2 border-indigo-600 text-indigo-700 dark:border-indigo-400 dark:text-indigo-300'
                      : 'border border-slate-300 text-slate-500 dark:border-slate-600',
                )}
              >
                {done ? <Check className="h-3.5 w-3.5" aria-hidden /> : i + 1}
              </span>
              <span
                className={cx(
                  'text-xs font-medium',
                  active ? 'text-slate-900 dark:text-slate-100' : 'text-slate-500 dark:text-slate-400',
                  !active && 'hidden md:inline',
                )}
              >
                {s}
              </span>
              <span className="sr-only">{done ? '(completed)' : active ? '(current step)' : ''}</span>
            </>
          );
          return (
            <li key={s} className="flex items-center gap-1" aria-current={active ? 'step' : undefined}>
              {reachable && !active ? (
                <button
                  type="button"
                  onClick={() => onSelect!(i)}
                  className="flex items-center gap-2 rounded-full py-1 pl-1 pr-2 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  {inner}
                </button>
              ) : (
                <span className="flex items-center gap-2 py-1 pl-1 pr-2">{inner}</span>
              )}
              {i < steps.length - 1 && (
                <span className="hidden h-px w-4 bg-slate-300 dark:bg-slate-700 sm:block" aria-hidden />
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

export function ProgressBar({ value, label }: { value: number; label: string }) {
  const v = Math.max(0, Math.min(100, Math.round(value)));
  return (
    <div
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={v}
      aria-label={label}
      className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"
    >
      <div
        className="h-full rounded-full bg-indigo-600 transition-[width] duration-500 dark:bg-indigo-500"
        style={{ width: `${v}%` }}
      />
    </div>
  );
}
