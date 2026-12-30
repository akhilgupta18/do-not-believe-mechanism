import { useId, type ReactNode } from 'react';
import { HelpCircle } from 'lucide-react';
import { cx } from './cx';

/**
 * Jargon with an explanation: visible on hover AND keyboard focus, exposed to screen readers via
 * aria-describedby, and mirrored in `title` for pointer users.
 */
export function Term({ children, tip, className }: { children: ReactNode; tip: string; className?: string }) {
  const id = useId();
  return (
    <span className={cx('group relative inline-flex', className)}>
      <span
        tabIndex={0}
        title={tip}
        aria-describedby={id}
        className="cursor-help underline decoration-slate-400 decoration-dotted underline-offset-4 focus-visible:rounded-sm"
      >
        {children}
      </span>
      <span
        id={id}
        role="tooltip"
        className="pointer-events-none invisible absolute bottom-full left-0 z-40 mb-2 w-64 max-sm:fixed max-sm:inset-x-4 max-sm:bottom-4 max-sm:w-auto rounded-lg bg-slate-900 px-3 py-2 text-xs font-normal normal-case leading-relaxed tracking-normal text-white opacity-0 shadow-lg transition-opacity group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100 dark:bg-slate-700"
      >
        {tip}
      </span>
    </span>
  );
}

/** Small "?" icon carrying an explanation. */
export function InfoTip({ tip, label = 'More information' }: { tip: string; label?: string }) {
  const id = useId();
  return (
    <span className="group relative inline-flex align-middle">
      <button
        type="button"
        aria-label={label}
        aria-describedby={id}
        title={tip}
        className="rounded-full text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
      >
        <HelpCircle className="h-4 w-4" aria-hidden />
      </button>
      <span
        id={id}
        role="tooltip"
        className="pointer-events-none invisible absolute bottom-full left-1/2 z-40 mb-2 w-64 -translate-x-1/2 max-sm:fixed max-sm:inset-x-4 max-sm:bottom-4 max-sm:w-auto max-sm:translate-x-0 rounded-lg bg-slate-900 px-3 py-2 text-xs font-normal normal-case leading-relaxed tracking-normal text-white opacity-0 shadow-lg transition-opacity group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100 dark:bg-slate-700"
      >
        {tip}
      </span>
    </span>
  );
}
