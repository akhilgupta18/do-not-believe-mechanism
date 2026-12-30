import { CopyButton } from './CopyButton';
import { cx } from './cx';

export function CodeBlock({
  code,
  label,
  className,
  wrap,
}: {
  code: string;
  label?: string;
  className?: string;
  wrap?: boolean;
}) {
  return (
    <div
      className={cx('overflow-hidden rounded-lg border border-slate-200 bg-slate-950 dark:border-slate-700', className)}
    >
      <div className="flex items-center justify-between gap-2 border-b border-slate-800 px-3 py-1.5">
        <span className="text-xs font-medium text-slate-400">{label ?? 'Command'}</span>
        <CopyButton text={code} className="border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700" />
      </div>
      <pre
        className={cx(
          'overflow-x-auto p-3 text-xs leading-relaxed text-slate-100',
          wrap && 'whitespace-pre-wrap break-all',
        )}
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}

/** Single-line secret/URL display with copy button. */
export function SecretField({ value, label }: { value: string; label: string }) {
  return (
    <div className="flex items-center gap-2 rounded-lg border border-slate-300 bg-slate-50 p-2 dark:border-slate-700 dark:bg-slate-800/60">
      <code
        className="min-w-0 flex-1 break-all font-mono text-xs text-slate-800 dark:text-slate-100"
        aria-label={label}
      >
        {value}
      </code>
      <CopyButton text={value} />
    </div>
  );
}
