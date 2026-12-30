import type { HTMLAttributes, ReactNode, TdHTMLAttributes, ThHTMLAttributes } from 'react';
import { cx } from './cx';

export function Table({ children, className, caption }: { children: ReactNode; className?: string; caption?: string }) {
  return (
    <div className={cx('relative overflow-x-auto', className)}>
      <table className="min-w-full divide-y divide-slate-200 text-sm dark:divide-slate-800">
        {caption && <caption className="sr-only">{caption}</caption>}
        {children}
      </table>
    </div>
  );
}
export const THead = ({ children }: { children: ReactNode }) => (
  <thead className="bg-slate-50/80 dark:bg-slate-900/60">{children}</thead>
);
export const TBody = ({ children }: { children: ReactNode }) => (
  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">{children}</tbody>
);
export function TR({ className, children, ...rest }: HTMLAttributes<HTMLTableRowElement>) {
  return (
    <tr className={cx('transition-colors hover:bg-slate-50/70 dark:hover:bg-slate-800/40', className)} {...rest}>
      {children}
    </tr>
  );
}
export function TH({ className, children, ...rest }: ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope="col"
      className={cx(
        'whitespace-nowrap px-4 py-2.5 text-left text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400',
        className,
      )}
      {...rest}
    >
      {children}
    </th>
  );
}
export function TD({ className, children, ...rest }: TdHTMLAttributes<HTMLTableCellElement>) {
  return (
    <td className={cx('px-4 py-3 align-middle text-slate-700 dark:text-slate-300', className)} {...rest}>
      {children}
    </td>
  );
}
