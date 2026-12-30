import { useMemo, useState } from 'react';
import { Check } from 'lucide-react';
import { cx } from './ui';

export interface MultiOption {
  value: string;
  label: string;
  hint?: string;
}

/** Accessible checkbox list with filter — used for groups / users / apps pickers. */
export function MultiSelect({
  options,
  value,
  onChange,
  label,
  emptyText = 'Nothing to choose from yet.',
  maxHeight = 'max-h-48',
  invalid,
  search,
}: {
  options: MultiOption[];
  value: string[];
  onChange: (v: string[]) => void;
  label: string;
  emptyText?: string;
  maxHeight?: string;
  invalid?: boolean;
  /** The options are only the matches of a search on the server: the box drives that search. */
  search?: { q: string; setQ: (q: string) => void; busy: boolean };
}) {
  const [localQ, setLocalQ] = useState('');
  const q = (search?.q ?? localQ).trim();
  const setQ = search?.setQ ?? setLocalQ;
  const shown = useMemo(
    () =>
      options.filter(
        (o) => !q || o.label.toLowerCase().includes(q.toLowerCase()) || o.hint?.toLowerCase().includes(q.toLowerCase()),
      ),
    [options, q],
  );
  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
  return (
    <div
      className={cx(
        'rounded-lg border bg-white dark:bg-slate-900',
        invalid ? 'border-rose-500' : 'border-slate-300 dark:border-slate-700',
      )}
    >
      {(search || options.length > 6) && (
        <div className="border-b border-slate-200 p-2 dark:border-slate-800">
          <input
            type="search"
            value={search?.q ?? localQ}
            onChange={(e) => setQ(e.target.value)}
            placeholder={search ? 'Search by name or email…' : 'Filter…'}
            aria-label={`Filter ${label}`}
            onKeyDown={(e) => {
              if (e.key === 'Enter') e.preventDefault();
            }} // it would submit the form around the list
            className="input-base h-8 py-1"
          />
        </div>
      )}
      <ul role="group" aria-label={label} className={cx('overflow-y-auto p-1', maxHeight)}>
        {shown.length === 0 && (
          <li className="px-3 py-2 text-sm text-slate-500">
            {search?.busy ? 'Searching…' : q ? 'No matches.' : emptyText}
          </li>
        )}
        {shown.map((o) => {
          const on = value.includes(o.value);
          return (
            <li key={o.value}>
              <label
                className={cx(
                  'flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm hover:bg-slate-50 dark:hover:bg-slate-800',
                  on && 'bg-indigo-50/60 dark:bg-indigo-500/10',
                )}
              >
                <input
                  type="checkbox"
                  checked={on}
                  onChange={() => toggle(o.value)}
                  className="h-4 w-4 rounded-sm border-slate-300 accent-indigo-600"
                />
                <span className="min-w-0 flex-1 truncate">
                  {o.label}
                  {o.hint && <span className="ml-2 text-xs text-slate-500">{o.hint}</span>}
                </span>
                {on && <Check className="h-4 w-4 text-indigo-600 dark:text-indigo-400" aria-hidden />}
              </label>
            </li>
          );
        })}
      </ul>
      {value.length > 0 && (
        <p className="border-t border-slate-200 px-3 py-1.5 text-xs text-slate-500 dark:border-slate-800">
          {value.length} selected
        </p>
      )}
    </div>
  );
}
