import { useEffect, useMemo, useState } from 'react';
import { Button } from './ui';

export const PAGE = 50;

/** "1–50 of 230" with Previous and Next; nothing while everything fits on one page. */
export function Pager({
  page,
  total,
  size = PAGE,
  onPage,
  busy,
}: {
  page: number;
  total: number;
  size?: number;
  onPage: (page: number) => void;
  busy?: boolean;
}) {
  if (total <= size) return null;
  return (
    <nav
      aria-label="Pages"
      className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 px-5 py-3 dark:border-slate-800"
    >
      <span className="text-sm text-slate-500 dark:text-slate-400" aria-live="polite">
        {page * size + 1}–{Math.min(total, (page + 1) * size)} of {total}
      </span>
      <span className="flex gap-2">
        <Button variant="secondary" size="sm" disabled={page === 0 || busy} onClick={() => onPage(page - 1)}>
          Previous
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={(page + 1) * size >= total || busy}
          onClick={() => onPage(page + 1)}
        >
          Next
        </Button>
      </span>
    </nav>
  );
}

/** One page of a list that is here completely. `reset`: another filter starts at its first page. */
export function usePaged<T>(items: T[], reset: string) {
  const [page, setPage] = useState(0);
  useEffect(() => {
    setPage(0);
  }, [reset]);
  const at = Math.min(page, Math.max(0, Math.ceil(items.length / PAGE) - 1)); // removed the last one of the last page
  return {
    shown: useMemo(() => items.slice(at * PAGE, (at + 1) * PAGE), [items, at]),
    pager: <Pager page={at} total={items.length} onPage={setPage} />,
  };
}
