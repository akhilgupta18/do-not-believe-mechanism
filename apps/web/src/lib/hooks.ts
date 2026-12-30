import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api';

export interface QueryState<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => Promise<void>;
  setData: (fn: (d: T | undefined) => T | undefined) => void;
  /** When the last refresh failed: the time what is shown is from. */ staleSince: number | null;
}

type Q = Record<string, string | number | boolean | null | undefined>;

/** Minimal data-fetching hook: GET `path` (null = skip) and re-fetch when path/query change. */
export function useApiQuery<T>(path: string | null, query?: Q, opts: { pollMs?: number } = {}): QueryState<T> {
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const key = path ? `${path}?${JSON.stringify(query ?? {})}` : null;
  const seq = useRef(0);
  const running = useRef(0);
  const queryRef = useRef(query);
  queryRef.current = query;
  const hasData = useRef(false);
  /** The last refresh failed: what is shown is from then. */
  const [staleSince, setStale] = useState<number | null>(null);
  const good = useRef(0);
  // A different resource (e.g. /api/users/A → /api/users/B): never show the previous one's data under
  // the new URL while it loads. Query changes (search, filters, paging) keep the current data meanwhile.
  const lastPath = useRef(path);
  if (lastPath.current !== path) {
    lastPath.current = path;
    hasData.current = false;
  }
  useEffect(() => {
    setDataState(undefined);
    setError(null);
    setStale(null);
  }, [path]);

  const load = useCallback(
    async (background = false, polled = false) => {
      if (!path) {
        setLoading(false);
        return;
      }
      const my = ++seq.current;
      if (!background) setLoading(true);
      running.current++;
      try {
        const d = await api<T>(path, { query: queryRef.current, background: polled });
        if (my === seq.current) {
          setDataState(d);
          setError(null);
          hasData.current = true;
          good.current = Date.now();
          setStale(null);
        }
      } catch (e) {
        // A failed background refresh (polling) keeps the last good data on screen instead of replacing
        // the page with an error; foreground loads and loads without any data still report the error.
        if (my === seq.current && (!background || !hasData.current)) setError(e);
        else if (my === seq.current) setStale(good.current);
      } finally {
        running.current--;
        if (my === seq.current) setLoading(false);
      }

      // `key` is made from the path and the query
    },
    [key],
  );

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!opts.pollMs || !path) return;
    const t = setInterval(() => {
      if (!running.current) void load(true, true);
    }, opts.pollMs); // a slow answer is waited for, not overtaken
    return () => clearInterval(t);
  }, [opts.pollMs, path, load]);

  const reload = useCallback(() => load(true), [load]);
  const setData = useCallback((fn: (d: T | undefined) => T | undefined) => setDataState((d) => fn(d)), []);
  return { data, error, loading, reload, setData, staleSince };
}

/** Debounce a fast-changing value (search boxes). */
export function useDebounced<T>(value: T, ms = 250): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

/** Track an async action's pending state. */
export function useAction<A extends unknown[], R>(fn: (...args: A) => Promise<R>) {
  const [pending, setPending] = useState(false);
  const ref = useRef(fn);
  ref.current = fn;
  const run = useCallback(async (...args: A): Promise<R | undefined> => {
    setPending(true);
    try {
      return await ref.current(...args);
    } finally {
      setPending(false);
    }
  }, []);
  return { run, pending };
}

export function useDocumentTitle(title: string) {
  useEffect(() => {
    const prev = document.title;
    document.title = title ? `${title} · Do Not Believe Access` : 'Do Not Believe Access';
    return () => {
      document.title = prev;
    };
  }, [title]);
}
