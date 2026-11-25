import { useCallback, useEffect, useRef, useState } from 'react';
import { http } from './api';

export interface QueryState<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => Promise<void>;
  setData: (fn: (d: T | undefined) => T | undefined) => void;
}

type Q = Record<string, string | number | boolean | null | undefined>;

/** Minimal data-fetching hook: GET `path` (null = skip) and re-fetch when path/query change. */
export function useApiQuery<T>(path: string | null, query?: Q, opts: { pollMs?: number } = {}): QueryState<T> {
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const key = path ? `${path}?${JSON.stringify(query ?? {})}` : null;
  const seq = useRef(0);
  const queryRef = useRef(query);
  queryRef.current = query;

  const load = useCallback(async (background = false) => {
    if (!path) { setLoading(false); return; }
    const my = ++seq.current;
    if (!background) setLoading(true);
    try {
      const d = await http.get<T>(path, queryRef.current);
      if (my === seq.current) { setDataState(d); setError(null); }
    } catch (e) {
      if (my === seq.current) setError(e);
    } finally {
      if (my === seq.current) setLoading(false);
    }

  }, [key]);

  useEffect(() => { void load(); }, [load]);

  useEffect(() => {
    if (!opts.pollMs || !path) return;
    const t = setInterval(() => { void load(true); }, opts.pollMs);
    return () => clearInterval(t);
  }, [opts.pollMs, path, load]);

  const reload = useCallback(() => load(true), [load]);
  const setData = useCallback((fn: (d: T | undefined) => T | undefined) => setDataState((d) => fn(d)), []);
  return { data, error, loading, reload, setData };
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
    try { return await ref.current(...args); } finally { setPending(false); }
  }, []);
  return { run, pending };
}

export function useDocumentTitle(title: string) {
  useEffect(() => {
    const prev = document.title;
    document.title = title ? `${title} · Do Not Believe Access` : 'Do Not Believe Access';
    return () => { document.title = prev; };
  }, [title]);
}
