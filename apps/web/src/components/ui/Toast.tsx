import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { CheckCircle2, AlertCircle, Info, X } from 'lucide-react';
import { ApiError, errorMessage } from '../../lib/api';
import { cx } from './cx';

type Variant = 'success' | 'error' | 'info';
interface ToastItem {
  id: number;
  title: string;
  description?: string;
  variant: Variant;
  requestId?: string;
}
interface ToastApi {
  toast: (t: Omit<ToastItem, 'id'>) => void;
  success: (title: string, description?: string) => void;
  /** Show an error from any thrown value, including its request ID reference. */
  error: (e: unknown, title?: string) => void;
}
const Ctx = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const n = useRef(0);
  const timers = useRef(new Set<ReturnType<typeof setTimeout>>());
  useEffect(() => {
    const running = timers.current;
    return () => running.forEach(clearTimeout);
  }, []);
  const dismiss = useCallback((id: number) => setItems((xs) => xs.filter((x) => x.id !== id)), []);
  const toast = useCallback(
    (t: Omit<ToastItem, 'id'>) => {
      const id = ++n.current;
      setItems((xs) => [...xs.slice(-3), { ...t, id }]);
      const timer = setTimeout(
        () => {
          timers.current.delete(timer);
          dismiss(id);
        },
        t.variant === 'error' ? 9000 : 5000,
      );
      timers.current.add(timer);
    },
    [dismiss],
  );
  const api = useMemo<ToastApi>(
    () => ({
      toast,
      success: (title, description) => toast({ title, description, variant: 'success' }),
      // "Sign in again" has its own dialog, with the button to do it (ReauthDialog).
      // Waiting for a second administrator is no failure.
      error: (e, title) =>
        e instanceof ApiError && e.code === 'REAUTH_REQUIRED'
          ? undefined
          : e instanceof ApiError && e.code === 'APPROVAL_REQUIRED'
            ? toast({ title: 'Sent for approval', description: e.message, variant: 'info' })
            : toast({
                title: title ?? errorMessage(e),
                description: title ? errorMessage(e) : undefined,
                variant: 'error',
                requestId: e instanceof ApiError ? e.requestId : undefined,
              }),
    }),
    [toast],
  );

  return (
    <Ctx.Provider value={api}>
      {children}
      <div
        className="pointer-events-none fixed inset-x-0 bottom-0 z-60 flex flex-col items-center gap-2 p-4 sm:items-end"
        aria-live="polite"
        aria-relevant="additions"
      >
        {items.map((t) => {
          const Icon = t.variant === 'success' ? CheckCircle2 : t.variant === 'error' ? AlertCircle : Info;
          return (
            <div
              key={t.id}
              role={t.variant === 'error' ? 'alert' : 'status'}
              className="pointer-events-auto flex w-full max-w-sm animate-pop-in items-start gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-lg dark:border-slate-700 dark:bg-slate-900"
            >
              <Icon
                className={cx(
                  'mt-0.5 h-5 w-5 shrink-0',
                  t.variant === 'success'
                    ? 'text-emerald-600'
                    : t.variant === 'error'
                      ? 'text-rose-600'
                      : 'text-indigo-600',
                )}
                aria-hidden
              />
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">{t.title}</p>
                {t.description && <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-400">{t.description}</p>}
                {t.requestId && <p className="mt-1 font-mono text-xs text-slate-500">Reference: {t.requestId}</p>}
              </div>
              <button
                type="button"
                onClick={() => dismiss(t.id)}
                aria-label="Dismiss notification"
                className="rounded-sm p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="h-4 w-4" aria-hidden />
              </button>
            </div>
          );
        })}
      </div>
    </Ctx.Provider>
  );
}

export function useToast(): ToastApi {
  const c = useContext(Ctx);
  if (!c) throw new Error('useToast must be used inside <ToastProvider>');
  return c;
}
