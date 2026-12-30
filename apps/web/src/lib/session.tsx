import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, http, onCsrfRefresh, onSessionLost, setCsrfToken } from './api';
import type { SessionInfo } from './types';

interface SessionCtx {
  session: SessionInfo | null;
  loading: boolean;
  error: unknown;
  /** Re-fetch the session (always call after login, MFA, step-up, logout: the CSRF cookie rotates). */
  refresh: () => Promise<SessionInfo | null>;
  /** Sign out, and go there: the route guards send people without a session to `to` instead of to their own idea of it. */
  logout: (to?: string) => Promise<void>;
  /** Where the last sign-out leads, until the sign-in page is reached. */
  exit: string | null;
  clearExit: () => void;
  can: (perm: string) => boolean;
  canAny: (...perms: string[]) => boolean;
  /** App owner without tenant-wide app rights: gets the "My applications" experience. */
  isAppOwnerOnly: boolean;
}

const Ctx = createContext<SessionCtx | null>(null);

export function hasPerm(permissions: readonly string[] | undefined, perm: string): boolean {
  if (!permissions) return false;
  return permissions.includes('*') || permissions.includes(perm);
}

/** A full load: everything read for the previous person is gone. */
export const page = { reload: () => window.location.reload() };

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const who = useRef<string | undefined>(undefined);
  const refresh = useCallback(async () => {
    try {
      const s = await http.get<SessionInfo>('/api/auth/session');
      setCsrfToken(s.csrfToken);
      setSession(s);
      who.current = s.user?.id;
      setError(null);
      return s;
    } catch (e) {
      setError(e);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  /** Coming back to this tab: someone else may have signed in from another one (or signed out). Then nothing on this page is theirs. */
  const checkWho = useCallback(async () => {
    const was = who.current;
    const s = await api<SessionInfo>('/api/auth/session', { background: true }).catch(() => null);
    if (!s || who.current !== was) return;
    if (!was || s.user?.id === was) {
      if (!s.user) return;
      setCsrfToken(s.csrfToken);
      who.current = s.user?.id;
      setSession(s);
      return;
    } // signed in from another tab, or there again with a second factor: this one goes on with it
    if (s.user) page.reload();
    else {
      setCsrfToken(s.csrfToken);
      who.current = undefined;
      setSession(s);
    }
  }, []);
  useEffect(() => {
    let last = 0;
    const back = () => {
      if (document.visibilityState === 'visible' && Date.now() - last > 2000) {
        last = Date.now();
        void checkWho();
      }
    };
    window.addEventListener('focus', back);
    document.addEventListener('visibilitychange', back);
    return () => {
      window.removeEventListener('focus', back);
      document.removeEventListener('visibilitychange', back);
    };
  }, [checkWho]);

  useEffect(() => {
    void refresh();
    // Someone else signed in from another tab: the click was made by the previous person and must not be repeated as this one.
    onCsrfRefresh(async () => {
      const was = who.current;
      const s = await refresh();
      const same = !!s && s.user?.id === was;
      if (s?.user && was && !same) page.reload();
      return same;
    });
    // Re-read the session: if it is really over, the route guard sends the user to sign-in and back here afterwards.
    onSessionLost(() => {
      void refresh();
    });
    return () => {
      onCsrfRefresh(null);
      onSessionLost(null);
    };
  }, [refresh]);

  const [exit, setExit] = useState<string | null>(null);
  const clearExit = useCallback(() => setExit(null), []);
  const logout = useCallback(
    async (to?: string) => {
      try {
        await http.post('/api/auth/logout');
        setExit(to ?? null);
      } finally {
        await refresh();
      }
    },
    [refresh],
  );

  const value = useMemo<SessionCtx>(() => {
    const perms = session?.user?.permissions;
    const can = (p: string) => hasPerm(perms, p);
    return {
      session,
      loading,
      error,
      refresh,
      logout,
      exit,
      clearExit,
      can,
      canAny: (...ps: string[]) => ps.some(can),
      isAppOwnerOnly: can('apps:write:owned') && !can('apps:write') && !can('audit:read'), // an auditor who also owns apps sees all of them
    };
  }, [session, loading, error, refresh, logout, exit, clearExit]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error('useSession must be used inside <SessionProvider>');
  return c;
}

const NEXT_KEY = 'dnb_next';
const FRESH_KEY = 'dnb_fresh';
/** Single sign-on leaves this site and comes back to "/": remember (in this tab) where the user was going. */
export function rememberNext(next: string | null | undefined, fresh = false) {
  const n = safeNext(next);
  try {
    if (n && n !== '/') sessionStorage.setItem(NEXT_KEY, n);
    else sessionStorage.removeItem(NEXT_KEY);
    if (fresh) sessionStorage.setItem(FRESH_KEY, '1');
    else sessionStorage.removeItem(FRESH_KEY);
  } catch {
    /* storage blocked: they land on the home page */
  }
}
export function peekNext(): string | null {
  try {
    return safeNext(sessionStorage.getItem(NEXT_KEY));
  } catch {
    return null;
  }
}
/** The sign-in that failed was for a sensitive change: the next try has to be a fresh one, too. */
export const peekFresh = (): boolean => {
  try {
    return sessionStorage.getItem(FRESH_KEY) === '1';
  } catch {
    return false;
  }
};
export function forgetNext() {
  try {
    sessionStorage.removeItem(NEXT_KEY);
    sessionStorage.removeItem(FRESH_KEY);
  } catch {
    /* ignore */
  }
}

/** Where to go after sign-in. Server routes (e.g. the app launch confirmation) need a full page load. */
export function destination(s: SessionInfo | null, next: string | null): { href: string; spa: boolean } {
  const n = safeNext(next);
  if (n && n !== '/' && !n.startsWith('/login')) {
    const spa =
      n.startsWith('/admin') ||
      n.startsWith('/portal') ||
      n.startsWith('/accept-invite') ||
      n.startsWith('/reset-password');
    if (!(n.startsWith('/admin') && !s?.isAdmin)) return { href: n, spa };
  }
  return { href: s?.isAdmin ? '/admin' : '/portal', spa: true };
}

/** Only allow same-site relative redirects ("/x", never "//evil" or "https://…"). */
export function safeNext(next: string | null | undefined): string | null {
  if (!next) return null;
  // Reject control characters/whitespace and backslashes: browsers strip tabs/newlines and treat
  // "\\" as "/", which turns values like "/\t/evil.com" into protocol-relative URLs.
  if (!next.startsWith('/') || /[\u0000-\u001f\u007f\s\\]/.test(next)) return null;
  try {
    const u = new URL(next, window.location.origin);
    if (u.origin !== window.location.origin) return null;
    const out = u.pathname + u.search + u.hash;
    // Normalisation can create a protocol-relative path ("/.//evil.com" → "//evil.com"): re-check it.
    return out.startsWith('//') || out.startsWith('/\\') ? null : out;
  } catch {
    return null;
  }
}
