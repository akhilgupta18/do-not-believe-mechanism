import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { http, onCsrfRefresh, onSessionLost, setCsrfToken } from './api';
import type { SessionInfo } from './types';

interface SessionCtx {
  session: SessionInfo | null;
  loading: boolean;
  error: unknown;
  /** Re-fetch the session (always call after login, MFA, step-up, logout: the CSRF cookie rotates). */
  refresh: () => Promise<SessionInfo | null>;
  logout: () => Promise<void>;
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

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await http.get<SessionInfo>('/api/auth/session');
      setCsrfToken(s.csrfToken);
      setSession(s);
      setError(null);
      return s;
    } catch (e) {
      setError(e);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    onCsrfRefresh(async () => { await refresh(); });
    // Re-read the session: if it is really over, the route guard sends the user to sign-in and back here afterwards.
    onSessionLost(() => { void refresh(); });
    return () => { onCsrfRefresh(null); onSessionLost(null); };
  }, [refresh]);

  const logout = useCallback(async () => {
    try { await http.post('/api/auth/logout'); } finally { await refresh(); }
  }, [refresh]);

  const value = useMemo<SessionCtx>(() => {
    const perms = session?.user?.permissions;
    const can = (p: string) => hasPerm(perms, p);
    return {
      session, loading, error, refresh, logout, can,
      canAny: (...ps: string[]) => ps.some(can),
      isAppOwnerOnly: can('apps:write:owned') && !can('apps:write'),
    };
  }, [session, loading, error, refresh, logout]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error('useSession must be used inside <SessionProvider>');
  return c;
}

const NEXT_KEY = 'dnb_next';
/** Single sign-on leaves this site and comes back to "/": remember (in this tab) where the user was going. */
export function rememberNext(next: string | null | undefined) {
  const n = safeNext(next);
  try { if (n && n !== '/') sessionStorage.setItem(NEXT_KEY, n); else sessionStorage.removeItem(NEXT_KEY); } catch { /* storage blocked: they land on the home page */ }
}
export function peekNext(): string | null { try { return safeNext(sessionStorage.getItem(NEXT_KEY)); } catch { return null; } }
export function forgetNext() { try { sessionStorage.removeItem(NEXT_KEY); } catch { /* ignore */ } }

/** Where to go after sign-in. Server routes (e.g. the app launch confirmation) need a full page load. */
export function destination(s: SessionInfo | null, next: string | null): { href: string; spa: boolean } {
  const n = safeNext(next);
  if (n && n !== '/' && !n.startsWith('/login')) {
    const spa = n.startsWith('/admin') || n.startsWith('/portal') || n.startsWith('/accept-invite');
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
