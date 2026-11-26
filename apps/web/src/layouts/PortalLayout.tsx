import { Link, NavLink, Outlet, useOutletContext } from 'react-router-dom';
import { LayoutGrid, Laptop, Settings2, Fingerprint, Bot } from 'lucide-react';
import { useSession } from '../lib/session';
import { useApiQuery, type QueryState } from '../lib/hooks';
import type { PortalMe } from '../lib/types';
import { AuthStrengthBadge, Logo, PostureBadge, ThemeToggle } from '../components/common';
import { Badge, cx } from '../components/ui';
import { UserMenu } from './UserMenu';

export interface PortalCtx { me: QueryState<PortalMe> }
export const usePortal = () => useOutletContext<PortalCtx>();

export function PortalLayout() {
  const { session } = useSession();
  const me = useApiQuery<PortalMe>('/api/portal/me');
  const link = ({ isActive }: { isActive: boolean }) => cx('inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium',
    isActive ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-500/10 dark:text-indigo-300' : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800');
  const dev = me.data?.device;
  return (
    <div className="min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-70 focus:rounded-lg focus:bg-white focus:px-4 focus:py-2 focus:shadow-sm">Skip to content</a>
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/85 backdrop-blur-sm dark:border-slate-800 dark:bg-slate-900/85">
        <div className="mx-auto flex h-16 max-w-6xl items-center gap-3 px-4 sm:px-6">
          <Link to="/portal" aria-label="My apps"><Logo compact /></Link>
          <nav aria-label="Portal" className="flex items-center gap-1">
            <NavLink to="/portal" end className={link}><LayoutGrid className="h-4 w-4" aria-hidden /><span className="hidden sm:inline">My apps</span></NavLink>
            <NavLink to="/portal/device" className={link}><Laptop className="h-4 w-4" aria-hidden /><span className="hidden sm:inline">My device</span></NavLink>
            <NavLink to="/portal/security" className={link}><Fingerprint className="h-4 w-4" aria-hidden /><span className="hidden sm:inline">Security</span></NavLink>
            <NavLink to="/portal/agents" className={link}><Bot className="h-4 w-4" aria-hidden /><span className="hidden sm:inline">AI agents</span></NavLink>
          </nav>
          <div className="flex-1" />
          {session?.demoMode && <Badge tone="warning" className="hidden md:inline-flex">Demo mode</Badge>}
          {session?.isAdmin && (
            <Link to="/admin" className="inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800">
              <Settings2 className="h-4 w-4" aria-hidden /><span className="hidden sm:inline">Admin console</span>
            </Link>
          )}
          <ThemeToggle />
          <UserMenu />
        </div>
        <div className="border-t border-slate-100 dark:border-slate-800/70">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-2 px-4 py-2 text-xs sm:px-6" aria-label="Your session status">
            {session?.user && <AuthStrengthBadge strength={session.user.authStrength} />}
            {me.data && (dev
              ? <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400">This device: <span className="font-medium text-slate-800 dark:text-slate-200">{dev.name}</span> <PostureBadge status={dev.posture} /></span>
              : <Badge tone="warning" dot>Device not registered</Badge>)}
            {me.data?.demoCountry && <Badge tone="info">Simulated location: {me.data.demoCountry}</Badge>}
          </div>
        </div>
      </header>
      <main id="main" className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
        <Outlet context={{ me } satisfies PortalCtx} />
      </main>
    </div>
  );
}
