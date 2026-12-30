import { useEffect, useState, type ComponentType } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  AppWindow,
  Fingerprint,
  KeyRound,
  LayoutDashboard,
  LayoutGrid,
  ListChecks,
  Menu,
  MonitorSmartphone,
  Network,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Users,
  UsersRound,
  Bot,
  Gauge,
  Clock,
  Clapperboard,
  CheckCheck,
  ClipboardCheck,
  UserRoundCheck,
} from 'lucide-react';
import { useSession } from '../lib/session';
import { Logo, ThemeToggle } from '../components/common';
import { Badge, Drawer, cx } from '../components/ui';
import { UserMenu } from './UserMenu';
import { EmergencyBanner } from '../components/EmergencyBanner';

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  perms: string[];
  end?: boolean;
  hideForOwner?: boolean;
}
interface NavGroup {
  label?: string;
  items: NavItem[];
}

const NAV: NavGroup[] = [
  {
    items: [
      { to: '/admin', label: 'Overview', icon: LayoutDashboard, perms: ['apps:read'], end: true, hideForOwner: true },
      {
        to: '/admin/onboarding',
        label: 'Onboarding',
        icon: ListChecks,
        perms: ['onboarding:read'],
        hideForOwner: true,
      },
    ],
  },
  {
    label: 'Directory',
    items: [
      { to: '/admin/users', label: 'Users', icon: Users, perms: ['users:read'], hideForOwner: true },
      {
        to: '/admin/guests',
        label: 'Guests',
        icon: UserRoundCheck,
        perms: ['users:write', 'audit:read'],
        hideForOwner: true,
      },
      { to: '/admin/groups', label: 'Groups', icon: UsersRound, perms: ['groups:read'], hideForOwner: true },
      { to: '/admin/identity-providers', label: 'Identity providers', icon: Fingerprint, perms: ['idp:read'] },
    ],
  },
  {
    label: 'Access',
    items: [
      { to: '/admin/apps', label: 'Applications', icon: AppWindow, perms: ['apps:read'] },
      { to: '/admin/connectors', label: 'Connectors', icon: Network, perms: ['connectors:read'] },
      { to: '/admin/policies', label: 'Policies', icon: ShieldCheck, perms: ['policies:read'] },
      {
        to: '/admin/access-requests',
        label: 'Access requests',
        icon: Clock,
        perms: ['policies:write', 'apps:write:owned', 'requests:read'],
      },
      {
        to: '/admin/access-reviews',
        label: 'Access reviews',
        icon: ClipboardCheck,
        perms: ['policies:write', 'apps:write:owned', 'requests:read'],
      },
      { to: '/admin/agents', label: 'Agents', icon: Bot, perms: ['agents:read'] },
    ],
  },
  {
    label: 'Security',
    items: [
      { to: '/admin/security', label: 'Security score', icon: Gauge, perms: ['settings:read'] },
      { to: '/admin/devices', label: 'Devices', icon: MonitorSmartphone, perms: ['devices:read'] },
      { to: '/admin/sessions', label: 'Access sessions', icon: Activity, perms: ['sessions:read'] },
      { to: '/admin/recordings', label: 'Recordings', icon: Clapperboard, perms: ['recordings:read'] },
      { to: '/admin/risk', label: 'Risk signals', icon: ShieldAlert, perms: ['risk:read'] },
      { to: '/admin/approvals', label: 'Approvals', icon: CheckCheck, perms: ['settings:read'] },
      { to: '/admin/audit', label: 'Audit log', icon: ScrollText, perms: ['audit:read', 'audit:read:owned'] },
    ],
  },
  {
    label: 'Configuration',
    items: [{ to: '/admin/settings', label: 'Settings', icon: Settings, perms: ['settings:read'] }],
  },
];

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const { canAny, isAppOwnerOnly } = useSession();
  return (
    <nav aria-label="Admin" className="space-y-6">
      {NAV.map((g, gi) => {
        const items = g.items.filter((i) => canAny(...i.perms) && !(isAppOwnerOnly && i.hideForOwner));
        if (!items.length) return null;
        return (
          <div key={gi}>
            {g.label && (
              <p className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                {g.label}
              </p>
            )}
            <ul className="space-y-0.5">
              {items.map((i) => (
                <li key={i.to}>
                  <NavLink
                    to={i.to}
                    end={i.end}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      cx(
                        'flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                        isActive
                          ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-500/10 dark:text-indigo-300'
                          : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100',
                      )
                    }
                  >
                    <i.icon className="h-4 w-4 shrink-0" />
                    {isAppOwnerOnly && i.to === '/admin/apps' ? 'My applications' : i.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
      <div>
        <p className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          Switch to
        </p>
        <Link
          to="/portal"
          onClick={onNavigate}
          className="flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
        >
          <LayoutGrid className="h-4 w-4" aria-hidden /> My apps portal
        </Link>
      </div>
    </nav>
  );
}

export function AdminLayout() {
  const { session } = useSession();
  const [drawer, setDrawer] = useState(false);
  const loc = useLocation();
  useEffect(() => {
    setDrawer(false);
  }, [loc.pathname]);

  return (
    <div className="min-h-screen">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-70 focus:rounded-lg focus:bg-white focus:px-4 focus:py-2 focus:shadow-sm"
      >
        Skip to content
      </a>
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        <div className="flex h-16 items-center border-b border-slate-200 px-5 dark:border-slate-800">
          <Link to="/admin" aria-label="Admin home">
            <Logo />
          </Link>
        </div>
        <div className="flex-1 overflow-y-auto px-3 py-5">
          <Nav />
        </div>
        <div className="border-t border-slate-200 p-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <KeyRound className="mr-1 inline h-3.5 w-3.5" aria-hidden /> Default deny · every request verified
        </div>
      </aside>
      <Drawer open={drawer} onClose={() => setDrawer(false)} title={<Logo />} side="left" width="max-w-xs">
        <Nav onNavigate={() => setDrawer(false)} />
      </Drawer>
      <div className="lg:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-slate-200 bg-white/85 px-4 backdrop-blur-sm dark:border-slate-800 dark:bg-slate-900/85 sm:px-6">
          <button
            type="button"
            className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 lg:hidden"
            onClick={() => setDrawer(true)}
            aria-label="Open navigation"
          >
            <Menu className="h-5 w-5" aria-hidden />
          </button>
          <div className="lg:hidden">
            <Logo compact />
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium text-slate-700 dark:text-slate-200">
              {session?.tenant?.name ?? 'Admin console'}
            </p>
          </div>
          {session?.demoMode && (
            <Badge tone="warning" title="Demo helpers are enabled. Never run demo mode in production.">
              Demo mode
            </Badge>
          )}
          <Link
            to="/portal"
            className="hidden rounded-lg px-3 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 sm:inline-flex"
          >
            Open portal
          </Link>
          <ThemeToggle />
          <UserMenu />
        </header>
        <main id="main" className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
          <EmergencyBanner />
          <Outlet />
        </main>
      </div>
    </div>
  );
}
