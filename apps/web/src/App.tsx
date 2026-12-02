import { lazy, Suspense, useEffect, type ReactNode } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { ShieldOff } from 'lucide-react';
import { destination, forgetNext, peekNext, useSession } from './lib/session';
import { Logo } from './components/common';
import { ButtonLink, EmptyState, Skeleton } from './components/ui';
import { LoginPage } from './pages/Login';
import { EmergencyLoginPage } from './pages/EmergencyLogin';
import { AcceptInvitePage } from './pages/AcceptInvite';
import { PortalLayout } from './layouts/PortalLayout';
import { AdminLayout } from './layouts/AdminLayout';
import { PortalHome } from './pages/portal/PortalHome';
import { MyDevicePage } from './pages/portal/MyDevice';

const SecurityPage = lazy(() => import('./pages/portal/Security'));
const Overview = lazy(() => import('./pages/admin/Overview'));
const OnboardingPage = lazy(() => import('./pages/admin/Onboarding'));
const UsersPage = lazy(() => import('./pages/admin/Users'));
const UserDetailPage = lazy(() => import('./pages/admin/UserDetail'));
const GroupsPage = lazy(() => import('./pages/admin/Groups'));
const GroupDetailPage = lazy(() => import('./pages/admin/GroupDetail'));
const DevicesPage = lazy(() => import('./pages/admin/Devices'));
const DeviceDetailPage = lazy(() => import('./pages/admin/DeviceDetail'));
const AppsPage = lazy(() => import('./pages/admin/Apps'));
const AppWizardPage = lazy(() => import('./pages/admin/AppWizard'));
const AppDetailPage = lazy(() => import('./pages/admin/AppDetail'));
const ConnectorsPage = lazy(() => import('./pages/admin/Connectors'));
const PoliciesPage = lazy(() => import('./pages/admin/Policies'));
const PolicyBuilderPage = lazy(() => import('./pages/admin/PolicyBuilder'));
const SessionsPage = lazy(() => import('./pages/admin/Sessions'));
const AuditPage = lazy(() => import('./pages/admin/Audit'));
const RiskPage = lazy(() => import('./pages/admin/Risk'));
const AgentsPage = lazy(() => import('./pages/admin/Agents'));
const AgentDetailPage = lazy(() => import('./pages/admin/AgentDetail'));
const PortalAgentsPage = lazy(() => import('./pages/portal/Agents'));
const DeviceClaimPage = lazy(() => import('./pages/portal/DeviceClaim'));
const IdpListPage = lazy(() => import('./pages/admin/IdentityProviders'));
const IdpWizardPage = lazy(() => import('./pages/admin/IdpWizard'));
const IdpDetailPage = lazy(() => import('./pages/admin/IdpDetail'));
const SettingsPage = lazy(() => import('./pages/admin/Settings'));

export function FullPageLoader() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4" role="status" aria-label="Loading">
      <Logo />
      <div className="w-56 space-y-2"><Skeleton className="h-2" /><Skeleton className="h-2 w-2/3" /></div>
      <span className="sr-only">Loading…</span>
    </div>
  );
}

function PageLoader() {
  return (
    <div className="space-y-4" role="status" aria-label="Loading page">
      <Skeleton className="h-8 w-64" />
      <Skeleton className="h-4 w-96 max-w-full" />
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

/** Requires a fully signed-in session (MFA complete). */
function RequireAuth({ children }: { children: ReactNode }) {
  const { session, loading } = useSession();
  const loc = useLocation();
  if (loading && !session) return <FullPageLoader />;
  if (!session?.user || session.mfaPending) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  return <>{children}</>;
}

function RequireAdmin({ children }: { children: ReactNode }) {
  const { session } = useSession();
  if (!session?.isAdmin) return <Navigate to="/portal" replace />;
  return <>{children}</>;
}

/** Route-level permission check; shows a friendly explanation instead of a blank page. */
export function Perm({ need, children }: { need: string | string[]; children: ReactNode }) {
  const { canAny } = useSession();
  const list = Array.isArray(need) ? need : [need];
  if (!canAny(...list)) {
    return (
      <div className="card">
        <EmptyState icon={<ShieldOff className="h-6 w-6" />} title="You don't have access to this page"
          description={`This page requires the ${list.join(' or ')} permission. Ask a super admin if you need it.`}
          action={<ButtonLink to="/admin" variant="secondary">Back to console</ButtonLink>} />
      </div>
    );
  }
  return <>{children}</>;
}

function AdminIndex() {
  const { isAppOwnerOnly } = useSession();
  if (isAppOwnerOnly) return <Navigate to="/admin/apps" replace />;
  return <Perm need="apps:read"><Overview /></Perm>;
}

function Home() {
  const { session, loading } = useSession();
  const signedIn = !!session?.user && !session.mfaPending;
  // Back from single sign-on: continue to where the user was going (see rememberNext).
  const to = destination(session, peekNext());
  useEffect(() => { if (!signedIn) return; forgetNext(); if (!to.spa) window.location.assign(to.href); }, [signedIn]);
  if (loading && !session) return <FullPageLoader />;
  if (!session?.user || session.mfaPending) return <Navigate to="/login" replace />;
  return to.spa ? <Navigate to={to.href} replace /> : <FullPageLoader />;
}

function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="card w-full max-w-md">
        <EmptyState title="Page not found" description="The page you were looking for doesn't exist or has moved." action={<ButtonLink to="/">Go home</ButtonLink>} />
      </div>
    </div>
  );
}

const S = ({ children }: { children: ReactNode }) => <Suspense fallback={<PageLoader />}>{children}</Suspense>;

export function App() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/login/emergency" element={<EmergencyLoginPage />} />
      <Route path="/accept-invite" element={<AcceptInvitePage />} />
      <Route path="/portal" element={<RequireAuth><PortalLayout /></RequireAuth>}>
        <Route index element={<PortalHome />} />
        <Route path="device" element={<MyDevicePage />} />
        <Route path="security" element={<S><SecurityPage /></S>} />
        <Route path="agents" element={<S><PortalAgentsPage /></S>} />
        <Route path="device/claim" element={<S><DeviceClaimPage /></S>} />
      </Route>
      <Route path="/admin" element={<RequireAuth><RequireAdmin><AdminLayout /></RequireAdmin></RequireAuth>}>
        <Route index element={<S><AdminIndex /></S>} />
        <Route path="onboarding" element={<S><Perm need="onboarding:read"><OnboardingPage /></Perm></S>} />
        <Route path="onboarding/organization" element={<S><Perm need="onboarding:read"><OnboardingPage focusOrganization /></Perm></S>} />
        <Route path="users" element={<S><Perm need="users:read"><UsersPage /></Perm></S>} />
        <Route path="users/:id" element={<S><Perm need="users:read"><UserDetailPage /></Perm></S>} />
        <Route path="groups" element={<S><Perm need="groups:read"><GroupsPage /></Perm></S>} />
        <Route path="groups/:id" element={<S><Perm need="groups:read"><GroupDetailPage /></Perm></S>} />
        <Route path="devices" element={<S><Perm need="devices:read"><DevicesPage /></Perm></S>} />
        <Route path="devices/:id" element={<S><Perm need="devices:read"><DeviceDetailPage /></Perm></S>} />
        <Route path="apps" element={<S><Perm need="apps:read"><AppsPage /></Perm></S>} />
        <Route path="apps/new" element={<S><Perm need={['apps:write', 'apps:write:owned']}><AppWizardPage /></Perm></S>} />
        <Route path="apps/:id" element={<S><Perm need="apps:read"><AppDetailPage /></Perm></S>} />
        <Route path="connectors" element={<S><Perm need="connectors:read"><ConnectorsPage /></Perm></S>} />
        <Route path="policies" element={<S><Perm need="policies:read"><PoliciesPage /></Perm></S>} />
        <Route path="policies/new" element={<S><Perm need={['policies:write', 'policies:request']}><PolicyBuilderPage /></Perm></S>} />
        <Route path="policies/:id" element={<S><Perm need="policies:read"><PolicyBuilderPage /></Perm></S>} />
        <Route path="sessions" element={<S><Perm need="sessions:read"><SessionsPage /></Perm></S>} />
        <Route path="audit" element={<S><Perm need={['audit:read', 'audit:read:owned']}><AuditPage /></Perm></S>} />
        <Route path="risk" element={<S><Perm need="risk:read"><RiskPage /></Perm></S>} />
        <Route path="agents" element={<S><Perm need="agents:read"><AgentsPage /></Perm></S>} />
        <Route path="agents/:id" element={<S><Perm need="agents:read"><AgentDetailPage /></Perm></S>} />
        <Route path="identity-providers" element={<S><Perm need="idp:read"><IdpListPage /></Perm></S>} />
        <Route path="identity-providers/new" element={<S><Perm need="idp:write"><IdpWizardPage /></Perm></S>} />
        <Route path="identity-providers/:id" element={<S><Perm need="idp:read"><IdpDetailPage /></Perm></S>} />
        <Route path="settings" element={<S><Perm need="settings:read"><SettingsPage /></Perm></S>} />
        <Route path="*" element={<Navigate to="/admin" replace />} />
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
