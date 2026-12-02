import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, AppWindow, ArrowRight, Clock, ExternalLink, KeyRound, Laptop, Lock, LogIn, Terminal } from 'lucide-react';
import { ApiError, http, isApiError } from '../../lib/api';
import { safeNext, useSession } from '../../lib/session';
import { passkeyErrorMessage, signInWithPasskey } from '../../lib/passkeys';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { APP_TYPE_LABEL, PORTAL_STATUS, reasonLabel } from '../../lib/labels';
import { timeAgo } from '../../lib/format';
import type { AccessResult, PortalApp, PortalSession, PublicDecision } from '../../lib/types';
import { Badge, Button, ButtonLink, Card, CardHeader, CodeBlock, ConfirmDialog, EmptyState, Modal, Skeleton, SkeletonCards, Switch, useToast, cx } from '../../components/ui';
import { ErrorBanner, Notice, OutcomeBadge, SearchInput, SensitivityBadge } from '../../components/common';
import { DecisionDetails } from '../../components/DecisionDetails';
import { usePortal } from '../../layouts/PortalLayout';

interface Denial { app: PortalApp; error: ApiError; decision: PublicDecision | null }

export function PortalHome() {
  useDocumentTitle('My apps');
  const { session, refresh, logout } = useSession();
  const { me } = usePortal();
  const toast = useToast();
  const nav = useNavigate();
  const apps = useApiQuery<{ items: PortalApp[] }>('/api/portal/apps');
  const sessions = useApiQuery<{ items: PortalSession[] }>('/api/portal/sessions');
  const [q, setQ] = useState('');
  const [showAll, setShowAll] = useState(false);
  const [opening, setOpening] = useState<string | null>(null);
  const [denial, setDenial] = useState<Denial | null>(null);
  const [launched, setLaunched] = useState<{ app: PortalApp; result: AccessResult } | null>(null);
  const [requestFor, setRequestFor] = useState<PortalApp | null>(null);
  const [ending, setEnding] = useState<PortalSession | null>(null);
  const [stepping, setStepping] = useState(false);

  const items = apps.data?.items ?? [];
  const hiddenCount = items.filter((a) => !a.entitled).length;
  const shown = useMemo(() => items
    .filter((a) => showAll || a.entitled)
    .filter((a) => !q || `${a.name} ${a.description} ${a.alias}`.toLowerCase().includes(q.toLowerCase())), [items, showAll, q]);

  const open = async (app: PortalApp, next?: string) => {
    if (!app.entitled) { setRequestFor(app); return; }
    setOpening(app.id);
    try {
      const r = await http.post<AccessResult>(`/api/portal/apps/${app.id}/access`, { action: 'connect', ...(next ? { next } : {}) });
      void sessions.reload();
      if (r.launch.kind === 'web') window.location.assign(r.launch.url);
      else setLaunched({ app, result: r });
    } catch (e) {
      if (isApiError(e) && e.details && typeof e.details === 'object' && 'reasons' in (e.details as object)) {
        setDenial({ app, error: e, decision: e.details as PublicDecision });
      } else if (isApiError(e)) {
        setDenial({ app, error: e, decision: null });
      } else toast.error(e);
    } finally { setOpening(null); }
  };

  // Deep links from an app origin (session expired, bookmark, legacy /a/<alias>/ link):
  // /portal?launch=<alias>&next=<path> re-runs the access decision and relaunches the app.
  const [params, setParams] = useSearchParams();
  const launchHandled = useRef(false);
  useEffect(() => {
    const alias = params.get('launch');
    if (!alias || launchHandled.current || !apps.data) return;
    launchHandled.current = true;
    const app = apps.data.items.find((a) => a.alias === alias.toLowerCase());
    const next = safeNext(params.get('next')) ?? undefined;
    setParams({}, { replace: true });
    if (app) void open(app, next);
    else toast.error(new Error(`No application "${alias}" is available to you.`));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apps.data, params]);

  /**
   * Sign in again with MFA, then come straight back to the app that asked for it: the app goes into this
   * page's URL first (without launching it now), and once signed out the route guard sends the user to
   * /login?next=<this URL>, so the portal re-runs the launch after sign-in.
   */
  const reverify = async (app?: PortalApp) => {
    launchHandled.current = true;
    if (app) setParams({ launch: app.alias }, { replace: true });
    await logout();
    nav(`/login?next=${encodeURIComponent(app ? `/portal?launch=${encodeURIComponent(app.alias)}` : '/portal')}`, { replace: true });
  };

  const stepUp = async (simulated = false) => {
    setStepping(true);
    try {
      if (simulated) await http.post('/api/auth/step-up', { method: 'security_key' });
      else await signInWithPasskey();
      await refresh();
      toast.success(simulated ? 'Security key verified (simulated)' : 'Passkey verified', 'Your session now uses phishing-resistant sign-in.');
      const app = denial?.app;
      setDenial(null);
      void apps.reload();
      if (app) void open(app);
    } catch (e) { const m = passkeyErrorMessage(e); toast.error(m ? new Error(m) : e, 'Step-up failed'); } finally { setStepping(false); }
  };

  const remedyCta = (d: Denial) => {
    const code = d.decision?.code ?? d.error.code;
    const outcome = d.decision?.outcome;
    const ctas = [];
    if (['DEVICE_NOT_REGISTERED', 'DEVICE_POSTURE_FAILED', 'DEVICE_UNMANAGED'].includes(code) || outcome === 'REQUIRE_MANAGED_DEVICE') {
      ctas.push(<ButtonLink key="dev" to="/portal/device" icon={<Laptop className="h-4 w-4" aria-hidden />} onClick={() => setDenial(null)}>How to fix: go to My device</ButtonLink>);
    }
    if (code === 'MFA_REQUIRED' || outcome === 'REQUIRE_MFA' || code === 'SESSION_TOO_OLD' || (code === 'STEP_UP_REQUIRED' && session?.user?.authStrength === 'password')) {
      ctas.push(<Button key="mfa" onClick={() => void reverify(d.app)} icon={<LogIn className="h-4 w-4" aria-hidden />}>Verify with MFA</Button>);
    }
    if ((code === 'STEP_UP_REQUIRED' || outcome === 'REQUIRE_STEP_UP') && session?.user?.authStrength !== 'phishing_resistant') {
      ctas.push(<Button key="key" onClick={() => void stepUp()} loading={stepping} icon={<KeyRound className="h-4 w-4" aria-hidden />}>Verify with a passkey</Button>);
      ctas.push(<ButtonLink key="addkey" to="/portal/security" variant="secondary" onClick={() => setDenial(null)}>Set up a passkey</ButtonLink>);
      if (session?.demoMode && session.user?.authStrength === 'mfa') ctas.push(<Button key="sim" variant="ghost" onClick={() => void stepUp(true)} loading={stepping}>Use simulated security key (demo)</Button>);
    }
    if (code === 'LOCATION_BLOCKED' && session?.demoMode) {
      ctas.push(<ButtonLink key="loc" to="/portal/device" variant="secondary" onClick={() => setDenial(null)}>Change simulated location</ButtonLink>);
    }
    return ctas;
  };

  const activeSessions = (sessions.data?.items ?? []).filter((s) => !s.terminated_at && new Date(s.expires_at).getTime() > Date.now());

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Welcome{me.data ? `, ${me.data.user.displayName.split(' ')[0]}` : ''}</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Open your organization's private apps. Access is checked every time against who you are, your device and where you are.</p>
      </div>

      {me.error ? <ErrorBanner error={me.error} onRetry={me.reload} /> : null}

      {me.data && me.data.requiredActions.length > 0 && (
        <section aria-labelledby="actions-h">
          <h2 id="actions-h" className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-500">Required actions</h2>
          <div className="grid gap-3 md:grid-cols-2">
            {me.data.requiredActions.map((a) => (
              <Card key={a.kind} className="flex items-start gap-3 border-amber-200 p-4 dark:border-amber-500/30">
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" aria-hidden />
                <div className="min-w-0 flex-1">
                  <p className="font-medium">{a.title}</p>
                  <p className="text-sm text-slate-600 dark:text-slate-400">{a.description}</p>
                </div>
                {a.kind === 'mfa'
                  ? <Button size="sm" variant="secondary" onClick={() => void reverify()}>Verify with MFA</Button>
                  : <ButtonLink size="sm" variant="secondary" to="/portal/device">{a.kind === 'register_device' ? 'Register' : 'Review'}</ButtonLink>}
              </Card>
            ))}
          </div>
        </section>
      )}

      <section aria-labelledby="apps-h">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h2 id="apps-h" className="text-lg font-semibold">My apps</h2>
          <div className="flex flex-wrap items-center gap-4">
            <SearchInput value={q} onChange={setQ} placeholder="Search apps" label="Search apps" className="w-56" />
            <Switch checked={showAll} onChange={setShowAll} label={`Show apps I can't access${hiddenCount ? ` (${hiddenCount})` : ''}`} />
          </div>
        </div>
        {apps.error ? <ErrorBanner error={apps.error} onRetry={apps.reload} /> : null}
        {apps.loading && !apps.data ? <SkeletonCards /> : shown.length === 0 ? (
          <Card>
            <EmptyState icon={<AppWindow className="h-6 w-6" />}
              title={q ? 'No apps match your search' : 'No apps assigned to you yet'}
              description={q ? 'Try a different name.' : 'When an administrator grants you access to an application, it appears here. Toggle "Show apps I can\'t access" to request access to others.'}
              action={q ? <Button variant="secondary" onClick={() => setQ('')}>Clear search</Button> : hiddenCount ? <Button variant="secondary" onClick={() => setShowAll(true)}>Show all apps</Button> : undefined} />
          </Card>
        ) : (
          <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {shown.map((a) => {
              const st = a.entitled ? PORTAL_STATUS[a.status]! : { label: 'No access', tone: 'neutral' as const };
              const hint = a.status !== 'available' ? a.decision.reasons.at(-1) : undefined;
              return (
                <li key={a.id}>
                  <button type="button" onClick={() => open(a)} disabled={opening === a.id}
                    aria-label={`${a.entitled ? 'Open' : 'Request access to'} ${a.name} — ${st.label}`}
                    className={cx('card group flex h-full w-full flex-col p-5 text-left transition hover:border-indigo-300 hover:shadow-md dark:hover:border-indigo-500/50', !a.entitled && 'opacity-80')}>
                    <div className="flex items-start justify-between gap-3">
                      <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-slate-100 text-2xl dark:bg-slate-800" aria-hidden>{a.icon || '🔒'}</span>
                      <Badge tone={st.tone} dot>{st.label}</Badge>
                    </div>
                    <p className="mt-3 font-semibold text-slate-900 group-hover:text-indigo-700 dark:text-slate-100 dark:group-hover:text-indigo-300">{a.name}</p>
                    <p className="mt-1 line-clamp-2 text-sm text-slate-600 dark:text-slate-400">{a.description || APP_TYPE_LABEL[a.appType]}</p>
                    {hint && a.entitled && <p className="mt-2 line-clamp-2 text-xs text-amber-700 dark:text-amber-300">{hint}</p>}
                    <div className="mt-auto flex flex-wrap items-center gap-2 pt-4 text-xs text-slate-500">
                      <Badge tone="neutral">{APP_TYPE_LABEL[a.appType]}</Badge>
                      <SensitivityBadge value={a.sensitivity} />
                      <span className="ml-auto inline-flex items-center gap-1 font-medium text-indigo-700 dark:text-indigo-300">
                        {opening === a.id ? 'Checking access…' : a.entitled ? <>Open {a.appType === 'web' ? <ExternalLink className="h-3.5 w-3.5" aria-hidden /> : <ArrowRight className="h-3.5 w-3.5" aria-hidden />}</> : <>Request access <Lock className="h-3.5 w-3.5" aria-hidden /></>}
                      </span>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section aria-labelledby="sess-h">
        <Card>
          <CardHeader as="h2" title={<span id="sess-h">Recent sessions</span>} description="App sessions started from this account. End any you don't recognise." />
          {sessions.loading && !sessions.data ? <div className="space-y-2 p-5"><Skeleton className="h-5" /><Skeleton className="h-5" /></div>
            : (sessions.data?.items.length ?? 0) === 0 ? (
              <EmptyState icon={<Clock className="h-6 w-6" />} title="No sessions yet" description="Open an app above to start a session. It will be listed here." />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {sessions.data!.items.slice(0, 10).map((s) => {
                  const active = activeSessions.some((x) => x.id === s.id);
                  return (
                    <li key={s.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium">{s.app_name}</p>
                        <p className="text-xs text-slate-500">Started {timeAgo(s.created_at)}{s.terminated_at ? ` · ended ${timeAgo(s.terminated_at)}${s.termination_reason ? ` (${s.termination_reason})` : ''}` : active ? ` · expires ${timeAgo(s.expires_at)}` : ' · expired'}</p>
                      </div>
                      <OutcomeBadge outcome={s.outcome} />
                      {active ? <Badge tone="success" dot>Active</Badge> : <Badge tone="neutral">Ended</Badge>}
                      {active && <Button size="sm" variant="secondary" onClick={() => setEnding(s)}>End session</Button>}
                    </li>
                  );
                })}
              </ul>
            )}
        </Card>
      </section>

      {/* Denied / challenged */}
      <Modal open={!!denial} onClose={() => setDenial(null)} title={denial ? `You can't open ${denial.app.name} right now` : ''}
        description={denial?.decision ? reasonLabel(denial.decision.code) : undefined}
        footer={<Button variant="secondary" onClick={() => setDenial(null)}>Close</Button>}>
        {denial && (
          <div className="space-y-4">
            {denial.decision ? (
              <DecisionDetails reasons={denial.decision.reasons} remediation={denial.decision.remediation} cta={remedyCta(denial)} />
            ) : (
              <Notice tone="danger" title={denial.error.message} />
            )}
            {me.data?.supportContact && <p className="text-sm text-slate-600 dark:text-slate-400">Need help? Contact {me.data.supportContact}.</p>}
            {denial.error.requestId && <p className="font-mono text-xs text-slate-500">Reference: {denial.error.requestId}</p>}
          </div>
        )}
      </Modal>

      {/* Native (non-web) apps */}
      <Modal open={!!launched} onClose={() => setLaunched(null)} title={launched ? `Connect to ${launched.app.name}` : ''} description="Your access was approved and a session was created."
        footer={<Button onClick={() => setLaunched(null)}>Done</Button>}>
        {launched && launched.result.launch.kind !== 'web' && (
          <div className="space-y-4">
            <p className="text-sm text-slate-700 dark:text-slate-300"><strong>1.</strong> Run this with the <strong>dnb client</strong> to open a private tunnel to {APP_TYPE_LABEL[launched.app.appType].toLowerCase()} <code className="font-mono">{launched.app.alias}</code>:</p>
            <CodeBlock code={launched.result.launch.command} label="Terminal" wrap />
            {launched.result.launch.demoCommand && (
              <details className="text-xs text-slate-600 dark:text-slate-400"><summary className="cursor-pointer">Local demo: run it from the repository instead</summary>
                <div className="mt-2"><CodeBlock code={launched.result.launch.demoCommand} label="From the repository root" wrap /></div></details>
            )}
            <LaunchCountdown seconds={launched.result.launch.expiresInSeconds} />
            <p className="text-sm text-slate-700 dark:text-slate-300"><strong>2.</strong> Then connect your usual tool to the local port:</p>
            <CodeBlock code={launched.result.launch.usage} label="Example" />
            <Notice icon={<Terminal className="h-4 w-4" />} title="How this works">
              The app is only reachable on 127.0.0.1:{launched.result.launch.localPort} on this computer. Every connection is checked against your organization's access policy, and access ends when your session ends or policy changes.
            </Notice>
            <p className="text-xs text-slate-500">Session ID: <span className="font-mono">{launched.result.sessionId}</span></p>
          </div>
        )}
      </Modal>

      {/* Request access guidance (no mailto) */}
      <Modal open={!!requestFor} onClose={() => setRequestFor(null)} title={requestFor ? `Request access to ${requestFor.name}` : ''}
        footer={<Button onClick={() => setRequestFor(null)}>Got it</Button>}>
        {requestFor && (
          <div className="space-y-3 text-sm text-slate-700 dark:text-slate-300">
            <p>You aren't covered by any access policy for this app yet. Access is managed by the application owner and your security team.</p>
            <p className="font-medium">To request access, contact the app owner or {me.data?.supportContact || 'your IT help desk'} and include:</p>
            <ul className="list-disc space-y-1 pl-5">
              <li>The app name: <strong>{requestFor.name}</strong> ({requestFor.alias})</li>
              <li>Why you need access and for how long</li>
              <li>Your team or manager</li>
            </ul>
            <p className="text-xs text-slate-500">Once a policy covers you, the app will appear in "My apps" automatically.</p>
          </div>
        )}
      </Modal>

      <ConfirmDialog open={!!ending} onClose={() => setEnding(null)} title="End this session?" confirmLabel="End session"
        description={ending ? `Your session to ${ending.app_name} will end immediately. You can open the app again afterwards.` : undefined}
        onConfirm={async () => {
          try { await http.post(`/api/portal/sessions/${ending!.id}/terminate`); toast.success('Session ended'); void sessions.reload(); }
          catch (e) { toast.error(e); throw e; }
        }} />
    </div>
  );
}

/** Live countdown for the single-use connect code. */
function LaunchCountdown({ seconds }: { seconds: number }) {
  const [left, setLeft] = useState(seconds);
  useEffect(() => { const t = setInterval(() => setLeft((x) => Math.max(0, x - 1)), 1000); return () => clearInterval(t); }, []);
  return left > 0
    ? <p className="text-xs text-slate-500">This code works once and expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}.</p>
    : <p className="text-xs font-medium text-rose-600">This code has expired. Close this window and open the app again.</p>;
}
