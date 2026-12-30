/** Smaller fixes of the second review of 2026-12-24 in the console and the portal. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { WebAuthnError } from '@simplewebauthn/browser';
import { POLICY_TEMPLATES } from '@dnb/policy';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';
import { jsonProblem } from './lib/policyDraft';
import { passkeyErrorMessage } from './lib/passkeys';
import { peekFresh, rememberNext } from './lib/session';
import { Modal } from './components/ui';
import { IdentityCheckDialog } from './components/IdentityCheck';
import { RecoveryFlow } from './components/Recovery';
import { LoginPage } from './pages/Login';
import PoliciesPage from './pages/admin/Policies';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import RiskPage from './pages/admin/Risk';
import SessionsPage from './pages/admin/Sessions';
afterEach(() => {
  vi.unstubAllGlobals();
  sessionStorage.clear();
});
const S = { path: '/api/auth/session', handler: () => session() };
const anon = { csrfToken: 'c', demoMode: false, tenant: null, user: null, mfaPending: false, isAdmin: false };
const err = (status: number, code: string, message: string) => json(status, { error: { code, message } });

describe('policy JSON', () => {
  it('says what it would not keep: an end, and people mixed with agents', () => {
    expect(jsonProblem({ validUntil: '2027-01-31T00:00:00Z' })).toMatch(/can't be set here/);
    expect(jsonProblem({ validUntil: null })).toBeNull();
    expect(jsonProblem({ subjects: { groups: ['g'], agents: ['a'] } })).toMatch(/people and agents/);
    expect(jsonProblem({ subjects: { everyone: true, allAgents: true } })).toMatch(/people and agents/);
    expect(jsonProblem({ subjects: { groups: [], agents: ['a'] } })).toBeNull();
    expect(jsonProblem({ subjects: { groups: ['g'] } })).toBeNull();
  });
});

it('a cancelled passkey prompt is said in plain words, also when the library only passes it on', () => {
  const cause = Object.assign(new Error('The operation either timed out or was not allowed.'), {
    name: 'NotAllowedError',
  });
  expect(
    passkeyErrorMessage(
      new WebAuthnError({ message: cause.message, code: 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY', cause }),
    ),
  ).toMatch(/cancelled or timed out/);
  expect(passkeyErrorMessage(cause)).toMatch(/cancelled or timed out/);
  expect(passkeyErrorMessage(new Error('x'))).toBeNull();
});

it('the keyboard stays in a dialog after a click on its text', async () => {
  renderWithProviders(
    <>
      <button>behind</button>
      <Modal open onClose={() => {}} title="T" footer={<button>last</button>}>
        text
      </Modal>
    </>,
  );
  const dialog = await screen.findByRole('dialog');
  vi.spyOn(HTMLElement.prototype, 'offsetParent', 'get').mockReturnValue(document.body);
  dialog.focus();
  fireEvent.keyDown(document.activeElement!, { key: 'Tab', shiftKey: true });
  expect(screen.getByText('last')).toHaveFocus();
  dialog.focus();
  fireEvent.keyDown(document.activeElement!, { key: 'Tab' });
  expect(within(dialog).getByRole('button', { name: 'Close dialog' })).toHaveFocus();
});

describe('lists that could not be loaded', () => {
  it.each([
    ['risk signals', <RiskPage key="r" />, /No open risk signals/],
    ['sessions', <SessionsPage key="s" />, /No active sessions/],
    ['policies', <PoliciesPage key="p" />, /No policies yet/],
  ])('%s: the error only, not "there is nothing"', async (_n, page, empty) => {
    mockFetch([S, { path: /.*/, handler: () => err(500, 'INTERNAL', 'It broke') }]);
    renderWithProviders(page);
    expect((await screen.findAllByText(/It broke/)).length).toBeGreaterThan(0);
    expect(screen.queryByText(empty)).toBeNull();
  });
  it('the ways to check a caller: an error with a retry', async () => {
    mockFetch([S, { path: '/api/users/u/identity-check-methods', handler: () => err(500, 'INTERNAL', 'It broke') }]);
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => {}}
        userId="u"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={async () => {}}
      />,
    );
    expect(await screen.findByText(/It broke/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
  });
});

it("an emergency account in the risk signals does not lead to a page that isn't there", async () => {
  mockFetch([
    S,
    {
      path: '/api/risk-signals',
      handler: () => ({
        items: [
          {
            id: 'r',
            kind: 'break_glass',
            severity: 'critical',
            description: 'Emergency sign-in',
            source: 'platform',
            status: 'open',
            created_at: '2026-12-25T10:00:00Z',
            resolved_at: null,
            user_id: 'usr_bg',
            user_email: 'bg-1',
            user_kind: 'break_glass',
            device_name: null,
          },
        ],
      }),
    },
    { path: /.*/, handler: () => ({ items: [] }) },
  ]);
  renderWithProviders(<RiskPage />);
  expect((await screen.findByRole('link', { name: /bg-1/ })).getAttribute('href')).toBe('/admin/settings');
});

it('approving a request sends the version that was reviewed', async () => {
  const p = {
    id: 'pol_1',
    name: 'Wanted',
    description: '',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: { groups: ['g'] },
    targets: { applications: ['a'] },
    conditions: {},
    obligations: {},
    status: 'requested',
    version: 3,
    summary: 'Allow G to access A.',
    createdAt: '2026-12-25T10:00:00Z',
  };
  const m = mockFetch([
    S,
    { path: '/api/policies', handler: () => ({ items: [p] }) },
    {
      method: 'POST',
      path: '/api/policies/impact',
      handler: () => ({ evaluated: 1, gained: 1, lost: 0, changed: 1, changes: [], assumptions: 'x' }),
    },
    { method: 'POST', path: '/api/policies/pol_1/approve', handler: () => ({ ok: true }) },
  ]);
  renderWithProviders(<PoliciesPage />);
  await userEvent.click(await screen.findByRole('tab', { name: /Pending requests/ }));
  await userEvent.click(await screen.findByRole('button', { name: /^Approve/ }));
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Approve/ }));
  await waitFor(() => expect(m.find('POST', '/api/policies/pol_1/approve')[0]?.body).toEqual({ version: 3 }));
}, 20000);

it('what a sentence said and the form doesn\'t stays on the page after "Use this"', async () => {
  const draft = {
    name: 'x',
    description: 'x',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: { everyone: true },
    targets: { applications: ['app_g'] },
    conditions: {},
    obligations: {},
  };
  mockFetch([
    S,
    { path: '/api/policies/templates', handler: () => ({ items: POLICY_TEMPLATES }) },
    {
      path: '/api/apps',
      handler: () => ({ items: [{ id: 'app_g', name: 'GitLab', status: 'published', sensitivity: 'high' }] }),
    },
    {
      method: 'POST',
      path: '/api/policies/parse',
      handler: () => ({ ok: false, understood: [], warnings: ['"from de" was not used.'], draft, summary: 's' }),
    },
    { path: /.*/, handler: () => ({ items: [], total: 0 }) },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/policies/new" element={<PolicyBuilderPage />} />
    </Routes>,
    { route: '/admin/policies/new' },
  );
  await userEvent.type(await screen.findByPlaceholderText(/Allow Finance/), 'Allow everyone to access GitLab from de');
  await userEvent.click(screen.getByRole('button', { name: /Translate|Parse|Convert|Understand/i }));
  await userEvent.click(await screen.findByRole('button', { name: 'Use this' }));
  expect(await screen.findByText('Not everything in your sentence is in the form')).toBeInTheDocument();
  expect(screen.getByText('"from de" was not used.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'I have checked it' }));
  expect(screen.queryByText('"from de" was not used.')).toBeNull();
}, 20000);

describe('signing in with several tabs, or late', () => {
  it('a tab left at the form goes on when the person signed in elsewhere', async () => {
    let inside = false;
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () => (inside ? session({ isAdmin: false, user: user({ roles: ['user'], permissions: [] }) }) : anon),
      },
      { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<p>inside</p>} />
      </Routes>,
      { route: '/login' },
    );
    await screen.findByLabelText(/Password/);
    inside = true;
    fireEvent.focus(window);
    expect(await screen.findByText('inside')).toBeInTheDocument();
  });
  it('the code step left behind goes on, although the answers come one after the other', async () => {
    let done = false;
    const late = <T,>(x: T) => x;
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          late(
            done
              ? session({ isAdmin: false, user: user({ roles: ['user'], permissions: [] }) })
              : { ...session({ user: user({ authStrength: 'password' }) }), mfaPending: true },
          ),
      },
      { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
      {
        method: 'POST',
        path: '/api/auth/mfa',
        handler: () => err(401, 'UNAUTHENTICATED', 'Your sign-in expired. Please start again.'),
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<p>inside</p>} />
      </Routes>,
      { route: '/login' },
    );
    const code = await screen.findByLabelText('Authentication code');
    done = true;
    await userEvent.type(code, '123456');
    await userEvent.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByText('inside')).toBeInTheDocument();
    expect(screen.queryByText(/sign-in expired/)).toBeNull();
  });
  it('a failed "sign in again" at the company asks for a fresh sign-in once more', async () => {
    rememberNext('/portal/security', true);
    expect(peekFresh()).toBe(true);
    mockFetch([
      { path: '/api/auth/session', handler: () => anon },
      {
        path: '/api/auth/providers',
        handler: () => ({
          local: false,
          providers: [{ id: 'idp_1', name: 'Acme', kind: 'oidc', startUrl: '/api/auth/oidc/idp_1/start' }],
        }),
      },
    ]);
    renderWithProviders(<LoginPage />, { route: '/login?error=sso_expired' });
    expect((await screen.findByRole('link', { name: /Acme/ })).getAttribute('href')).toContain('fresh=1');
    rememberNext('/portal');
    expect(peekFresh()).toBe(false);
  });
  it('a recovery that never began was not "refused on your other device"', async () => {
    mockFetch([
      S,
      { path: '/api/auth/recovery', handler: () => ({ active: false }) },
      { method: 'POST', path: '/api/auth/recovery/start', handler: () => err(401, 'UNAUTHENTICATED', 'x') },
    ]);
    renderWithProviders(<RecoveryFlow email="a@b" onDone={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Email me a code' }));
    expect(await screen.findByText(/This took too long/)).toBeInTheDocument();
    expect(screen.queryByText(/refused on your other device/)).toBeNull();
  });
});
