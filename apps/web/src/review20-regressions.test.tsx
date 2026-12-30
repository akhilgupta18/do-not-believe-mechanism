/** Regression tests for the review of 2026-12-23. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { DomainsCard } from './components/DomainsCard';
import { MultiSelect } from './components/MultiSelect';
import { IdentityRequests } from './components/Recovery';
import { Switch } from './components/ui';
import { page as wholePage, useSession } from './lib/session';
import PoliciesPage from './pages/admin/Policies';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import SecurityPage from './pages/portal/Security';
import { mockFetch, renderWithProviders, session } from './test/utils';

vi.mock('./lib/passkeys', async (load) => ({
  ...(await load<typeof import('./lib/passkeys')>()),
  passkeysSupported: () => true,
}));

describe('adding a passkey with only a password', () => {
  const page = (needsSetupLink: boolean, authStrength = 'password') => {
    const s = session();
    mockFetch([
      { path: '/api/auth/session', handler: () => ({ ...s, user: { ...s.user!, authStrength } }) },
      { path: '/api/auth/passkeys', handler: () => ({ items: [], reauthMinutes: 30 }) },
      { path: '/api/auth/mfa/status', handler: () => ({ enrolled: false, available: true, needsSetupLink }) },
      { path: '/api/auth/sso-link', handler: () => ({ linked: null, providers: [] }) },
    ]);
    renderWithProviders(<SecurityPage />, { route: '/portal/security' });
  };
  it('says what is missing instead of sending people to sign in again and again', async () => {
    page(true);
    expect(
      await screen.findByText(/A password alone can't add a passkey\. Ask IT for a setup link/),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add a passkey' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Sign in again' })).toBeNull();
  });
  it('right after an invitation the authenticator app can be set up at once', async () => {
    page(false);
    expect(await screen.findByText(/Set up the authenticator app above/)).toBeInTheDocument();
  });
  it('with a stronger sign-in the form is there', async () => {
    page(false, 'mfa');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeInTheDocument());
  });
});

const policy = (id: string, name: string, over: object = {}) => ({
  id,
  name,
  description: '',
  enabled: true,
  mode: 'enforce',
  effect: 'allow',
  priority: 100,
  subjects: { everyone: true },
  targets: { all: true },
  conditions: {},
  obligations: {},
  status: 'active',
  version: 1,
  summary: name,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  ...over,
});

describe('policies', () => {
  it('a late impact answer never swaps the policy in the open confirmation, nor opens it again', async () => {
    const answers: ((v: unknown) => void)[] = [];
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/policies', handler: () => ({ items: [policy('a', 'Alpha'), policy('b', 'Beta')] }) },
      {
        method: 'POST',
        path: '/api/policies/impact',
        handler: () =>
          new Promise((r) => {
            answers.push(r as never);
          }),
      },
      { method: 'PATCH', path: '/api/policies/b', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<PoliciesPage />, { route: '/admin/policies' });
    const impact = { evaluated: 1, gained: 0, lost: 1, changed: 0, changes: [], assumptions: '' };
    await userEvent.click((await screen.findAllByRole('switch', { name: /Alpha/ }))[0]!);
    await screen.findByText(/Alpha.*\?/, { selector: 'h2' });
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await userEvent.click(screen.getAllByRole('switch', { name: /Beta/ })[0]!);
    expect(await screen.findByRole('dialog')).toHaveTextContent('Beta');
    answers[0]!(impact);
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole('dialog')).toHaveTextContent('Beta');
    expect(screen.getByRole('dialog')).not.toHaveTextContent('Alpha');
    expect(m.find('PATCH', '/api/policies/a')).toHaveLength(0);
  });
  it.each([
    ['deny', /blocks access\. Without it.*3 would gain access/],
    ['allow', /Access granted by this policy ends/],
  ])('deleting a %s policy says what really happens', async (effect, text) => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/policies/p', handler: () => policy('p', 'Rule', { effect }) },
      {
        method: 'POST',
        path: '/api/policies/impact',
        handler: () => ({ evaluated: 3, gained: 3, lost: 0, changed: 3, changes: [], assumptions: '' }),
      },
      ...['/api/groups', '/api/users', '/api/apps', '/api/agents', '/api/devices'].map((path) => ({
        path,
        handler: () => ({ items: [] }),
      })),
    ]);
    const { Route, Routes } = await import('react-router-dom');
    renderWithProviders(
      <Routes>
        <Route path="/admin/policies/:id" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/admin/policies/p' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(screen.getByRole('dialog')).toHaveTextContent(text));
  });
});

it.each([
  ['mfa_reset', /reset your authenticator app/],
  ['mfa_setup', /link to set up an authenticator app/],
  ['password_reset', /link to choose a new password/],
])('the person reads what the help desk really wants: %s', async (purpose, text) => {
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/portal/identity-checks',
      handler: () => ({
        items: [
          {
            id: 'c',
            purpose,
            requestedBy: { name: 'Dana' },
            selfService: false,
            canDecide: true,
            createdAt: '2026-01-01T00:00:00Z',
          },
        ],
      }),
    },
  ]);
  renderWithProviders(<IdentityRequests />);
  expect(await screen.findByText(text)).toBeInTheDocument();
});

it('Enter in the filter of a list is not passed on to the form around it', () => {
  render(
    <MultiSelect
      label="Groups"
      options={Array.from({ length: 12 }, (_, i) => ({ value: `g${i}`, label: `Group ${i}` }))}
      value={[]}
      onChange={() => undefined}
    />,
  );
  expect(fireEvent.keyDown(screen.getByLabelText('Filter Groups'), { key: 'Enter' })).toBe(false);
  expect(fireEvent.keyDown(screen.getByLabelText('Filter Groups'), { key: 'a' })).toBe(true);
});

it('the words next to a switch switch it', async () => {
  function Host() {
    const [on, set] = useState(false);
    return <Switch checked={on} onChange={set} label="Only on behalf of a user" />;
  }
  render(<Host />);
  await userEvent.click(screen.getByText('Only on behalf of a user'));
  expect(screen.getByRole('switch', { name: 'Only on behalf of a user' })).toBeChecked();
});

it('someone else signed in from another tab: coming back loads the page afresh; the same person notices nothing', async () => {
  const reload = vi.spyOn(wholePage, 'reload').mockImplementation(() => undefined);
  const s = session();
  let id = s.user!.id;
  const Who = () => <p data-testid="who">{useSession().session?.user?.id}</p>;
  const m = mockFetch([{ path: '/api/auth/session', handler: () => ({ ...s, user: { ...s.user!, id } }) }]);
  renderWithProviders(<Who />);
  await waitFor(() => expect(screen.getByTestId('who')).toHaveTextContent(s.user!.id));
  const now = vi.spyOn(Date, 'now');
  const at = Date.now();
  now.mockReturnValue(at + 10_000);
  const before = m.find('GET', '/api/auth/session').length;
  window.dispatchEvent(new Event('focus'));
  await waitFor(() => expect(m.find('GET', '/api/auth/session').length).toBe(before + 1));
  expect(reload).not.toHaveBeenCalled();
  id = 'usr_someone_else';
  now.mockReturnValue(at + 20_000);
  window.dispatchEvent(new Event('focus'));
  await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  now.mockRestore();
  reload.mockRestore();
});

it('a verified domain says that its record must stay, and when it is missing', async () => {
  const row = (domain: string, over: object) => ({
    domain,
    verified: true,
    verifiedAt: '2026-01-01T00:00:00Z',
    recordNeeded: true,
    missingSince: null,
    unverifiedAt: null,
    dnsRecord: { name: `_dnb-verify.${domain}`, type: 'TXT', value: 'v' },
    ...over,
  });
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/settings/domains',
      handler: () => ({
        items: [
          row('good.example', {}),
          row('gone.example', { missingSince: '2026-12-20T00:00:00Z', unverifiedAt: '2026-12-27T00:00:00Z' }),
          row('operator.example', { recordNeeded: false }),
        ],
      }),
    },
  ]);
  renderWithProviders(<DomainsCard />);
  expect(await screen.findByTestId('domain-good.example')).toHaveTextContent(/Keep the TXT record/);
  const gone = screen.getByTestId('domain-gone.example');
  expect(gone).toHaveTextContent(/DNS record missing/);
  expect(gone).toHaveTextContent(/Put it back before/);
  expect(gone).not.toHaveTextContent('Verified since');
  expect(screen.getByTestId('domain-operator.example')).not.toHaveTextContent(/TXT/);
});
