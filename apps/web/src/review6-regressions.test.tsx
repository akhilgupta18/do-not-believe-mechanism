/** Regression tests for the sixth full-codebase review (2026-12-02), web console. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes, useLocation } from 'react-router-dom';
import { App } from './App';
import { Modal } from './components/ui';
import AgentDetailPage from './pages/admin/AgentDetail';
import { destination, peekNext, rememberNext } from './lib/session';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

afterEach(() => {
  vi.unstubAllGlobals();
  sessionStorage.clear();
});
function Where() {
  const l = useLocation();
  return <output data-testid="where">{l.pathname + l.search}</output>;
}
const signedOut = () => session({ user: null, isAdmin: false });
const unauthenticated = () => json(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in to continue.' } });

describe('session', () => {
  it('a session that ended while the console is open leads to sign-in, and back to the same page', async () => {
    let live = true;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => (live ? session() : signedOut()) },
      {
        path: '/api/groups',
        handler: () => {
          live = false;
          return unauthenticated();
        },
      }, // revoked by another admin
      {
        path: '/api/emergency-access/status',
        handler: () => ({ activeSessions: [], resealRequired: [], currentSessionIsEmergency: false }),
      },
      { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
    ]);
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route: '/admin/groups' },
    );
    expect(await screen.findByLabelText('Work email', {}, { timeout: 5000 })).toBeInTheDocument();
    const at = new URL(screen.getByTestId('where').textContent!, 'http://x');
    expect(at.pathname).toBe('/login');
    expect(at.searchParams.get('next')).toBe('/admin/groups');
    expect(m.find('GET', '/api/auth/session').length).toBeLessThan(6); // no loop
  });

  it('single sign-on comes back to "/": the page the user wanted is remembered once, in this tab', async () => {
    rememberNext('/portal?launch=wiki');
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () => session({ isAdmin: false, user: user({ roles: ['user'], permissions: ['portal:use'] }) }),
      },
      { path: /^\/api\/portal\//, handler: () => ({ items: [], user: {}, device: null, requiredActions: [] }) },
    ]);
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route: '/' },
    );
    await waitFor(() => expect(screen.getByTestId('where').textContent).toMatch(/^\/portal/));
    expect(peekNext()).toBeNull();
  });

  it('only same-site targets are remembered, and admin pages only for admins', () => {
    rememberNext('//evil.example');
    expect(peekNext()).toBeNull();
    const plain = session({ isAdmin: false });
    expect(destination(plain, '/admin/users')).toEqual({ href: '/portal', spa: true });
    expect(destination(session(), '/admin/users')).toEqual({ href: '/admin/users', spa: true });
    expect(destination(plain, '/api/portal/launch/confirm?code=x')).toEqual({
      href: '/api/portal/launch/confirm?code=x',
      spa: false,
    });
  });
});

describe('dialogs', () => {
  it('focus goes to the autoFocus field, not the close button, and returns to the opener', async () => {
    mockFetch([{ path: '/api/auth/session', handler: () => session() }]);
    const ui = (open: boolean) => (
      <>
        <button>opener</button>
        <Modal open={open} onClose={() => {}} title="T">
          <input aria-label="name" autoFocus />
        </Modal>
      </>
    );
    const { rerender } = renderWithProviders(ui(false));
    const opener = await screen.findByRole('button', { name: 'opener' });
    opener.focus();
    const { MemoryRouter } = await import('react-router-dom');
    const { Providers } = await import('./Providers');
    const show = (open: boolean) =>
      rerender(
        <MemoryRouter>
          <Providers>{ui(open)}</Providers>
        </MemoryRouter>,
      );
    show(true);
    expect(screen.getByLabelText('name')).toHaveFocus();
    show(false);
    expect(opener).toHaveFocus();
  });
});

describe('agent access rules', () => {
  const setup = () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/agents/agt_1',
        handler: () => ({
          id: 'agt_1',
          name: 'Bot',
          description: '',
          kind: 'ai_agent',
          status: 'active',
          disabled_reason: null,
          token_ttl_seconds: 900,
          last_used_at: null,
          created_at: '2026-01-01',
          credentials: [],
          delegations: [],
          policies: [],
          activity: [],
        }),
      },
      {
        path: '/api/apps',
        handler: () => ({
          items: [
            { id: 'app_db', name: 'Prod DB', sensitivity: 'high', app_type: 'database' },
            { id: 'app_web', name: 'Tickets', sensitivity: 'low', app_type: 'web' },
          ],
        }),
      },
      { method: 'POST', path: '/api/policies', handler: () => json(201, { id: 'pol_x' }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    return m;
  };

  it('a rule for a TCP app carries no HTTP methods (it would never match)', async () => {
    const m = setup();
    await userEvent.click(await screen.findByRole('button', { name: /give access/i }));
    await userEvent.click(await screen.findByRole('checkbox', { name: /Prod DB/ }));
    expect(screen.queryByRole('checkbox', { name: 'GET' })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: /create rule/i }));
    await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(1));
    expect(m.find('POST', '/api/policies')[0]!.body).toMatchObject({
      targets: { applications: ['app_db'] },
      conditions: {},
    });
    expect((m.find('POST', '/api/policies')[0]!.body as { conditions: object }).conditions).not.toHaveProperty(
      'apiRules',
    );
  });

  it('web and TCP apps are not mixed in one rule', async () => {
    const m = setup();
    await userEvent.click(await screen.findByRole('button', { name: /give access/i }));
    await userEvent.click(await screen.findByRole('checkbox', { name: /Prod DB/ }));
    await userEvent.click(screen.getByRole('checkbox', { name: /Tickets/ }));
    await userEvent.click(screen.getByRole('button', { name: /create rule/i }));
    expect(await screen.findByText(/need separate rules/)).toBeInTheDocument();
    expect(m.find('POST', '/api/policies')).toHaveLength(0);
  });
});
