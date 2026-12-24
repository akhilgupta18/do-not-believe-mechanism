import { afterEach, describe, expect, it, vi } from 'vitest';
import { Route, Routes } from 'react-router-dom';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session, user } from '../../test/utils';
import AgentsPage from './Agents';
import AgentDetailPage from './AgentDetail';

afterEach(() => vi.unstubAllGlobals());
const admin = { path: '/api/auth/session', handler: () => session({ user: user({ roles: ['user', 'super_admin'], permissions: ['*', 'agents:read', 'agents:write'] }) }) };
const cred = { id: 'acr_1', clientId: 'zag_1', clientSecret: 'zas_1' };
const row = { id: 'agt_1', name: 'Old bot', description: '', kind: 'service', status: 'active', disabled_reason: null, token_ttl_seconds: 900, require_dpop: false, last_used_at: null, created_at: '2026-01-01T00:00:00Z', owner_email: null, active_tokens: 0, active_delegations: 0 };

describe('agents and their own key', () => {
  it('a new agent needs one unless that is switched off, and the next steps fit the choice', async () => {
    const m = mockFetch([admin, { path: '/api/agents', handler: () => ({ killSwitch: { suspended: false, reason: null }, items: [row] }) }, { method: 'POST', path: '/api/agents', handler: () => ({ id: 'agt_2', credential: cred }) }]);
    renderWithProviders(<AgentsPage />); expect(await screen.findByText('No own key')).toBeInTheDocument();
    const create = async (name: string, off: boolean) => {
      await userEvent.click(screen.getByRole('button', { name: 'New agent' })); await userEvent.type(await screen.findByLabelText(/Name/), name);
      const key = screen.getByRole('switch', { name: /own key/ }); expect(key).toBeChecked(); if (off) await userEvent.click(key);
      await userEvent.click(screen.getByRole('button', { name: 'Create agent' })); return screen.findByRole('dialog', { name: /Store this client secret/ });
    };
    const a = await create('Signer', false); expect(within(a).getByText(/signs every request with a key of its own/)).toBeInTheDocument(); expect(within(a).queryByText(/Proxy-Authorization/)).toBeNull(); await userEvent.click(within(a).getByRole('button', { name: 'I have stored it' }));
    const b = await create('Plain', true); expect(within(b).getByText(/Proxy-Authorization/)).toBeInTheDocument();
    expect(m.find('POST', '/api/agents').map((x) => (x.body as { requireDpop: boolean }).requireDpop)).toEqual([true, false]);
  });
  it('requiring it later says what stops, and asks first', async () => {
    const m = mockFetch([admin, { path: '/api/agents/agt_1', handler: () => ({ ...row, credentials: [], delegations: [], policies: [], activity: [] }) }, { method: 'PATCH', path: '/api/agents/agt_1', handler: () => ({ ok: true }) }]);
    renderWithProviders(<Routes><Route path="/admin/agents/:id" element={<AgentDetailPage />} /></Routes>, { route: '/admin/agents/agt_1' });
    await userEvent.click(await screen.findByRole('switch', { name: /own key/ })); const d = await screen.findByRole('dialog'); expect(within(d).getByText(/Tokens without a key end now/)).toBeInTheDocument(); expect(m.find('PATCH', '/api/agents/agt_1')).toHaveLength(0);
    await userEvent.click(within(d).getByRole('button', { name: 'Require it' })); await waitFor(() => expect(m.find('PATCH', '/api/agents/agt_1')[0]!.body).toEqual({ requireDpop: true }));
  });
});
