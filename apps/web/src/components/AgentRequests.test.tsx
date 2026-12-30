import { afterEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session } from '../test/utils';
import { AgentRequests, laidOut } from './AgentRequests';

afterEach(() => vi.unstubAllGlobals());
const now = new Date().toISOString();
it('shows the whole request as text, never as markup, and answers it', async () => {
  const body = '{"to":"everyone","note":"<img src=x onerror=alert(1)>"}';
  let open = [
    {
      id: 'aap_1',
      agent: 'Helper',
      app: 'Tickets',
      what: 'POST /api/x',
      created_at: now,
      expires_at: now,
      request: { what: 'POST /api/x', headers: { 'x-mode': 'force' }, body },
    },
  ];
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/portal/agent-approvals', handler: () => ({ items: open }) },
    ...['approve', 'deny'].map((x) => ({
      method: 'POST',
      path: `/api/portal/agent-approvals/aap_1/${x}`,
      handler: () => {
        open = [];
        return { ok: true };
      },
    })),
  ]);
  const { container } = renderWithProviders(<AgentRequests />);
  expect(await screen.findByText(/Helper wants to change something in Tickets/)).toBeInTheDocument();
  expect(screen.getByText('x-mode: force')).toBeInTheDocument();
  expect(screen.getByText(/<img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
  expect(container.querySelector('img')).toBeNull();
  await userEvent.click(screen.getByRole('button', { name: 'Refuse' }));
  await waitFor(() => expect(m.find('POST', '/api/portal/agent-approvals/aap_1/deny')).toHaveLength(1));
  await waitFor(() => expect(screen.queryByText(/Helper wants/)).toBeNull());
});
it('"Approve this once" approves', async () => {
  let open = [
    {
      id: 'aap_2',
      agent: 'Helper',
      app: 'Tickets',
      what: 'POST /api/x',
      created_at: now,
      expires_at: now,
      request: { what: 'POST /api/x', headers: {}, body: '{}' },
    },
  ];
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/portal/agent-approvals', handler: () => ({ items: open }) },
    ...['approve', 'deny'].map((x) => ({
      method: 'POST',
      path: `/api/portal/agent-approvals/aap_2/${x}`,
      handler: () => {
        open = [];
        return { ok: true };
      },
    })),
  ]);
  renderWithProviders(<AgentRequests />);
  await userEvent.click(await screen.findByRole('button', { name: 'Approve this once' }));
  await waitFor(() => expect(m.find('POST', '/api/portal/agent-approvals/aap_2/approve')).toHaveLength(1));
  expect(m.find('POST', '/api/portal/agent-approvals/aap_2/deny')).toHaveLength(0);
});
it('is nothing while no agent asks', async () => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/portal/agent-approvals', handler: () => ({ items: [] }) },
  ]);
  const { container } = renderWithProviders(<AgentRequests />);
  await waitFor(() => expect(m.find('GET', '/api/portal/agent-approvals')).not.toHaveLength(0));
  expect(container.querySelector('[role=region][aria-label="AI agents waiting for you"]')).toBeNull();
});

it('lays JSON out only when nothing gets lost by it', () => {
  expect(laidOut('{ "to": "bob",\n "n": [1, "a b"] }')).toBe('{\n  "to": "bob",\n  "n": [\n    1,\n    "a b"\n  ]\n}');
  for (const raw of ['{"to":"eve","to":"bob"}', '{"n":12345678901234567890}', '{"q":"\\u202e"}', 'to=bob', ''])
    expect(laidOut(raw)).toBe(raw);
});
