import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DomainsCard } from './DomainsCard';
import { mockFetch, renderWithProviders, session } from '../test/utils';

afterEach(() => vi.unstubAllGlobals());

describe('Email domains', () => {
  it('starts empty with an example, and adds a domain', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/settings/domains', handler: () => ({ items: [] }) },
      { method: 'POST', path: '/api/settings/domains', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<DomainsCard />);
    expect(await screen.findByText('No domains yet')).toBeInTheDocument();
    const u = userEvent.setup();
    await u.type(screen.getByPlaceholderText('acme.example'), 'acme.example');
    await u.click(screen.getByRole('button', { name: /add/i }));
    await waitFor(() => expect(m.calls.find((c) => c.method === 'POST')?.body).toEqual({ domain: 'acme.example' }));
  });
});
