/** Portal → Security: where someone is signed in. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { browserOf, SignInsCard } from './components/SignInsCard';
import { json, mockFetch, renderWithProviders, session } from './test/utils';

afterEach(() => {
  vi.unstubAllGlobals();
});
const at = (id: string, agent: string, current = false) => ({
  id,
  ip: '203.0.113.9',
  user_agent: agent,
  created_at: '2026-12-29T08:00:00Z',
  last_seen_at: '2026-12-29T09:00:00Z',
  current,
});
const HERE = at('1', 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0', true);
const PHONE = at('2', 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Version/19.0 Mobile Safari/604.1');
const OTHER = at('3', 'Mozilla/5.0 (Windows NT 10.0) Chrome/150.0 Safari/537.36 Edg/150.0');

describe('where I am signed in', () => {
  it('names browsers so that people recognize their own', () => {
    expect([HERE, PHONE, OTHER].map((s) => browserOf(s.user_agent))).toEqual([
      'Firefox on Linux',
      'Safari on iPhone or iPad',
      'Edge on Windows',
    ]);
    expect(browserOf(null)).toBe('A browser');
  });
  it('ends one, and shows the list without it; this one has no button', async () => {
    let items = [HERE, PHONE, OTHER];
    const sent: unknown[] = [];
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/portal/sign-ins', handler: () => ({ items }) },
      {
        path: '/api/portal/sign-ins/end',
        method: 'POST',
        handler: (r: { body?: unknown }) => {
          sent.push(r.body);
          items = items.filter((s) => s.id !== '2');
          return { ended: 1 };
        },
      },
    ]);
    renderWithProviders(<SignInsCard />);
    const mine = (await screen.findByText('This one')).closest('li')!;
    expect(within(mine).queryByRole('button')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Sign out Safari on iPhone or iPad' }));
    await waitFor(() => expect(screen.queryByText(/iPhone/)).toBeNull());
    expect(JSON.stringify(sent)).toContain('"2"');
    expect(screen.queryByRole('button', { name: 'Sign out everywhere else' })).toBeNull(); // only one other is left
  });
  it('says so when it did not work, and keeps the entry', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/portal/sign-ins', handler: () => ({ items: [HERE, OTHER] }) },
      {
        path: '/api/portal/sign-ins/end',
        method: 'POST',
        handler: () => json(404, { error: { code: 'NOT_FOUND', message: 'Sign-in not found.' } }),
      },
    ]);
    renderWithProviders(<SignInsCard />);
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out Edge on Windows' }));
    expect(await screen.findByText('Not signed out')).toBeInTheDocument();
    expect(screen.getByText('Edge on Windows')).toBeInTheDocument();
  });
});
