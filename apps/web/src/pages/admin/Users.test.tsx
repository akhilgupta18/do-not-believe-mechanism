import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import UsersPage, { PAGE_SIZE } from './Users';
import { mockFetch, renderWithProviders, session } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

const ALL = Array.from({ length: 120 }, (_, i) => ({
  id: `usr_${i}`,
  email: `user${i}@acme.test`,
  display_name: `User ${String(i).padStart(3, '0')}`,
  status: i % 10 === 0 ? 'invited' : 'active',
  mfa_enrolled: true,
  last_login_at: null,
  created_at: new Date().toISOString(),
  idp_id: null,
  groups: [],
  roles: ['user'],
  device_count: 0,
}));

describe('Users page', () => {
  it('pages through more users than fit on one page, and counts match the filter', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      {
        path: '/api/users',
        handler: (c) => {
          const q = new URL(c.url, 'http://x').searchParams;
          const rows = ALL.filter((u) => !q.get('status') || u.status === q.get('status'));
          const off = Number(q.get('offset') ?? 0),
            lim = Number(q.get('limit'));
          return { items: rows.slice(off, off + lim), total: rows.length };
        },
      },
    ]);
    renderWithProviders(<UsersPage />);
    expect(await screen.findByText(`1–${PAGE_SIZE} of 120`)).toBeInTheDocument();
    expect(screen.getByText('User 000')).toBeInTheDocument();
    const u = userEvent.setup();
    await u.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText(`${PAGE_SIZE + 1}–${2 * PAGE_SIZE} of 120`)).toBeInTheDocument();
    expect(screen.getByText(`User ${String(PAGE_SIZE).padStart(3, '0')}`)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText(`${2 * PAGE_SIZE + 1}–120 of 120`)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    // A filter starts again at page 1 and the total is the filtered total.
    await u.selectOptions(screen.getByLabelText('Filter by status'), 'invited');
    expect(await screen.findByText('1–12 of 12')).toBeInTheDocument();
    await waitFor(() => expect(m.calls.at(-1)!.url).toContain('offset=0'));
    expect(screen.queryByRole('navigation', { name: 'Users pages' })).not.toBeInTheDocument();
  });
});

describe('Invite a user', () => {
  it('sends the email, name and the user role, and shows the invitation', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
      {
        method: 'POST',
        path: '/api/users/invite',
        handler: () => ({
          inviteUrl: 'https://console.example/invite#t',
          expiresInDays: 7,
          note: 'Pass this link on.',
        }),
      },
    ]);
    renderWithProviders(<UsersPage />);
    const u = userEvent.setup();
    await u.click((await screen.findAllByRole('button', { name: 'Invite user' }))[0]!);
    const email = await screen.findByPlaceholderText('jane@example.com');
    await u.type(email, 'jane@example.com');
    await u.type(screen.getByPlaceholderText('Jane Doe'), 'Jane Doe');
    await u.click(screen.getByRole('button', { name: 'Create invitation' }));
    await waitFor(() => expect(m.calls.some((c) => c.path === '/api/users/invite')).toBe(true));
    const sent = m.calls.find((c) => c.path === '/api/users/invite')!;
    expect(sent.body).toMatchObject({ email: 'jane@example.com', displayName: 'Jane Doe', roles: ['user'] });
    expect(await screen.findByText('Invitation ready')).toBeInTheDocument();
  });
});
