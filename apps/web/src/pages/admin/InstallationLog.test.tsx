import { afterEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import AuditPage from './Audit';

afterEach(() => vi.unstubAllGlobals());
const show = (installationLog: boolean) => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/audit', handler: () => ({ items: [], nextCursor: null, installationLog }) },
    { path: '/api/audit/verify', handler: () => ({ ok: true, checked: 3 }) },
    { path: '/api/audit/sinks', handler: () => ({ items: [] }) },
    { path: '/api/audit/anchors', handler: () => ({ items: [], intervalMinutes: 60 }) },
    { method: 'POST', path: '/api/onboarding/audit-reviewed', handler: () => ({}) },
  ]);
  renderWithProviders(<AuditPage />);
  return m;
};
it('whoever runs the installation can switch to its log; search, check and export follow', async () => {
  const m = show(true);
  await userEvent.click(await screen.findByRole('tab', { name: 'Installation' }));
  await waitFor(() => expect(m.find('GET', '/api/audit').some((c) => c.url.includes('log=installation'))).toBe(true));
  await userEvent.click(screen.getByRole('button', { name: 'Verify integrity' }));
  await waitFor(() => expect(m.find('GET', '/api/audit/verify')[0]?.url).toContain('log=installation'));
  expect(screen.getByRole('link', { name: /Export/ })).toHaveAttribute(
    'href',
    expect.stringContaining('log=installation'),
  );
});
it('others see one log only', async () => {
  show(false);
  await screen.findByText('No audit events yet');
  expect(screen.queryByRole('tab', { name: 'Installation' })).toBeNull();
});
