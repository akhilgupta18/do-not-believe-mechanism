import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import { ApiError } from '../../lib/api';
import { ErrorBanner } from '../../components/common';
import { useToast } from '../../components/ui';
import ApprovalsPage from './Approvals';

afterEach(() => vi.unstubAllGlobals());
const item = (o: object = {}) => ({
  id: 'apr_1',
  status: 'pending',
  summary: 'Delete the policy "Block Erin"',
  changes: ["Erin can't open the wiki."],
  superOnly: false,
  requestedBy: 'ada@corp.test',
  sourceIp: '10.0.0.1',
  createdAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 864e5).toISOString(),
  decidedBy: null,
  decidedAt: null,
  note: null,
  mine: false,
  canDecide: true,
  ...o,
});
const page = (items: object[]) => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/approvals', handler: () => ({ items, truncated: false }) },
    ...['approve', 'reject', 'withdraw'].map((x) => ({
      method: 'POST',
      path: `/api/approvals/apr_1/${x}`,
      handler: () => ({ ok: true }),
    })),
  ]);
  renderWithProviders(<ApprovalsPage />);
  return m;
};

describe('Approvals', () => {
  it('shows what would change, and approves after asking once more', async () => {
    const m = page([item()]);
    expect(await screen.findByText("Erin can't open the wiki.")).toBeInTheDocument();
    expect(screen.getByText(/Asked by ada@corp.test/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(m.find('POST', '/api/approvals/apr_1/approve')).toHaveLength(0);
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(m.find('POST', '/api/approvals/apr_1/approve')).toHaveLength(1));
    expect(await screen.findByText('Approved: the change was made')).toBeInTheDocument();
  });

  it('refuses with a note', async () => {
    const m = page([item()]);
    await userEvent.click(await screen.findByRole('button', { name: 'Refuse' }));
    const d = within(await screen.findByRole('dialog'));
    await userEvent.type(d.getByRole('textbox'), 'Still needed');
    await userEvent.click(d.getByRole('button', { name: 'Refuse' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/approvals/apr_1/reject')[0]?.body).toEqual({ note: 'Still needed' }),
    );
  });

  it('your own can only be withdrawn', async () => {
    const m = page([item({ mine: true, canDecide: false, superOnly: true })]);
    await userEvent.click(await screen.findByRole('button', { name: 'Withdraw' }));
    await waitFor(() => expect(m.find('POST', '/api/approvals/apr_1/withdraw')).toHaveLength(1));
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(screen.getByText(/another super admin decides/)).toBeInTheDocument();
  });

  it('elsewhere, a change that waits is no error', async () => {
    const e = new ApiError({
      code: 'APPROVAL_REQUIRED',
      message: 'Not changed yet: another administrator has to approve this first.',
      status: 409,
    });
    const Toaster = () => {
      const t = useToast();
      return (
        <button type="button" onClick={() => t.error(e)}>
          go
        </button>
      );
    };
    mockFetch([{ path: '/api/auth/session', handler: () => session() }]);
    renderWithProviders(
      <>
        <ErrorBanner error={e} title="Settings were not saved" />
        <Toaster />
      </>,
    );
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('link', { name: 'Open Approvals' })).toHaveAttribute('href', '/admin/approvals');
    await userEvent.click(screen.getByRole('button', { name: 'go' }));
    expect(await screen.findAllByText('Sent for approval')).toHaveLength(2);
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
