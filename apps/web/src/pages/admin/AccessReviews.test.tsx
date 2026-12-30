import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import AccessReviewsPage from './AccessReviews';
import AccessReviewPage from './AccessReview';
import { RemovedAccessCard } from '../../components/RemovedAccessCard';

afterEach(() => vi.unstubAllGlobals());
const now = new Date().toISOString();
const auth = { path: '/api/auth/session', handler: () => session() };
const review = {
  id: 'arev_1',
  name: 'Q1',
  status: 'open',
  unanswered: 'remove',
  created_at: now,
  due_at: new Date(Date.now() + 864e6).toISOString(),
  closed_at: null,
  created_by: 'ada@corp.test',
  total: 3,
  open: 3,
  keep: 0,
  remove: 0,
  mine: 2,
};
const item = (n: number, o: object = {}) => ({
  id: `ari_${n}`,
  application_id: 'app_w',
  app_name: 'Wiki',
  user_id: `u${n}`,
  user_email: `p${n}@corp.test`,
  user_name: `Person ${n}`,
  via: ['Everyone to the wiki'],
  last_used_at: now,
  reviewer: 'carol@corp.test',
  decision: null,
  decided_by: null,
  note: null,
  outcome: null,
  canDecide: true,
  ...o,
});
const detail = (items: object[]) => {
  const m = mockFetch([
    auth,
    { path: '/api/access-reviews/arev_1', handler: () => ({ ...review, truncated: false, items }) },
    { method: 'POST', path: '/api/access-reviews/arev_1/decisions', handler: () => ({ ok: true }) },
    { method: 'POST', path: '/api/access-reviews/arev_1/close', handler: () => ({ ok: true }) },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/access-reviews/:id" element={<AccessReviewPage />} />
    </Routes>,
    { route: '/admin/access-reviews/arev_1' },
  );
  return m;
};

describe('Access reviews', () => {
  it('starts one; every field reaches the server', async () => {
    const m = mockFetch([
      auth,
      { path: '/api/access-reviews', handler: () => ({ items: [review] }) },
      {
        path: '/api/access-reviews/schedule',
        handler: () => ({ everyMonths: 0, days: 14, unanswered: 'remove', sensitivities: ['high'], nextAt: null }),
      },
      { method: 'POST', path: '/api/access-reviews', handler: () => ({ id: 'arev_2', questions: 7 }) },
      { method: 'PUT', path: '/api/access-reviews/schedule', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<AccessReviewsPage />);
    expect(await screen.findByText('2 for you')).toBeInTheDocument();
    await userEvent.selectOptions(await screen.findByLabelText('How often'), '3');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(m.find('PUT', '/api/access-reviews/schedule')[0]?.body).toEqual({
        everyMonths: 3,
        days: 14,
        unanswered: 'remove',
        sensitivities: ['high'],
      }),
    );
    await userEvent.click(screen.getByRole('button', { name: 'Start a review' }));
    const d = within(await screen.findByRole('dialog'));
    await userEvent.click(d.getByRole('button', { name: 'Start' }));
    expect(await d.findByText('Enter a name.')).toBeInTheDocument();
    await userEvent.type(d.getByRole('textbox'), 'Spring');
    await userEvent.selectOptions(d.getByLabelText('At the deadline'), 'keep');
    await userEvent.click(d.getByRole('button', { name: 'Start' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/access-reviews')[0]?.body).toEqual({
        name: 'Spring',
        days: 14,
        unanswered: 'keep',
        scope: { sensitivities: ['critical', 'high'] },
      }),
    );
  });

  it('confirms one, all who used it lately, and removes one after asking', async () => {
    const m = detail([item(1), item(2), item(3, { last_used_at: null })]);
    const sent = () => m.find('POST', '/api/access-reviews/arev_1/decisions').map((c) => c.body);
    await userEvent.click(await screen.findByRole('button', { name: 'Person 1 still needs Wiki' }));
    await waitFor(() => expect(sent()).toEqual([{ decision: 'keep', items: ['ari_1'] }]));
    await userEvent.click(await screen.findByRole('button', { name: /Confirm the 2 who used it/ }));
    await waitFor(() => expect(sent()[1]).toEqual({ decision: 'keep', items: ['ari_1', 'ari_2'] }));
    expect(screen.getByText('Never used')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Remove Person 3 from Wiki' }));
    const d = within(await screen.findByRole('dialog'));
    expect(sent()).toHaveLength(2);
    await userEvent.type(d.getByRole('textbox'), 'Left the team');
    await userEvent.click(d.getByRole('button', { name: 'Remove access' }));
    await waitFor(() => expect(sent()[2]).toEqual({ decision: 'remove', items: ['ari_3'], note: 'Left the team' }));
  });

  it("others' questions can only be read; ending early asks what silence means", async () => {
    const m = detail([item(1, { canDecide: false })]);
    await screen.findByText('Person 1');
    expect(screen.queryByRole('button', { name: /still needs/ })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'End now' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'End, keep it' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/access-reviews/arev_1/close')[0]?.body).toEqual({ unanswered: 'keep' }),
    );
  });

  it('gives removed access back', async () => {
    const m = mockFetch([
      auth,
      {
        path: '/api/access-removals',
        handler: () => ({
          items: [{ id: 'arm_1', user_email: 'p1@corp.test', app_name: 'Wiki', created_at: now, removed_by: null }],
        }),
      },
      { method: 'DELETE', path: '/api/access-removals/arm_1', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<RemovedAccessCard userId="u1" />);
    expect(await screen.findByText(/nobody confirmed it/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Give back' }));
    await waitFor(() => expect(m.find('DELETE', '/api/access-removals/arm_1')).toHaveLength(1));
  });
});
