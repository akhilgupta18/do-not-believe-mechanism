import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session, user } from '../../test/utils';
import SecurityScorePage, { localToUtc, nextRun } from './SecurityScore';

afterEach(() => vi.unstubAllGlobals());
const score = {
  score: 62,
  grade: 'C',
  computedAt: new Date().toISOString(),
  checks: [
    {
      key: 'passkeys',
      title: 'Passkeys',
      status: 'fail',
      weight: 15,
      credit: 0.2,
      detail: '4 people of 5 have no passkey.',
      nextStep: 'Ask them to add one.',
      href: '/admin/users',
    },
    {
      key: 'guardrails',
      title: 'Sensitivity guardrails',
      status: 'pass',
      weight: 10,
      credit: 1,
      detail: 'Every app gets at least the requirements of its sensitivity.',
    },
  ],
};
const pack = (applied: boolean) => ({
  id: 'small-company-baseline',
  name: 'Small company baseline',
  description: 'A second factor for every app.',
  recommendedFor: 'Every organization',
  applied,
  changes: applied ? [] : [{ setting: 'Low apps: sign-in', from: 'no requirement', to: 'a second factor' }],
  warnings: applied ? [] : ['2 critical apps will need a passkey or security key, and 4 people have none yet.'],
});
const reports = (o: object = {}) => ({
  schedule: { enabled: true, weekday: 1, hourUtc: 7 },
  emailConfigured: true,
  total: 1,
  items: [
    {
      id: 'srep_1',
      periodStart: '2026-12-07T07:00:00Z',
      periodEnd: '2026-12-14T07:00:00Z',
      sentAt: '2026-12-14T07:01:00Z',
      recipients: 2,
      error: null,
      score: 60,
    },
  ],
  ...o,
});

describe('Security score page', () => {
  it('shows the score, what each check found and the next step', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/security/score', handler: () => score },
      { path: '/api/security/packs', handler: () => ({ items: [pack(true)] }) },
      { path: '/api/security/reports', handler: () => reports() },
    ]);
    renderWithProviders(<SecurityScorePage />);
    expect(await screen.findByLabelText('Score 62 of 100')).toBeInTheDocument();
    expect(screen.getByText('Grade C')).toBeInTheDocument();
    expect(screen.getByText('4 people of 5 have no passkey.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Go there' })).toHaveAttribute('href', '/admin/users');
    expect(screen.getByText('In place')).toBeInTheDocument();
    expect(await screen.findByText(/Sent to 2 on/)).toBeInTheDocument();
  });

  it('a pack is reviewed with its changes and warnings, then applied', async () => {
    let applied = false;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/security/score', handler: () => score },
      { path: '/api/security/packs', handler: () => ({ items: [pack(applied)] }) },
      { path: '/api/security/reports', handler: () => reports() },
      {
        method: 'POST',
        path: '/api/security/packs/small-company-baseline/apply',
        handler: () => {
          applied = true;
          return { ok: true, changes: [] };
        },
      },
    ]);
    renderWithProviders(<SecurityScorePage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Review and apply' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/no requirement → a second factor/)).toBeInTheDocument();
    expect(within(dialog).getByText(/4 people have none yet/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(m.find('POST', '/api/security/packs/small-company-baseline/apply')).toHaveLength(1));
    expect(await screen.findByText('In place')).toBeInTheDocument();
  });

  it('the report schedule is kept in UTC and shown in local time; without email it says so', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/security/score', handler: () => score },
      { path: '/api/security/packs', handler: () => ({ items: [] }) },
      { path: '/api/security/reports', handler: () => reports({ emailConfigured: false, items: [] }) },
      { method: 'PUT', path: '/api/security/reports/schedule', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<SecurityScorePage />);
    expect(await screen.findByText(/reports are kept here but not sent/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Send now' })).toBeDisabled();
    expect(screen.getByText(/Monday 07:00 UTC/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Time'), '9');
    await waitFor(() => expect(m.find('PUT', '/api/security/reports/schedule')).toHaveLength(1));
    const sent = m.find('PUT', '/api/security/reports/schedule')[0]!.body as {
      enabled: boolean;
      weekday: number;
      hourUtc: number;
    };
    expect(sent).toEqual({ enabled: true, weekday: 1, hourUtc: 9 });
  });

  it('a past report opens with the text of the email; one that is gone says so; 50 on a page', async () => {
    const items = Array.from({ length: 53 }, (_, i) => ({ ...reports().items[0]!, id: `srep_${i}` }));
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/security/score', handler: () => score },
      { path: '/api/security/packs', handler: () => ({ items: [] }) },
      {
        path: '/api/security/reports',
        handler: ({ url }) => {
          const q = new URL(url, 'http://x').searchParams;
          const at = Number(q.get('offset'));
          return reports({ items: items.slice(at, at + Number(q.get('limit'))), total: 53 });
        },
      },
      {
        path: '/api/security/reports/srep_0',
        handler: () => ({ sections: [{ title: 'Devices', detail: '3 healthy of 4.' }] }),
      },
      {
        path: '/api/security/reports/srep_52',
        handler: () => json(404, { error: { code: 'NOT_FOUND', message: 'Report not found.' } }),
      },
    ]);
    renderWithProviders(<SecurityScorePage />);
    const views = () => screen.getAllByRole('button', { name: /^View the report of/ });
    await screen.findByRole('button', { name: 'Next' });
    expect(views()).toHaveLength(50);
    await userEvent.click(views()[0]!);
    expect(await within(await screen.findByRole('dialog')).findByText('3 healthy of 4.')).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await userEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => expect(views()).toHaveLength(3));
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    await userEvent.click(views()[2]!);
    expect(await within(await screen.findByRole('dialog')).findByText('Report not found.')).toBeInTheDocument();
  });

  it('auditors see the score but change nothing', async () => {
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () => session({ user: user({ roles: ['user', 'auditor'], permissions: ['settings:read'] }) }),
      },
      { path: '/api/security/score', handler: () => score },
      { path: '/api/security/packs', handler: () => ({ items: [pack(false)] }) },
      { path: '/api/security/reports', handler: () => reports() },
    ]);
    renderWithProviders(<SecurityScorePage />);
    expect(await screen.findByText('1 change')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Review and apply' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Send now' })).toBeNull();
  });
});

describe('schedule in UTC', () => {
  it('the next run, and a local choice in UTC', () => {
    expect(nextRun({ weekday: 1, hourUtc: 7 }, new Date('2026-12-17T12:00:00Z')).toISOString()).toBe(
      '2026-12-21T07:00:00.000Z',
    );
    expect(nextRun({ weekday: 4, hourUtc: 12 }, new Date('2026-12-17T12:00:00Z')).toISOString()).toBe(
      '2026-12-24T12:00:00.000Z',
    );
    const back = localToUtc(new Date('2026-12-21T07:00:00Z').getDay(), 7, new Date('2026-12-17T12:00:00Z'));
    expect(back).toEqual({ weekday: 1, hourUtc: 7 });
  });
});
