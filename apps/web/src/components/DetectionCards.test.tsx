import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';
import { BadFilesCard, NewStartupEntries, parseBadFiles, StartupApprovalsCard } from './DetectionCards';

afterEach(() => vi.unstubAllGlobals());
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const admin = {
  path: '/api/auth/session',
  handler: () =>
    session({
      user: user({
        roles: ['user', 'super_admin'],
        permissions: ['*', 'settings:read', 'settings:write', 'devices:write'],
      }),
    }),
};

it('reads the output of sha256sum, plain values and comments; names the line it cannot use', () => {
  expect(parseBadFiles(`# list\n${A}  evil file.bin\n\n${B.toUpperCase()} *tool.exe\n${B}`)).toEqual({
    files: [{ sha256: A, label: 'evil file.bin' }, { sha256: B, label: 'tool.exe' }, { sha256: B }],
  });
  expect(parseBadFiles(`${A}\nabc  x`)).toEqual({
    files: [],
    error: 'Line 2: “abc” is not a SHA-256 value (64 characters, 0-9 and a-f).',
  });
});

describe('Known-bad files', () => {
  it('adds a pasted list, keeps it when a line is wrong, and removes after asking', async () => {
    const m = mockFetch([
      admin,
      {
        path: '/api/bad-files',
        handler: () => ({
          items: [{ sha256: A, label: 'Miner', added_at: '2026-12-14T10:00:00Z', added_by_email: null }],
          total: 1,
        }),
      },
      { method: 'POST', path: '/api/bad-files', handler: () => ({ added: 1, known: 0 }) },
      { method: 'DELETE', path: `/api/bad-files/${A}`, handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<BadFilesCard active={false} />);
    expect(await screen.findByText('Miner')).toBeInTheDocument();
    expect(screen.getByText(/don't look for these files until/)).toBeInTheDocument();
    const box = await screen.findByLabelText('Add files');
    await userEvent.click(box);
    await userEvent.paste('nope');
    await userEvent.click(screen.getByRole('button', { name: 'Add to the list' }));
    expect(screen.getByText(/Line 1: “nope” is not a SHA-256/)).toBeInTheDocument();
    expect(m.find('POST', '/api/bad-files')).toHaveLength(0);
    expect(box).toHaveValue('nope');
    await userEvent.clear(box);
    await userEvent.paste(`${B}  bad.sh`);
    await userEvent.click(screen.getByRole('button', { name: 'Add to the list' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/bad-files')[0]!.body).toEqual({ files: [{ sha256: B, label: 'bad.sh' }] }),
    );
    await waitFor(() => expect(box).toHaveValue(''));
    await userEvent.click(screen.getByRole('button', { name: 'Remove Miner' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove file' }));
    await waitFor(() => expect(m.find('DELETE', `/api/bad-files/${A}`)).toHaveLength(1));
  });
});

describe('Startup entries', () => {
  const e = { kind: 'scheduled job' as const, path: '/etc/cron.d/x', sha256: A, runs: '/opt/x' };
  it('approves exactly the entry that was shown, after saying it counts for every computer', async () => {
    const done = vi.fn(async () => undefined);
    const m = mockFetch([
      admin,
      { method: 'POST', path: '/api/devices/dev_1/startup-entries/approve', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<NewStartupEntries deviceId="dev_1" entries={[e]} canWrite onDone={done} />);
    expect(screen.getByText('scheduled job · new · starts /opt/x')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Approve /etc/cron.d/x' }));
    const d = await screen.findByRole('dialog');
    expect(within(d).getByText(/every computer of your organization/)).toBeInTheDocument();
    await userEvent.click(within(d).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(done).toHaveBeenCalled());
    expect(m.find('POST', '/api/devices/dev_1/startup-entries/approve')[0]!.body).toEqual({ path: e.path, sha256: A });
  });
  it('read-only people see the entries without a button; the approvals card only appears when there are any', async () => {
    const m = mockFetch([admin, { path: '/api/startup-approvals', handler: () => ({ items: [] }) }]);
    renderWithProviders(
      <>
        <NewStartupEntries deviceId="d" entries={[e]} more={30} canWrite={false} onDone={async () => undefined} />
        <StartupApprovalsCard />
      </>,
    );
    expect(screen.getByText('/etc/cron.d/x')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull();
    expect(screen.getByText(/And 30 more/)).toBeInTheDocument();
    await waitFor(() => expect(m.find('GET', '/api/startup-approvals').length).toBeGreaterThan(0));
    expect(screen.queryByText('Approved startup entries')).toBeNull();
  });
});
