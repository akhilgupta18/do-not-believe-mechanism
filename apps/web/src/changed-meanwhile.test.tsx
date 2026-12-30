import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session, type Route } from './test/utils';
import { AlertsCard, EmailCard } from './components/EmailCard';
import { AllowedDomainsCard } from './components/AllowedDomainsCard';
import { ChatAlertsCard } from './components/ChatAlertsCard';
import { SignInCard } from './components/SignInCard';

/** Someone else saved first: the page says so, shows what is there now, and the next save goes through. */
afterEach(() => vi.unstubAllGlobals());
const who: Route = { path: '/api/auth/session', handler: () => session() };
const meanwhile = () =>
  json(409, {
    error: {
      code: 'CONFLICT',
      message: 'Someone else changed this meanwhile. Nothing was saved: look at it again, then make your change.',
      details: { reason: 'CHANGED_MEANWHILE' },
    },
  });
/** The server's side: the state is "s1" when the page opens; a colleague's save makes it "s2" just before ours. */
const server = (path: string, method: string, state: (seen: string) => object) => {
  let now = 's1';
  const got: { seen?: string }[] = [];
  return {
    got,
    routes: [
      who,
      { path, handler: () => state(now) },
      {
        method,
        path,
        handler: ({ body }) => {
          got.push(body as { seen?: string });
          if ((body as { seen?: string }).seen === 's1') {
            now = 's2';
            return meanwhile();
          }
          return { ok: true };
        },
      },
    ] as Route[],
  };
};

describe('a colleague saved first', () => {
  it('the mail server', async () => {
    const s = server('/api/settings/email', 'PUT', (seen) => ({
      configured: true,
      host: seen === 's1' ? 'old.test' : 'colleague.test',
      port: 587,
      security: 'starttls',
      username: '',
      fromAddress: 'it@corp.test',
      fromName: 'IT',
      seen,
    }));
    mockFetch(s.routes);
    renderWithProviders(<EmailCard />);
    const host = await screen.findByDisplayValue('old.test');
    await userEvent.clear(host);
    await userEvent.type(host, 'mine.test');
    await userEvent.click(screen.getByRole('button', { name: /Save/ }));
    expect(await screen.findByText(/Someone else changed this meanwhile/)).toBeInTheDocument();
    const fresh = await screen.findByDisplayValue('colleague.test');
    await userEvent.clear(fresh);
    await userEvent.type(fresh, 'mine.test');
    await userEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(s.got.map((x) => x.seen)).toEqual(['s1', 's2']));
  });
  it('alerts by email', async () => {
    const s = server('/api/settings/alerts', 'PUT', (seen) => ({
      emailConfigured: true,
      enabled: true,
      toAdmins: true,
      extraRecipients: seen === 's1' ? [] : ['colleague@corp.test'],
      categories: ['lockouts'],
      admins: [],
      backupsMonitored: false,
      lastDeliveryAt: null,
      lastError: null,
      seen,
    }));
    mockFetch(s.routes);
    renderWithProviders(<AlertsCard />);
    await userEvent.click(await screen.findByRole('checkbox', { name: /Backups/ }));
    await userEvent.click(screen.getByRole('button', { name: /Save/ }));
    expect(await screen.findByText(/Someone else changed this meanwhile/)).toBeInTheDocument();
    expect(await screen.findByDisplayValue('colleague@corp.test')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('checkbox', { name: /Backups/ }));
    await userEvent.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(s.got.map((x) => x.seen)).toEqual(['s1', 's2']));
  });
  it('how DNB signs in to an app: the form closes, and opens again with the new values', async () => {
    const s = server('/api/apps/a1/sign-in', 'PUT', (seen) => ({
      kind: 'ssh',
      configured: true,
      record: true,
      settings: { logins: [seen === 's1' ? 'deploy' : 'colleague'], hostKey: 'SHA256:x' },
      seen,
    }));
    mockFetch(s.routes);
    renderWithProviders(<SignInCard app={{ id: 'a1', name: 'Bastion', app_type: 'ssh' } as never} editable />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change' }));
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/Someone else changed this meanwhile/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('colleague')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Change' }));
    expect(screen.getByDisplayValue('colleague')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(s.got.map((x) => x.seen)).toEqual(['s1', 's2']));
  });
  it('which domains may sign up', async () => {
    const s = server('/api/identity-providers/i1', 'PATCH', () => ({}));
    mockFetch(s.routes);
    const again = vi.fn();
    // Like the page around it: loads the provider again when asked to.
    const Page = () => {
      const [now, setNow] = useState({ seen: 's1', domains: ['a.test'] });
      return (
        <AllowedDomainsCard
          idpId="i1"
          canEdit
          {...now}
          onSaved={() => {
            again();
            setNow({ seen: 's2', domains: ['colleague.test'] });
          }}
        />
      );
    };
    renderWithProviders(<Page />);
    await userEvent.type(await screen.findByDisplayValue('a.test'), ', b.test');
    await userEvent.click(screen.getByRole('button', { name: 'Save domains' }));
    expect(await screen.findByText(/Someone else changed this meanwhile/)).toBeInTheDocument();
    expect(again).toHaveBeenCalledTimes(1);
    await userEvent.type(await screen.findByDisplayValue('colleague.test'), ', b.test');
    await userEvent.click(screen.getByRole('button', { name: 'Save domains' }));
    await waitFor(() => expect(s.got.map((x) => x.seen)).toEqual(['s1', 's2']));
  });
  it('a chat channel: the change says what it is based on', async () => {
    const got: object[] = [];
    mockFetch([
      who,
      {
        path: '/api/settings/alert-channels',
        handler: () => ({
          items: [
            {
              id: 'c1',
              kind: 'slack',
              name: got.length ? 'Colleague' : 'Ops',
              host: 'hooks.slack.com',
              enabled: true,
              categories: ['backups'],
              lastDeliveryAt: null,
              lastError: null,
              seen: got.length ? 's2' : 's1',
            },
          ],
        }),
      },
      {
        method: 'PATCH',
        path: '/api/settings/alert-channels/c1',
        handler: ({ body }) => {
          got.push(body as object);
          return got.length === 1 ? meanwhile() : { ok: true };
        },
      },
    ]);
    renderWithProviders(<ChatAlertsCard />);
    await userEvent.click(await screen.findByRole('button', { name: /Edit/ }));
    await userEvent.type(screen.getByDisplayValue('Ops'), '2');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/Someone else changed this meanwhile/)).toBeInTheDocument();
    expect(got[0]).toMatchObject({ seen: 's1', name: 'Ops2' });
    if (!screen.queryByDisplayValue('Colleague'))
      await userEvent.click(await screen.findByRole('button', { name: 'Edit Colleague' }));
    await userEvent.type(screen.getByDisplayValue('Colleague'), '3');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(got).toHaveLength(2));
    expect(got[1]).toMatchObject({ seen: 's2', name: 'Colleague3' });
  });
});
