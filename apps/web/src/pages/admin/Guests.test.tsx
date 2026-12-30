import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import { MyGuests } from '../../components/MyGuests';
import { AcceptGuestPage } from '../AcceptGuest';
import GuestsPage from './Guests';

const pk = vi.hoisted(() => ({ addPasskey: vi.fn(), signInWithPasskey: vi.fn() }));
vi.mock('../../lib/passkeys', async (o) => ({ ...(await o<object>()), ...pk, passkeysSupported: () => true }));
beforeEach(() => {
  pk.addPasskey.mockReset().mockResolvedValue({});
  pk.signInWithPasskey.mockReset().mockResolvedValue(undefined);
});
afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});
const later = new Date(Date.now() + 864e6).toISOString();
const auth = { path: '/api/auth/session', handler: () => session() };
const guest = (o: object = {}) => ({
  id: 'usr_g',
  email: 'g@partner.test',
  display_name: 'Gina Guest',
  status: 'active',
  company: 'Partner Ltd',
  sponsor_id: 'usr_s',
  sponsor: 'sam@corp.test',
  confirmed_at: later,
  expires_at: later,
  restricted: true,
  invited: false,
  last_login_at: null,
  applications: [{ id: 'app_w', name: 'Wiki' }],
  ...o,
});
const apps = {
  path: '/api/apps',
  handler: () => ({
    items: [
      { id: 'app_w', name: 'Wiki', app_type: 'web', sensitivity: 'low', status: 'published' },
      { id: 'app_p', name: 'Payroll', app_type: 'web', sensitivity: 'critical', status: 'published' },
    ],
  }),
};
const users = {
  path: '/api/users',
  handler: () => ({ items: [{ id: 'usr_s', email: 'sam@corp.test', display_name: 'Sam' }], total: 1 }),
};

describe('Guests (console)', () => {
  it('invites one to the apps guests may open, and shows the link once', async () => {
    const m = mockFetch([
      auth,
      apps,
      users,
      { path: '/api/guests', handler: () => ({ items: [guest()] }) },
      {
        method: 'POST',
        path: '/api/guests',
        handler: () => ({ id: 'x', waitingFor: null, inviteUrl: 'https://dnb.test/guest#token=abc', emailed: false }),
      },
    ]);
    renderWithProviders(<GuestsPage />);
    expect(await screen.findByText('Gina Guest')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Invite a guest' }));
    const d = within(await screen.findByRole('dialog'));
    expect(await d.findByLabelText(/Wiki/)).toBeInTheDocument();
    expect(d.queryByLabelText(/Payroll/)).toBeNull();
    await userEvent.click(d.getByRole('button', { name: 'Invite' }));
    expect(await d.findByText('Enter their company.')).toBeInTheDocument();
    await userEvent.type(d.getByLabelText(/^Name/), 'New Guest');
    await userEvent.type(d.getByLabelText(/^Company/), 'Partner');
    await userEvent.type(d.getByLabelText(/^Email/), 'new@partner.test');
    await userEvent.click(d.getByLabelText(/Wiki/));
    await userEvent.click(d.getByRole('button', { name: 'Invite' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/guests')[0]?.body).toMatchObject({
        email: 'new@partner.test',
        displayName: 'New Guest',
        company: 'Partner',
        days: 30,
        applications: ['app_w'],
      }),
    );
    expect(await screen.findByText(/Send this link to the guest/)).toBeInTheDocument();
  });
  it('sends only what was changed', async () => {
    const m = mockFetch([
      auth,
      apps,
      users,
      { path: '/api/guests', handler: () => ({ items: [guest()] }) },
      { method: 'PATCH', path: '/api/guests/usr_g', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<GuestsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change Gina Guest' }));
    const d = within(await screen.findByRole('dialog'));
    expect(d.getByRole('button', { name: 'Save' })).toBeDisabled();
    await userEvent.type(d.getByLabelText(/Extend/), '14');
    await userEvent.click(d.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.find('PATCH', '/api/guests/usr_g')[0]?.body).toEqual({ days: 14 }));
  });
});

describe('Guests I vouch for (portal)', () => {
  it('nothing for people without guests; otherwise confirm, extend and end', async () => {
    const none = mockFetch([auth, { path: '/api/portal/guests', handler: () => ({ items: [] }) }]);
    const { unmount, container } = renderWithProviders(<MyGuests />);
    await waitFor(() => expect(none.find('GET', '/api/portal/guests')).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 50));
    expect(container.textContent).toBe('');
    unmount();
    const m = mockFetch([
      auth,
      {
        path: '/api/portal/guests',
        handler: () => ({
          items: [guest(), guest({ id: 'usr_h', display_name: 'Hal', status: 'invited', confirmed_at: null })],
        }),
      },
      {
        method: 'POST',
        path: '/api/portal/guests/usr_h/confirm',
        handler: () => ({ ok: true, inviteUrl: 'https://dnb.test/guest#token=abc', emailed: true }),
      },
      { method: 'POST', path: '/api/portal/guests/usr_g/extend', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<MyGuests />);
    await userEvent.click(await screen.findByRole('button', { name: 'Extend Gina Guest by 30 days' }));
    await waitFor(() => expect(m.find('POST', '/api/portal/guests/usr_g/extend')[0]?.body).toEqual({ days: 30 }));
    await userEvent.click(await screen.findByRole('button', { name: 'Yes, I vouch for them' }));
    expect(await screen.findByText(/The invitation was emailed/)).toBeInTheDocument();
  });
});

describe("The guest's first visit", () => {
  const open = () => {
    window.location.hash = '#token=inv_1234567890123456789012';
    const m = mockFetch([
      auth,
      {
        method: 'POST',
        path: '/api/auth/guest/invitation',
        handler: () => ({
          email: 'g@partner.test',
          displayName: 'Gina',
          organization: 'Corp',
          providers: [{ name: 'Partner SSO', startUrl: '/api/auth/oidc/idp_p/start' }],
        }),
      },
      { method: 'POST', path: '/api/auth/guest/accept', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<AcceptGuestPage />);
    return m;
  };
  it('creates a passkey and signs in; a cancelled sign-in is not a second passkey', async () => {
    const m = open();
    pk.signInWithPasskey.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'NotAllowedError' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Create a passkey' }));
    expect(await screen.findByText('The passkey prompt was cancelled or timed out.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Sign in with your passkey' }));
    await waitFor(() => expect(pk.signInWithPasskey).toHaveBeenCalledTimes(2));
    expect(pk.addPasskey).toHaveBeenCalledTimes(1);
    expect(m.find('POST', '/api/auth/guest/accept')).toHaveLength(1);
  });
  it("or uses their own company's sign-in", async () => {
    open();
    expect(await screen.findByRole('link', { name: 'Sign in with Partner SSO' })).toHaveAttribute(
      'href',
      '/api/auth/oidc/idp_p/start',
    );
    expect(window.location.hash).toBe('');
  });
});
