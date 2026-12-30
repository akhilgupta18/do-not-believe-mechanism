/** The addresses where an app's own single sign-on answer arrives: typed one per line, sent as a list. */
import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session, user } from '../test/utils';
import { EditAppModal } from './EditAppModal';
import type { AppDetail } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());
const admin = {
  path: '/api/auth/session',
  handler: () => session({ user: user({ permissions: ['*'] }) }),
};
const app = {
  id: 'app_crm',
  name: 'CRM',
  description: '',
  environment: 'production',
  internal_host: 'crm.internal',
  internal_port: 443,
  public_alias: 'crm',
  sensitivity: 'medium',
  connector_group_id: null,
  owner_user_id: null,
  app_type: 'web',
  status: 'published',
  protocol: 'https',
  sign_in_paths: ['/old'],
} as unknown as AppDetail;

const open = () =>
  renderWithProviders(<EditAppModal app={app} open onClose={() => undefined} onSaved={() => undefined} />);
const field = async () => {
  const f = screen.getByLabelText(/Sign-in addresses/);
  await waitFor(() => expect(f).toBeEnabled());
  return f;
};

it('shows what is set, and sends the lines as a list', async () => {
  const m = mockFetch([admin, { method: 'PATCH', path: '/api/apps/app_crm', handler: () => ({ ok: true }) }]);
  open();
  const f = await field();
  expect(f).toHaveValue('/old');
  await userEvent.clear(f);
  await userEvent.type(f, ' /saml/acs {Enter}{Enter}/signin-oidc');
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  await waitFor(() =>
    expect(m.find('PATCH', '/api/apps/app_crm')[0]?.body).toEqual({ signInPaths: ['/saml/acs', '/signin-oidc'] }),
  );
});

it('says what is wrong before sending, and which line the server refused', async () => {
  const m = mockFetch([
    admin,
    {
      method: 'PATCH',
      path: '/api/apps/app_crm',
      handler: () =>
        json(400, {
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Check the form.',
            details: { fields: [{ path: 'signInPaths.1', message: 'A path such as /saml/acs' }] },
          },
        }),
    },
  ]);
  open();
  const f = await field();
  const write = (value: string) => fireEvent.change(f, { target: { value } });
  const save = () => userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  write('https://crm.example.com/saml/acs');
  await save();
  expect(await screen.findByText(/without https/)).toBeInTheDocument();
  write('/1\n/2\n/3\n/4\n/5\n/6');
  await save();
  expect(await screen.findByText('At most 5 addresses.')).toBeInTheDocument();
  expect(m.find('PATCH', '/api/apps/app_crm')).toHaveLength(0);
  write('/ok\n/a/../b');
  await save();
  expect(await screen.findByText('Line 2: A path such as /saml/acs')).toBeInTheDocument();
});
