import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session } from './test/utils';
import { EmailCard } from './components/EmailCard';

afterEach(() => vi.unstubAllGlobals());
const T = '11111111-2222-4333-8444-555555555555';
const C = '99999999-2222-4333-8444-555555555555';
const page = (state: object, answer: () => unknown = () => ({ ok: true })) => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/settings/email', handler: () => ({ seen: 's1', ...state }) },
    { method: 'PUT', path: '/api/settings/email', handler: answer },
  ]);
  renderWithProviders(<EmailCard />);
  return m;
};
const type = async (label: RegExp, text: string) => {
  const f = screen.getByLabelText(label);
  await userEvent.clear(f);
  await userEvent.click(f);
  await userEvent.paste(text);
};
const save = () => screen.getByRole('button', { name: /Save mail server/ });
const sent = (m: ReturnType<typeof page>) => m.find('PUT', '/api/settings/email')[0]?.body;

describe('mail without a mailbox password', () => {
  it('Microsoft 365: asks for the app, not for a server', async () => {
    const m = page({ configured: false });
    await userEvent.selectOptions(await screen.findByLabelText(/How DNB sends/), 'microsoft');
    expect(screen.queryByLabelText(/^Server/)).toBeNull();
    expect(screen.queryByLabelText(/^Port/)).toBeNull();
    await type(/^Mailbox that sends/, 'access@corp.test');
    await type(/^Sender address/, 'access@corp.test');
    await type(/^Sender name/, 'IT');
    await type(/^Entra tenant ID/, T);
    await type(/^Application/, C);
    expect(save()).toBeDisabled();
    await type(/^Client secret/, 'the-secret');
    await userEvent.click(save());
    await waitFor(() =>
      expect(sent(m)).toEqual({
        auth: 'microsoft',
        tenant: T,
        clientId: C,
        username: 'access@corp.test',
        password: 'the-secret',
        fromAddress: 'access@corp.test',
        fromName: 'IT',
        seen: 's1',
      }),
    );
  });
  it('Google Workspace: the key file; a refusal stands at the field', async () => {
    const m = page({ configured: false }, () =>
      json(400, {
        error: {
          code: 'VALIDATION_FAILED',
          message: 'x',
          details: { fields: [{ path: 'password', message: 'This is not the key file of a service account.' }] },
        },
      }),
    );
    await userEvent.selectOptions(await screen.findByLabelText(/How DNB sends/), 'google');
    await type(/^Mailbox that sends/, 'access@corp.test');
    await type(/^Sender address/, 'access@corp.test');
    await type(/^Sender name/, 'IT');
    await type(/^Key file/, '{"type":"x"}');
    await userEvent.click(save());
    expect(await screen.findByText('This is not the key file of a service account.')).toBeInTheDocument();
    expect(sent(m)).toMatchObject({ auth: 'google', password: '{"type":"x"}' });
  });
  it('the saved secret is kept for the same app, and asked for again for another', async () => {
    const m = page({
      configured: true,
      auth: 'microsoft',
      tenant: T,
      clientId: C,
      host: 'smtp.office365.com',
      port: 587,
      security: 'starttls',
      username: 'access@corp.test',
      hasPassword: true,
      fromAddress: 'access@corp.test',
      fromName: 'IT',
    });
    await screen.findByDisplayValue(C);
    expect(save()).toBeDisabled();
    expect(screen.getByText(/Saved. Leave empty/)).toBeInTheDocument();
    await type(/^Application/, T);
    expect(save()).toBeDisabled();
    await type(/^Application/, C);
    await type(/^Sender name/, 'New');
    await userEvent.click(save());
    await waitFor(() => expect(sent(m)).toMatchObject({ auth: 'microsoft', clientId: C, fromName: 'New' }));
    expect((sent(m) as { password?: string }).password).toBeUndefined();
  });
});
