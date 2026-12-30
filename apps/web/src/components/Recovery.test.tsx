import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { IdentityCheckDialog, PendingIdentityChecks } from './IdentityCheck';
import { IdentityRequests, RecoveryFlow, RecoveryNotice } from './Recovery';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';

afterEach(() => vi.unstubAllGlobals());
const admin = {
  path: '/api/auth/session',
  handler: () => session({ user: user({ permissions: ['*', 'users:read', 'users:write'] }) }),
};
const methods = (over = {}) => ({
  path: '/api/users/usr_bob/identity-check-methods',
  handler: () => ({
    device: { available: true, note: 'They approve in the portal.' },
    email: { available: false, note: 'No mail server is set up.' },
    second_admin: { available: true, note: 'A different administrator approves.' },
    recoveryUntil: null,
    ...over,
  }),
});
const check = (over = {}) => ({
  id: 'idc_1',
  method: 'device',
  status: 'pending',
  expiresAt: '2026-12-06T12:15:00Z',
  decidedBy: null,
  ...over,
});

describe('identity check before a help-desk reset', () => {
  it('offers only the methods that work, needs a reason for a second admin, and resets once the person approves', async () => {
    let polls = 0;
    const m = mockFetch([
      admin,
      methods(),
      { method: 'POST', path: '/api/users/usr_bob/identity-checks', handler: () => check() },
      {
        path: '/api/identity-checks/idc_1',
        handler: () => check({ status: ++polls > 1 ? 'verified' : 'pending', decidedBy: { name: 'Bob Finance' } }),
      },
    ]);
    const onVerified = vi.fn(async () => undefined);
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={onVerified}
      />,
    );
    expect(await screen.findByRole('radio', { name: /Code to their work email/ })).toBeDisabled();
    const start = screen.getByRole('button', { name: 'Start the check' });
    expect(start).toBeDisabled();
    await userEvent.click(screen.getByRole('radio', { name: /second administrator/ }));
    expect(start).toBeDisabled(); // reason still missing
    await userEvent.type(screen.getByLabelText(/How did you check/), 'ID checked in person');
    expect(start).toBeEnabled();
    await userEvent.click(screen.getByRole('radio', { name: /device they still have/ }));
    await userEvent.click(start);
    expect(m.find('POST', '/api/users/usr_bob/identity-checks')[0]!.body).toEqual({
      purpose: 'mfa_reset',
      method: 'device',
    });
    expect(await screen.findByText(/Waiting for bob@corp to approve/)).toBeInTheDocument();
    await waitFor(() => expect(onVerified).toHaveBeenCalledWith('idc_1'), { timeout: 8000 });
  }, 15000);

  it('email: the admin enters the code the caller reads out', async () => {
    const m = mockFetch([
      admin,
      methods({ email: { available: true, note: 'A code goes to bob@corp.' } }),
      {
        method: 'POST',
        path: '/api/users/usr_bob/identity-checks',
        handler: () => check({ method: 'email', attemptsLeft: 5 }),
      },
      {
        method: 'POST',
        path: '/api/identity-checks/idc_1/code',
        handler: () => check({ method: 'email', status: 'verified' }),
      },
    ]);
    const onVerified = vi.fn(async () => undefined);
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_setup"
        onVerified={onVerified}
      />,
    );
    await userEvent.click(await screen.findByRole('radio', { name: /Code to their work email/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Start the check' }));
    await userEvent.type(await screen.findByLabelText(/Code the caller reads out/), '123456');
    await userEvent.click(screen.getByRole('button', { name: 'Check the code' }));
    expect(m.find('POST', '/api/identity-checks/idc_1/code')[0]!.body).toEqual({ code: '123456' });
    await waitFor(() => expect(onVerified).toHaveBeenCalledWith('idc_1'));
  });

  it('a refused check says not to reset anything', async () => {
    mockFetch([
      admin,
      methods(),
      { method: 'POST', path: '/api/users/usr_bob/identity-checks', handler: () => check() },
      { path: '/api/identity-checks/idc_1', handler: () => check({ status: 'denied' }) },
    ]);
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={async () => undefined}
      />,
    );
    await userEvent.click(await screen.findByRole('radio', { name: /device they still have/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Start the check' }));
    expect(await screen.findByText(/Do not reset anything/, undefined, { timeout: 8000 })).toBeInTheDocument();
  }, 15000);

  it('closing keeps a check open (a second administrator may confirm later); only "Cancel check" ends it', async () => {
    const m = mockFetch([
      admin,
      methods(),
      { method: 'POST', path: '/api/users/usr_bob/identity-checks', handler: () => check({ method: 'second_admin' }) },
      { path: '/api/identity-checks/idc_1', handler: () => check({ method: 'second_admin' }) },
      { method: 'POST', path: '/api/identity-checks/idc_1/cancel', handler: () => check({ status: 'cancelled' }) },
    ]);
    const onClose = vi.fn();
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={onClose}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={async () => undefined}
      />,
    );
    await userEvent.click(await screen.findByRole('radio', { name: /second administrator/ }));
    await userEvent.type(screen.getByLabelText(/How did you check/), 'ID checked in person');
    await userEvent.click(screen.getByRole('button', { name: 'Start the check' }));
    expect(await screen.findByText(/You can close this/)).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalled();
    expect(m.find('POST', '/api/identity-checks/idc_1/cancel')).toHaveLength(0);
    await userEvent.click(screen.getByRole('button', { name: 'Cancel check' }));
    expect(m.find('POST', '/api/identity-checks/idc_1/cancel')).toHaveLength(1);
  });

  it('after a wrong code it shows the attempts left, and that the check ended after the last one', async () => {
    let left = 5;
    mockFetch([
      admin,
      methods({ email: { available: true, note: 'A code goes to bob@corp.' } }),
      {
        method: 'POST',
        path: '/api/users/usr_bob/identity-checks',
        handler: () => check({ method: 'email', attemptsLeft: 5 }),
      },
      {
        method: 'POST',
        path: '/api/identity-checks/idc_1/code',
        handler: () => {
          left--;
          return {
            __mock: true,
            status: 400,
            body: { error: { code: 'VALIDATION_FAILED', message: 'That code is not right.' } },
          };
        },
      },
      {
        path: '/api/identity-checks/idc_1',
        handler: () => check({ method: 'email', attemptsLeft: left, status: left > 0 ? 'pending' : 'expired' }),
      },
    ]);
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={async () => undefined}
      />,
    );
    await userEvent.click(await screen.findByRole('radio', { name: /Code to their work email/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Start the check' }));
    await userEvent.type(await screen.findByLabelText(/Code the caller reads out/), '000000');
    await userEvent.click(screen.getByRole('button', { name: 'Check the code' }));
    expect(await screen.findByText(/4 attempts left/)).toBeInTheDocument();
    left = 1;
    await userEvent.click(screen.getByRole('button', { name: 'Check the code' }));
    expect(await screen.findByText('That code is not right.')).toBeInTheDocument(); // what the server said, not "it expired"
  });

  it('lists checks waiting for a second administrator; only someone else can confirm', async () => {
    const m = mockFetch([
      admin,
      {
        path: '/api/identity-checks',
        handler: () => ({
          items: [
            {
              id: 'idc_2',
              userId: 'usr_bob',
              userEmail: 'bob@corp',
              purpose: 'mfa_reset',
              method: 'second_admin',
              justification: 'ID checked in person',
              requestedBy: { name: 'Carol' },
              canApprove: true,
              createdAt: '',
            },
            {
              id: 'idc_3',
              userId: 'usr_erin',
              userEmail: 'erin@corp',
              purpose: 'mfa_setup',
              method: 'second_admin',
              justification: 'Video call',
              requestedBy: { name: 'Ada Admin' },
              canApprove: false,
              createdAt: '',
            },
          ],
        }),
      },
      { method: 'POST', path: '/api/identity-checks/idc_2/approve', handler: () => ({}) },
    ]);
    renderWithProviders(<PendingIdentityChecks />);
    expect(await screen.findByText(/ID checked in person/)).toBeInTheDocument();
    expect(screen.getByText('Another administrator must confirm')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(m.find('POST', '/api/identity-checks/idc_2/approve')).toHaveLength(1);
  });
});

describe('the person: portal and recovery', () => {
  it('asks "did you ask for this?" and sends the answer', async () => {
    const m = mockFetch([
      admin,
      {
        path: '/api/portal/identity-checks',
        handler: () => ({
          items: [
            {
              id: 'idc_1',
              purpose: 'mfa_reset',
              requestedBy: { name: 'Ada Admin' },
              selfService: false,
              canDecide: true,
              createdAt: '',
            },
          ],
        }),
      },
      { method: 'POST', path: '/api/portal/identity-checks/idc_1/decision', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<IdentityRequests />);
    expect(await screen.findByText(/Ada Admin wants to reset your authenticator app/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: "No, it wasn't me" }));
    expect(m.find('POST', '/api/portal/identity-checks/idc_1/decision')[0]!.body).toEqual({ approve: false });
    expect(await screen.findByText(/Refused. Nothing was reset/)).toBeInTheDocument();
  });

  it('a password-only browser is told where to confirm instead', async () => {
    mockFetch([
      admin,
      {
        path: '/api/portal/identity-checks',
        handler: () => ({
          items: [
            {
              id: 'idc_1',
              purpose: 'self_recovery',
              requestedBy: null,
              selfService: true,
              canDecide: false,
              createdAt: '',
            },
          ],
        }),
      },
    ]);
    renderWithProviders(<IdentityRequests />);
    expect(await screen.findByText(/Someone is recovering your sign-in/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: "Yes, it's me" })).not.toBeInTheDocument();
  });

  it('shows the waiting period only while it lasts', () => {
    const { rerender } = renderWithProviders(<RecoveryNotice until={new Date(Date.now() + 3_600_000).toISOString()} />);
    expect(screen.getByText(/high or critical stay closed until/)).toBeInTheDocument();
    rerender(<RecoveryNotice until={new Date(Date.now() - 1000).toISOString()} />);
    expect(screen.queryByText(/stay closed/)).not.toBeInTheDocument();
  });

  it('recovery: email code, wait for approval on the other device, then finish', async () => {
    let polls = 0;
    const m = mockFetch([
      admin,
      {
        method: 'POST',
        path: '/api/auth/recovery/start',
        handler: () => ({ active: true, emailOk: false, needsDevice: true, deviceOk: false, ready: false }),
      },
      {
        method: 'POST',
        path: '/api/auth/recovery/code',
        handler: () => ({ active: true, emailOk: true, needsDevice: true, deviceOk: false, ready: false }),
      },
      {
        path: '/api/auth/recovery',
        handler: () => ({ active: true, emailOk: true, needsDevice: true, deviceOk: ++polls > 1, ready: polls > 1 }),
      },
      { method: 'POST', path: '/api/auth/recovery/complete', handler: () => ({ ok: true, next: '/portal/security' }) },
    ]);
    const onDone = vi.fn();
    renderWithProviders(<RecoveryFlow onDone={onDone} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    await userEvent.type(await screen.findByLabelText('Code from the email'), '654321');
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(m.find('POST', '/api/auth/recovery/code')[0]!.body).toEqual({ code: '654321' });
    expect(await screen.findByText(/still signed in on another device/)).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: /Finish and set up/ }, { timeout: 8000 }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('/portal/security'));
  }, 15000);

  it('recovery: explains a refusal from the server (no mail server)', async () => {
    mockFetch([
      admin,
      {
        method: 'POST',
        path: '/api/auth/recovery/start',
        handler: () => ({
          __mock: true,
          status: 409,
          body: {
            error: {
              code: 'CONFLICT',
              message: 'Recovery by email is not available in your organization. Contact your IT help desk.',
            },
          },
        }),
      },
    ]);
    renderWithProviders(<RecoveryFlow onDone={() => undefined} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Contact your IT help desk/);
  });
});

describe('demo mode: fetch the "emailed" code', () => {
  it('fills the recovery code from the demo mailbox (demo mode only)', async () => {
    mockFetch([
      admin,
      {
        method: 'POST',
        path: '/api/auth/recovery/start',
        handler: () => ({ active: true, emailOk: false, needsDevice: false, deviceOk: false, ready: false }),
      },
      {
        path: '/api/dev/identity-code',
        handler: (c) => ({ code: c.url.includes('erin%40demo') ? '246810' : '000000', note: 'Demo-only helper.' }),
      },
    ]);
    renderWithProviders(<RecoveryFlow email="erin@demo.dnb.local" onDone={() => undefined} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Fetch demo code' }));
    await waitFor(() => expect(screen.getByLabelText('Code from the email')).toHaveValue('246810'));
  });

  it('is not offered outside demo mode', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ demoMode: false }) },
      {
        method: 'POST',
        path: '/api/auth/recovery/start',
        handler: () => ({ active: true, emailOk: false, needsDevice: false, deviceOk: false, ready: false }),
      },
    ]);
    renderWithProviders(<RecoveryFlow email="erin@demo.dnb.local" onDone={() => undefined} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    expect(await screen.findByLabelText('Code from the email')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Fetch demo code' })).not.toBeInTheDocument();
  });
});

describe('third review fixes', () => {
  it('a recovery refused on the other device stops waiting and says so', async () => {
    mockFetch([
      admin,
      {
        method: 'POST',
        path: '/api/auth/recovery/start',
        handler: () => ({ active: true, emailOk: false, needsDevice: true, deviceOk: false, ready: false }),
      },
      {
        method: 'POST',
        path: '/api/auth/recovery/code',
        handler: () => ({ active: true, emailOk: true, needsDevice: true, deviceOk: false, ready: false }),
      },
      {
        path: '/api/auth/recovery',
        handler: () => ({
          __mock: true,
          status: 401,
          body: { error: { code: 'UNAUTHENTICATED', message: 'Please sign in to continue.' } },
        }),
      },
    ]);
    renderWithProviders(<RecoveryFlow onDone={() => undefined} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    await userEvent.type(await screen.findByLabelText('Code from the email'), '654321');
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText(/refused on your other device/, undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText(/This page continues by itself/)).not.toBeInTheDocument();
  }, 15000);

  it('the "reset recently" notice is only for a reset, not for a setup link', async () => {
    mockFetch([admin, methods({ recoveryUntil: new Date(Date.now() + 3_600_000).toISOString() })]);
    const { unmount } = renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_setup"
        onVerified={async () => undefined}
      />,
    );
    await screen.findByRole('radio', { name: /second administrator/ });
    expect(screen.queryByText(/sign-in was reset recently/)).not.toBeInTheDocument();
    unmount();
    renderWithProviders(
      <IdentityCheckDialog
        open
        onClose={() => undefined}
        userId="usr_bob"
        userEmail="bob@corp"
        purpose="mfa_reset"
        onVerified={async () => undefined}
      />,
    );
    expect(await screen.findByText(/sign-in was reset recently/)).toBeInTheDocument();
  });
});
