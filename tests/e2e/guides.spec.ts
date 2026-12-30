import { expect, test, type Browser, type BrowserContextOptions, type Page } from '@playwright/test';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { login } from '../helpers/e2e.ts';

/**
 * The guides, followed step by step with the names they use for pages and buttons. If a step changes here, change the page
 * named in the test, too. Runs before the other browser tests (by its name), on fresh
 * demo data as the tour describes it, and leaves people's roles and the settings as they were.
 */
type State = BrowserContextOptions['storageState'];
const fresh = async (browser: Browser, storageState?: State) => {
  const page = await (await browser.newContext({ storageState })).newPage();
  page.on('dialog', (d) => void d.accept());
  return page;
}; // "Leave this page?": yes
/** Each person signs in once (codes work once), as in real life. */
const sessions = new Map<string, State>();
const as = async (browser: Browser, user: string) => {
  const page = await fresh(browser, sessions.get(user));
  if (!sessions.has(user)) {
    await login(page, user);
    sessions.set(user, await page.context().storageState());
  }
  return page;
};
/** A page of the console, reached as the guides say: by its name in the menu. */
const go = (page: Page, name: string) =>
  page.getByRole('navigation').getByRole('link', { name, exact: true }).first().click();
const link = async (page: Page, part: string) => (await page.getByText(part).first().innerText()).trim();
async function virtualPasskey(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

test('demo-walkthrough.md: Alice gets in, Erin sees only her apps, a rule is tried, and access is taken away', async ({
  browser,
}) => {
  const alice = await as(browser, 'alice');
  await alice.goto('/portal');
  await alice.getByRole('link', { name: 'My device' }).first().click();
  await alice
    .getByRole('listitem')
    .filter({ hasText: "Alice's MacBook Pro" })
    .getByRole('button', { name: 'Use this demo device' })
    .click();
  await alice.goto('/portal');
  await alice.getByRole('button', { name: /^Open GitLab/ }).click();
  await alice.waitForURL(/gitlab\.apps\.localhost/);

  const erin = await as(browser, 'erin');
  await expect(erin.getByRole('button', { name: /^Open Team Wiki/ })).toBeVisible();
  await expect(erin.getByRole('button', { name: /GitLab/ })).toHaveCount(0); // "GitLab isn't listed"

  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  await go(admin, 'Policies');
  await admin.getByRole('link', { name: 'New policy' }).click();
  await admin
    .getByLabel('Policy in plain English')
    .fill('Allow Finance to access Grafana from registered devices with MFA');
  await admin.getByRole('button', { name: 'Translate' }).click();
  await admin.getByRole('button', { name: 'Use this' }).click();
  await admin.getByLabel('User', { exact: true }).selectOption({
    label: await admin.getByLabel('User', { exact: true }).locator('option', { hasText: 'Bob' }).first().innerText(),
  });
  await admin.getByLabel('Application', { exact: true }).selectOption({
    label: await admin
      .getByLabel('Application', { exact: true })
      .locator('option', { hasText: 'Grafana' })
      .first()
      .innerText(),
  });
  await admin.getByLabel('Device', { exact: true }).selectOption({
    label: await admin
      .getByLabel('Device', { exact: true })
      .locator('option', { hasText: 'ThinkPad' })
      .first()
      .innerText(),
  });
  await admin.getByLabel('Sign-in', { exact: true }).selectOption('password');
  await admin.getByRole('button', { name: 'Run simulation' }).click();
  await expect(admin.getByText('MFA required').first()).toBeVisible();
  await admin.getByLabel('Sign-in', { exact: true }).selectOption('mfa');
  await admin.getByRole('button', { name: 'Run simulation' }).click();
  await expect(admin.getByText('Allowed', { exact: true }).first()).toBeVisible();
  await admin.getByRole('button', { name: 'Preview impact' }).click();
  await expect(admin.getByText('gain access', { exact: true })).toBeVisible();

  await go(admin, 'Users');
  await admin.getByRole('link', { name: /Alice/ }).click();
  await admin.getByRole('button', { name: 'Revoke sessions' }).click();
  await admin.getByRole('dialog').getByRole('button', { name: 'Revoke sessions' }).click();
  await expect(admin.getByText('Sessions revoked')).toBeVisible();
  sessions.delete('alice');
  await alice.reload();
  await expect(alice.getByText('GitLab (simulated)')).toHaveCount(0);
});

test('administrator.md, first day: a colleague is invited, an app published and a rule written; the colleague opens it', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  await go(admin, 'Groups');
  await admin.getByRole('button', { name: 'Create group' }).first().click();
  await admin.getByRole('dialog').getByLabel('Name').fill('Pilot');
  await admin.getByRole('dialog').getByRole('button', { name: 'Create group' }).click();
  await expect(admin.getByText('Pilot').first()).toBeVisible();
  await go(admin, 'Users');
  await admin.getByRole('button', { name: 'Invite user' }).click();
  const invite = admin.getByRole('dialog');
  await invite.getByLabel('Email').fill('pia@demo.dnb.local');
  await invite.getByLabel('Name', { exact: false }).last().fill('Pia Pilot');
  await invite.getByRole('group', { name: 'Groups' }).getByRole('checkbox', { name: /Pilot/ }).check();
  await invite.getByRole('button', { name: /invit/i }).last().click();
  const url = await link(admin, '/accept-invite#token=');
  await admin.getByRole('button', { name: 'Done' }).click();

  await go(admin, 'Applications');
  await admin.getByRole('link', { name: 'Register application' }).first().click();
  const next = () => admin.getByRole('button', { name: 'Continue' }).click();
  await admin.getByRole('radio', { name: /^Web/ }).check({ force: true });
  await admin.getByLabel('Application name').fill('Handbook');
  await next();
  await admin.getByLabel('Internal hostname or IP').fill('127.0.0.1');
  await admin.getByLabel('Port').fill('9101');
  await admin.getByLabel('Connection').selectOption('http');
  await next();
  await next();
  await admin.getByRole('radio', { name: /Low/ }).check({ force: true });
  await next();
  await admin.getByRole('radio', { name: /HQ Datacenter/ }).check({ force: true });
  await next();
  await admin.getByLabel("Skip, I'll do it later").check();
  await next();
  await admin.getByRole('button', { name: 'Test connectivity' }).click();
  await expect(admin.getByText('Connection succeeded')).toBeVisible();
  await next();
  await admin.getByRole('button', { name: 'Publish' }).click();
  await expect(admin.getByRole('heading', { level: 1, name: /Handbook/ })).toBeVisible();
  await admin.getByRole('button', { name: "I've stored it safely" }).click();

  await go(admin, 'Policies');
  await admin.getByRole('link', { name: 'New policy' }).click();
  await admin.getByLabel('Policy in plain English').fill('Allow Pilot to access Handbook with MFA');
  await admin.getByRole('button', { name: 'Translate' }).click();
  await admin.getByRole('button', { name: 'Use this' }).click();
  await admin.getByRole('button', { name: 'Preview impact' }).click();
  await expect(admin.getByText('gain access', { exact: true })).toBeVisible();
  await admin.getByRole('button', { name: 'Create policy' }).click();
  await expect(admin.getByText(/Pilot/).first()).toBeVisible();

  const pia = await fresh(browser);
  await pia.goto(url);
  await pia.getByLabel('Password', { exact: false }).first().fill('four words make sense');
  await pia.getByLabel('Confirm password').fill('four words make sense');
  await pia.getByRole('button', { name: 'Create account' }).click();
  await pia.waitForURL(/\/portal\/security/);
  // With a password alone the rule refuses, and the portal says why.
  await pia.goto('/portal');
  await expect(pia.getByRole('button', { name: /^Open Handbook/ })).toContainText(/multi-factor/i);
  await pia.goto('/portal/security');
  await pia.getByRole('button', { name: 'Set up authenticator app' }).click();
  const secret = (await pia.getByTestId('totp-secret').innerText()).replace(/\s/g, '');
  await pia.getByLabel('Code from the app').fill(totp(secret));
  await pia.getByRole('button', { name: 'Confirm' }).click();
  await expect(pia.getByText('Authenticator app is set up')).toBeVisible();
  // "sign out and in again": now with the code.
  await pia.context().clearCookies();
  await pia.goto('/login');
  await pia.getByLabel('Work email').fill('pia@demo.dnb.local');
  await pia.getByLabel('Password').fill('four words make sense');
  await pia.getByRole('button', { name: 'Sign in', exact: true }).click();
  await pia.getByLabel('Authentication code').fill(totp(secret, Date.now() + 30_000));
  await pia.getByRole('button', { name: 'Verify', exact: true }).click();
  await pia.waitForURL(/\/portal/);
  await pia.getByRole('button', { name: /^Open Handbook/ }).click();
  await pia.waitForURL(/handbook\.apps\.localhost/);
  await expect(pia.getByText('pia@demo.dnb.local').first()).toBeVisible();
});

test('administrator.md, guests: invited, vouched for by a colleague, in with a passkey, looks only, and is ended', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  await go(admin, 'Guests');
  await admin.getByRole('button', { name: 'Invite a guest' }).first().click();
  const d = admin.getByRole('dialog');
  await d.getByLabel('Name', { exact: false }).first().fill('Gus Guest');
  await d.getByLabel('Company').fill('Partner Ltd');
  await d.getByLabel('Email').fill('gus@partner.test');
  await d.getByLabel('Who vouches for them').selectOption({
    label: await d.getByLabel('Who vouches for them').locator('option', { hasText: 'Alice' }).first().innerText(),
  });
  await d
    .getByRole('group', { name: 'Apps' })
    .getByRole('checkbox', { name: /Team Wiki/ })
    .check();
  await d.getByRole('button', { name: 'Invite', exact: true }).click();
  await expect(admin.getByText('Gus Guest').first()).toBeVisible();

  const alice = await as(browser, 'alice');
  await alice.goto('/portal');
  await expect(alice.getByText('Guests you vouch for')).toBeVisible();
  await alice.getByRole('button', { name: 'Yes, I vouch for them' }).click();
  const url = await link(alice, '/guest#token=');

  const gus = await fresh(browser);
  await virtualPasskey(gus);
  await gus.goto(url);
  await gus.getByRole('button', { name: 'Create a passkey' }).click();
  await gus.waitForURL(/\/portal/);
  await expect(gus.getByRole('button', { name: /^Open / })).toHaveCount(1);
  await gus.getByRole('button', { name: /^Open Team Wiki/ }).click();
  await gus.waitForURL(/wiki\.apps\.localhost/);
  expect(await gus.evaluate(async () => (await fetch('/edit', { method: 'POST', body: 'x' })).status)).toBe(403);

  await admin.reload();
  await admin.getByRole('button', { name: 'End access of Gus Guest' }).click();
  await admin.getByRole('dialog').getByRole('button').last().click();
  await expect(admin.getByText('ended').first()).toBeVisible();
  await gus.reload();
  await expect(gus).toHaveURL(/\/login/); // out of the app, and signed out
});

test('administrator.md, access reviews: the owner removes and gives back; what an administrator removed stays removed', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  await go(admin, 'Access reviews');
  await admin.getByRole('button', { name: 'Start a review' }).click();
  const d = admin.getByRole('dialog');
  await d.getByLabel('Name').fill('First quarter');
  await d.getByLabel('Low').check();
  await d.getByRole('button', { name: 'Start', exact: true }).click();
  await admin.waitForURL(/\/admin\/access-reviews\/arev_/);

  const carol = await as(browser, 'carol');
  await carol.goto('/admin');
  await go(carol, 'Access reviews');
  await carol.getByRole('link', { name: 'First quarter' }).click();
  const remove = async (page: Page) => {
    await page.getByRole('button', { name: 'Remove Erin Contractor from Team Wiki' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Remove access' }).click();
    await expect(page.getByText('Access removed')).toBeVisible();
  };
  await remove(carol);
  await carol.getByRole('tab', { name: 'Answered' }).click();
  await carol.getByRole('button', { name: /Erin Contractor still needs Team Wiki/ }).click();
  await expect(carol.getByText('Confirmed')).toBeVisible();
  await admin.reload();
  await admin.getByRole('tab', { name: 'Answered' }).click();
  await remove(admin);
  await carol.reload();
  await carol.getByRole('tab', { name: 'Answered' }).click();
  await expect(carol.getByText('Erin Contractor').first()).toBeVisible();
  await expect(carol.getByRole('button', { name: /Erin Contractor/ })).toHaveCount(0);

  // "on the person's page": the way back afterwards.
  await admin.getByRole('button', { name: 'End now' }).click();
  await admin.getByRole('dialog').getByRole('button', { name: 'End, keep it' }).click();
  await expect(admin.getByText('Review ended')).toBeVisible();
  const [csv] = await Promise.all([
    admin.waitForEvent('download'),
    admin.getByRole('link', { name: 'Export CSV' }).click(),
  ]);
  expect(csv.suggestedFilename()).toMatch(/^access-review-.*\.csv$/);
  await go(admin, 'Users');
  await admin.getByRole('link', { name: /Erin/ }).click();
  await expect(admin.getByText('Removed in access reviews')).toBeVisible();
  await admin
    .getByRole('button', { name: /Give .*back/ })
    .first()
    .click();
  await expect(admin.getByText('Removed in access reviews')).toHaveCount(0);
});

test('roles.md: with a second administrator, a deleted policy waits until the other one approves', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  await go(admin, 'Users');
  await admin.getByRole('link', { name: /Alice/ }).click();
  await admin.getByRole('checkbox', { name: /Super admin/ }).check();
  await admin.getByRole('button', { name: 'Save roles' }).click();
  await expect(admin.getByText('Roles updated')).toBeVisible();
  const change = async () => {
    await go(admin, 'Settings');
    await admin.getByRole('switch', { name: /A second administrator approves risky changes/ }).click();
    await admin.getByRole('button', { name: /^Review & save/ }).click();
    await admin
      .getByRole('dialog')
      .getByRole('button', { name: /^Apply/ })
      .click();
  };
  await change();
  await expect(admin.getByText('Settings saved')).toBeVisible();

  const approve = async (page: Page, what: RegExp) => {
    await page.goto('/admin');
    await go(page, 'Approvals');
    await page.getByRole('listitem').filter({ hasText: what }).getByRole('button', { name: 'Approve' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByText('Approved: the change was made')).toBeVisible();
  };
  await go(admin, 'Policies');
  await admin
    .getByRole('link', { name: /Pilot: security keys|Pilot → |Pilot.*Handbook/ })
    .first()
    .click();
  await admin.waitForURL(/\/policies\/pol_/);
  await expect(admin.getByRole('heading', { level: 1 })).not.toHaveText('Policies');
  const name = await admin.getByRole('heading', { level: 1 }).innerText();
  await admin.getByRole('button', { name: 'Delete' }).click();
  await admin
    .getByRole('dialog')
    .getByRole('textbox')
    .fill(await admin.getByRole('dialog').locator('label .font-mono').innerText());
  await admin
    .getByRole('dialog')
    .getByRole('button', { name: /Delete/ })
    .last()
    .click();
  await expect(admin.getByText(/Not changed yet/).first()).toBeVisible();
  const alice = await as(browser, 'alice');
  await approve(alice, /polic/i);
  await admin.goto('/admin');
  await go(admin, 'Policies');
  await expect(admin.getByRole('link', { name })).toHaveCount(0);

  // Switching it off needs the other one, too.
  await change();
  await expect(admin.getByText(/Not changed yet/).first()).toBeVisible();
  await approve(alice, /setting|protection|second/i);
  await admin.reload();
  await expect(admin.getByRole('switch', { name: /A second administrator approves risky changes/ })).not.toBeChecked();
  await go(admin, 'Users');
  await admin.getByRole('link', { name: /Alice/ }).click();
  await admin.getByRole('checkbox', { name: /Super admin/ }).uncheck();
  await admin.getByRole('button', { name: 'Save roles' }).click();
  await expect(admin.getByText('Roles updated')).toBeVisible();
});
