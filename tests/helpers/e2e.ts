import { expect, type Page } from '@playwright/test';

/** What the browser tests share: signing in as a person of the demo data. */
export const PASSWORD = 'demo-only-Passw0rd!';

export async function login(page: Page, user: string) {
  await page.goto('/login');
  await page.getByLabel('Work email').fill(`${user}@demo.dnb.local`);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const mfa = page.getByLabel('Authentication code');
  // Users without MFA go straight in; others get the TOTP step.
  await Promise.race([
    mfa.waitFor({ timeout: 8000 }).catch(() => undefined),
    page.waitForURL(/\/(admin|portal)/, { timeout: 8000 }).catch(() => undefined),
  ]);
  if (await mfa.isVisible()) {
    // Each code works once: after several sign-ins in half a minute the next one has to be waited for.
    await expect(async () => {
      await page.getByRole('button', { name: 'Fetch demo code' }).click();
      await expect(mfa).toHaveValue(/^\d{6}$/, { timeout: 3000 });
    }).toPass({ timeout: 40_000 });
    await page.getByRole('button', { name: 'Verify', exact: true }).click();
  }
  await page.waitForURL(/\/(admin|portal)/);
}
