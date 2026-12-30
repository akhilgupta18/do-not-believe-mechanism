/**
 * The pictures in docs/images, taken from the real console with demo data: make docs-screenshots
 * Run it when a page shown in the docs changes. Needs Playwright's browser (make e2e-setup) and a font with emoji.
 */
import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { chromium, type Page } from '@playwright/test';
import { createHarness, DEMO_DOMAIN, DEMO_PASSWORD, FakeConnector } from '../../tests/helpers/harness.ts';
import { CONSOLE } from '../demo/lib.ts';

const out = resolve('docs/images');
mkdirSync(out, { recursive: true });
const h = await createHarness({ publicUrl: CONSOLE, webOrigin: CONSOLE, webDist: resolve('apps/web/dist') });
await h.app.listen({ port: 8080, host: '127.0.0.1' });
const connector = new FakeConnector(h.app);
await connector.register(h.enrollmentToken);
await connector.heartbeat();
connector.start();
await h.db.query(`UPDATE connectors SET name = 'hq-connector-1' WHERE name = 'test-connector'`);
const browser = await chromium.launch();

async function as(user: string, height: number): Promise<Page> {
  const p = await (await browser.newContext({ viewport: { width: 1200, height }, colorScheme: 'light' })).newPage();
  await p.goto(`${CONSOLE}/login`);
  await p.getByLabel('Work email').fill(`${user}@${DEMO_DOMAIN}`);
  await p.getByLabel('Password').fill(DEMO_PASSWORD);
  await p.getByRole('button', { name: 'Sign in', exact: true }).click();
  await p.getByLabel('Authentication code').or(p.getByRole('navigation').first()).first().waitFor();
  if (await p.getByLabel('Authentication code').isVisible()) {
    await p.getByRole('button', { name: 'Fetch demo code' }).click();
    await p.getByRole('button', { name: 'Verify', exact: true }).click();
  }
  await p.waitForURL(/\/(admin|portal)/);
  return p;
}
const shot = async (p: Page, name: string) => {
  await p.waitForLoadState('networkidle');
  await p.screenshot({ path: join(out, `${name}.png`) });
  console.log(`docs/images/${name}.png`);
};
const demoDevice = async (p: Page) => {
  await p.goto(`${CONSOLE}/portal/device`);
  await p.getByRole('button', { name: 'Use this demo device' }).first().click();
  await p.getByText('Device not registered').waitFor({ state: 'detached' });
};

const alice = await as('alice', 760);
await demoDevice(alice);
await alice.goto(`${CONSOLE}/portal`);
await alice.getByRole('button', { name: /^Open GitLab/ }).waitFor();
await shot(alice, 'portal');
const bob = await as('bob', 820);
await demoDevice(bob);
await bob.goto(`${CONSOLE}/portal`);
await bob.getByRole('button', { name: /^Open Payroll/ }).click();
await bob
  .getByText(/security key or passkey/i)
  .first()
  .waitFor();
await shot(bob, 'access-denied');
const admin = await as('admin', 860);
await admin.goto(`${CONSOLE}/admin`);
await admin
  .getByText(/active sessions/i)
  .first()
  .waitFor();
await shot(admin, 'overview');
await admin.goto(`${CONSOLE}/admin/policies/new`);
await admin
  .getByLabel('Policy in plain English')
  .fill('Allow Finance to access Grafana from registered devices with MFA');
await admin.getByRole('button', { name: 'Translate' }).click();
await admin.getByLabel('Understood').getByText('Finance').first().waitFor();
await shot(admin, 'policy-in-plain-english');
await admin.goto(`${CONSOLE}/admin/audit`);
await admin.getByRole('button', { name: 'Verify integrity' }).waitFor();
await shot(admin, 'audit-log');
await admin.goto(`${CONSOLE}/admin/onboarding`);
await admin.getByRole('heading', { level: 1 }).waitFor();
await shot(admin, 'onboarding');
await admin.goto(`${CONSOLE}/admin/security`);
await admin.getByText('Go there').first().waitFor();
await shot(admin, 'security-score');

// Just-in-time access: Bob asks for Grafana for a while; its owner or a security admin decides.
await h.db.query(`UPDATE applications SET requests_enabled = true, request_max_minutes = 480 WHERE id = 'app_grafana'`);
await bob.goto(`${CONSOLE}/portal`);
await bob.getByRole('switch', { name: /Show apps I can't access/ }).click();
await bob.getByRole('button', { name: /^Request access to Grafana/ }).click();
await bob.getByLabel('Why do you need it?').fill('Incident #4711: checking the payment dashboards');
await shot(bob, 'request-access');
await bob.getByRole('button', { name: 'Send request' }).click();
await bob.getByRole('dialog').waitFor({ state: 'detached' });
await admin.goto(`${CONSOLE}/admin/access-requests`);
await admin.getByText('Incident #4711').first().waitFor();
await shot(admin, 'access-requests');

// An AI agent's tools on an MCP server.
await h.db.query(`UPDATE applications SET mcp = true WHERE id = 'app_grafana'`);
await h.db.query(
  `INSERT INTO agents (id, tenant_id, name, description) VALUES ('agt_docs', (SELECT tenant_id FROM applications WHERE id = 'app_grafana'), 'Orders assistant', 'Answers questions about orders')`,
);
await admin.setViewportSize({ width: 1200, height: 1000 });
await admin.goto(`${CONSOLE}/admin/agents/agt_docs`);
await admin.getByRole('button', { name: 'Give access' }).click();
const rule = admin.getByRole('dialog');
await rule.getByRole('checkbox', { name: /^Grafana/ }).check();
await rule.getByPlaceholder('query', { exact: true }).fill('query_orders');
await rule.getByRole('button', { name: 'Rule for an argument' }).click();
await rule.getByPlaceholder('repo', { exact: true }).fill('sql');
await rule.locator('select').last().selectOption('readOnlySql');
await shot(admin, 'mcp-tool-rules');

await browser.close();
connector.stop();
await h.close();
process.exit(0);
