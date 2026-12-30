/** The only connector of a network stopped, but doesn't count as offline yet: people must not wait 20 seconds for every page. */
import { afterAll, beforeAll, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
let fc: FakeConnector;
let alice: Client;
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  alice = new Client(h.app);
  await alice.login('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
});
afterAll(async () => {
  fc.stop();
  await h?.close();
});
const page = async () => {
  const at = Date.now();
  const r = await alice.appReq('grafana', 'GET', '/');
  return { status: r.status, text: r.text, ms: Date.now() - at };
};

it('says so after a moment, at once for the next pages, and works again as soon as the connector is back', async () => {
  expect((await alice.openApp('app_grafana')).page?.status).toBe(200);
  fc.stop();
  await new Promise((r) => {
    setTimeout(r, 1300);
  }); // its last question for work ends
  const first = await page();
  expect(first.status).toBe(503);
  expect(first.text).toContain('No connector of its network is connected');
  expect(first.ms).toBeLessThan(5000);
  const next = await page();
  expect(next.status).toBe(503);
  expect(next.ms).toBeLessThan(1500);
  fc.start();
  await expect.poll(async () => (await page()).status, { timeout: 8000 }).toBe(200);
}, 30_000);
