/** A change on a computer reaches the decisions in seconds, without waiting for the next check-in. */
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { Client, codeForAgent, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
let agent: DeviceAgent;
let firewall = true;
let slow = 0;
let broken = false;
let looks = 0;
const logs: string[] = [];
let carol: Client;
beforeEach(async () => {
  firewall = true;
  slow = 0;
  broken = false;
  looks = 0;
  logs.length = 0;
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  const url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  const collect = async () => {
    looks++;
    if (broken) throw new Error('no such command');
    const off = slow > 0;
    if (off) slow--;
    return {
      osType: 'macos' as const,
      osVersion: '26.1',
      diskEncrypted: true,
      edrRunning: true,
      firewallEnabled: firewall && !off,
      hostname: 'box',
      evidence: {},
    };
  };
  agent = new DeviceAgent({
    stateDir: tempDir('dnb-chg-'),
    collect,
    log: (_l, m) => {
      logs.push(m);
    },
  });
  carol = new Client(h.app);
  await carol.login('carol');
  await agent.enroll(url, await codeForAgent(agent, url, carol), 'box');
  await h.db.query(`UPDATE devices SET managed = true WHERE id = $1`, [agent.state!.deviceId]);
  const ada = new Client(h.app);
  await ada.login('admin');
  expect((await ada.patch('/api/settings', { posture: { requireFirewall: true } })).status).toBe(200);
});
afterEach(async () => {
  agent.stop();
  await h.close();
});
const status = async () =>
  (await h.db.one<{ s: string }>(`SELECT posture_status AS s FROM devices WHERE id = $1`, [agent.state!.deviceId]))!.s;
const checkins = () => logs.filter((m) => m === 'checked in').length;

it('the firewall is switched off, and on again: the control plane knows each within seconds', async () => {
  await agent.run(600_000, 100, 20);
  expect(await status()).toBe('healthy');
  const n = checkins();
  await new Promise((r) => {
    setTimeout(r, 500);
  });
  expect(checkins(), 'nothing changed, nothing sent').toBe(n);
  expect(looks).toBeGreaterThan(2);
  firewall = false;
  await expect.poll(status, { timeout: 5000 }).toBe('warning');
  firewall = true;
  await expect.poll(status, { timeout: 5000 }).toBe('healthy');
  // The control plane knows it a moment before the agent has its answer and notes the check-in. Two, and no third one after that.
  await expect.poll(checkins, { timeout: 5000 }).toBe(n + 2);
  await new Promise((r) => {
    setTimeout(r, 300);
  });
  expect(checkins()).toBe(n + 2);
});
it("one look that went wrong is no change; a look that fails is said, and doesn't end the service", async () => {
  await agent.run(600_000, 100, 20);
  const n = checkins();
  slow = 1;
  await new Promise((r) => {
    setTimeout(r, 400);
  });
  expect(checkins()).toBe(n);
  expect(await status()).toBe('healthy');
  broken = true;
  await expect.poll(() => logs).toContain('could not look for changes');
  broken = false;
  firewall = false;
  await expect.poll(status, { timeout: 5000 }).toBe('warning');
  expect(agent.running).toBe(true);
});
it('after a stop, and with --look 0, nothing looks any more', async () => {
  await agent.run(600_000, 50, 10);
  agent.stop();
  await new Promise((r) => {
    setTimeout(r, 100);
  });
  const n = looks;
  await new Promise((r) => {
    setTimeout(r, 300);
  });
  expect(looks).toBe(n);
  await agent.run(600_000, 0);
  const m = looks;
  await new Promise((r) => {
    setTimeout(r, 300);
  });
  expect(looks).toBe(m);
});
