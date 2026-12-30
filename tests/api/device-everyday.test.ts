/** Everyday life of a registered computer: renewals, updates and a second browser. */
import { newCsr, signed } from '../helpers/deviceKey.ts';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { tempDir } from '../helpers/tmp.ts';
import { afterAll, beforeAll, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { createHmac } from 'node:crypto';
import { Client, codeForAgent, createHarness, type Harness } from '../helpers/harness.ts';
x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
let h: Harness;
let admin: Client;
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: 'x-client-cert' });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
});
const facts = { osType: 'macos', osVersion: '26.1', diskEncrypted: true, edrRunning: true };
const reg = async (user: string) => {
  const c = new Client(h.app);
  await c.login(user);
  const r = await c.post('/api/portal/devices', { name: 'L', ...facts, managed: true });
  return { c, id: r.body.id as string, token: r.body.agentToken as string };
};
const call = (t: string, url: string, payload: object, cert?: string) =>
  h.app.inject({
    method: 'POST',
    url,
    payload,
    headers: cert
      ? { ...signed({ token: t, certPem: cert, path: url, payload }), 'x-client-cert': encodeURIComponent(cert) }
      : { authorization: `Bearer ${t}` },
  });

it('a routine renewal keeps a healthy computer healthy', async () => {
  await admin.patch('/api/settings', { posture: { requireDeviceCertificate: true } });
  const d = await reg('carol');
  const c1 = (await call(d.token, '/api/device-agent/certificate', { csr: await newCsr() })).json().certificate;
  expect((await call(d.token, '/api/device-agent/checkin', facts, c1)).json().status).toBe('healthy');
  const changes = async () =>
    (await h.db.query(`SELECT 1 FROM audit_events WHERE device_id = $1 AND action = 'device.posture_changed'`, [d.id]))
      .length;
  const before = await changes();
  const r = (await call(d.token, '/api/device-agent/certificate', { csr: await newCsr() }, c1)).json();
  expect(r.posture.status).toBe('healthy');
  expect((await call(d.token, '/api/device-agent/checkin', facts, r.certificate)).json().status).toBe('healthy');
  expect(await changes()).toBe(before);
  await admin.patch('/api/settings', { posture: { requireDeviceCertificate: false } });
});

it('updated computer is healthy again though the MDM has not reported since', async () => {
  const c = new Client(h.app);
  await c.login('carol');
  const d = (await c.post('/api/portal/devices', { name: 'L', ...facts, managed: true })).body;
  const i = (await admin.post('/api/integrations', { name: 'Intune', kind: 'mdm' })).body;
  const raw = JSON.stringify({
    events: [{ type: 'device.compliance', device: { id: d.id }, managed: true, compliant: true, osVersion: '13.5' }],
  });
  const ts = String(Math.floor(Date.now() / 1000));
  const s = await h.app.inject({
    method: 'POST',
    url: `/hooks/v1/signals/${i.id}`,
    payload: raw,
    headers: {
      'content-type': 'application/json',
      'x-dnb-timestamp': ts,
      'x-dnb-signature': 'v1=' + createHmac('sha256', i.secret).update(`${ts}.${raw}`).digest('hex'),
    },
  });
  expect(s.json().accepted).toBe(1);
  const r = (
    await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/checkin',
      payload: { ...facts, osVersion: '26.2' },
      headers: { authorization: `Bearer ${d.agentToken}` },
    })
  ).json();
  expect({ status: r.status, failed: r.failed }).toEqual({ status: 'healthy', failed: [] });
});

it('linking Firefox keeps Chrome linked', async () => {
  const plain = await createHarness();
  await plain.app.listen({ port: 0, host: '127.0.0.1' });
  try {
    const url = `http://127.0.0.1:${(plain.app.server.address() as { port: number }).port}`;
    const collect = async () => ({
      osType: 'macos' as const,
      osVersion: '26.1',
      diskEncrypted: true,
      edrRunning: true,
      firewallEnabled: true,
      hostname: 'x',
      evidence: {},
    });
    const chrome = new Client(plain.app);
    await chrome.login('alice');
    const firefox = new Client(plain.app);
    await firefox.login('alice');
    const a = new DeviceAgent({ stateDir: tempDir('r4-'), log: () => undefined, collect });
    const e = await a.enroll(url, await codeForAgent(a, url, chrome), 'Laptop');
    expect((await chrome.post('/api/portal/devices/claim', { token: e.claimUrl!.split('#')[1] })).status).toBe(200);
    expect((await chrome.get('/api/portal/me')).body.device?.id).toBe(e.deviceId);
    expect(
      (await firefox.post('/api/portal/devices/claim', { token: (await a.claimLink()).claimUrl.split('#')[1] })).status,
    ).toBe(200);
    expect((await firefox.get('/api/portal/me')).body.device?.id).toBe(e.deviceId);
    expect((await chrome.get('/api/portal/me')).body.device?.id, 'chrome after firefox').toBe(e.deviceId);
  } finally {
    await plain.close();
  }
});
