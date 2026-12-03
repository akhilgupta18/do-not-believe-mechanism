/**
 * Device agent end to end against the real API: portal enrollment code → agent enroll (local key,
 * CSR) → browser binding → check-ins → certificate renewal with a new key → revocation stops it.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { AGENT_VERSION, DeviceAgent, AgentError, defaultStateDir } from './agent.ts';
import type { Facts } from './collectors.ts';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';

let h: Harness; let url = '';
const healthy: Facts = { osType: 'macos', osVersion: '14.5', diskEncrypted: true, edrRunning: true, firewallEnabled: true, serialNumber: 'C02TEST', hostname: 'alice-mbp', evidence: { disk: 'FileVault is On.' } };
let facts = { ...healthy };
const quiet = () => undefined;
beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
});
afterAll(async () => { await h?.close(); });

describe('device agent', () => {
  let alice: Client; let enrollmentId = ''; let code = ''; let agent: DeviceAgent; let deviceId = ''; let claimUrl = '';

  it('the portal issues a single-use enrollment code with the exact command to run', async () => {
    alice = new Client(h.app); await alice.login('alice');
    const r = await alice.post('/api/portal/devices/enrollments');
    expect(r.status).toBe(201);
    ({ id: enrollmentId, code } = r.body);
    expect(r.body.command).toMatch(/^dnb-agent enroll --url http:\/\/localhost:8080 --code dnbe_/);
    expect((await alice.get(`/api/portal/devices/enrollments/${enrollmentId}`)).body.status).toBe('pending');
  });

  it('enrolls with a key generated on the device; the certificate is bound to it; state is private', async () => {
    agent = new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnba-')), log: quiet, collect: async () => facts });
    const r = await agent.enroll(url, code, 'Alice MacBook');
    deviceId = r.deviceId; claimUrl = r.claimUrl!;
    // Healthy facts, but "managed" is an admin/MDM attestation the agent can never make itself.
    expect(r.posture).toMatchObject({ status: 'blocked', failed: ['managed'] });
    const admin = new Client(h.app); await admin.login('admin');
    expect((await admin.patch(`/api/devices/${r.deviceId}`, { managed: true })).status).toBe(200);
    expect(statSync(agent.statePath).mode & 0o777).toBe(0o600);
    const cert = new X509Certificate(agent.state!.certPem!);
    expect(cert.checkPrivateKey((await import('node:crypto')).createPrivateKey(agent.state!.keyPem))).toBe(true);
    const row = await h.db.one<{ user_id: string; managed: boolean; agent_version: string; serial_number: string; cert_fingerprint: string | null }>(`SELECT user_id, managed, agent_version, serial_number, cert_fingerprint FROM devices WHERE id = $1`, [deviceId]);
    expect(row).toMatchObject({ user_id: 'usr_alice', managed: true, agent_version: AGENT_VERSION, serial_number: 'C02TEST' }); // managed only after the admin attestation above
    expect(row!.cert_fingerprint).toBeTruthy();
    // The code is single-use.
    await expect(new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnba-')), log: quiet, collect: async () => facts }).enroll(url, code)).rejects.toMatchObject({ status: 401 });
  });

  it('only the claim link opened on the enrolled machine binds a browser (not the browser that asked for the code)', async () => {
    const s = await alice.get(`/api/portal/devices/enrollments/${enrollmentId}`);
    expect(s.body).toMatchObject({ status: 'completed', claimed: false, device: { id: deviceId, name: 'Alice MacBook' } });
    expect([...alice.cookies.keys()].some((k) => k.endsWith('dnb_device'))).toBe(false); // polling binds nothing
    expect(claimUrl).toMatch(/\/portal\/device\/claim#dnbcl_/);
    const token = claimUrl.split('#')[1]!;
    // Another user cannot use Alice's link; the link works once, for Alice only.
    const bob = new Client(h.app); await bob.login('bob', { mfa: false });
    expect((await bob.post('/api/portal/devices/claim', { token })).status).toBe(404);
    const browserOnDevice = new Client(h.app); await browserOnDevice.login('alice');
    expect((await browserOnDevice.post('/api/portal/devices/claim', { token })).status).toBe(200);
    expect((await browserOnDevice.post('/api/portal/devices/claim', { token })).status).toBe(404);
    const cookie = [...browserOnDevice.cookies.entries()].find(([k]) => k.endsWith('dnb_device'))?.[1];
    expect(cookie).toBeTruthy();
    expect(cookie).not.toBe(agent.state!.token);
    expect((await browserOnDevice.get('/api/portal/me')).body.device).toMatchObject({ id: deviceId, posture: 'healthy' });
    // `dnb-agent claim` issues a fresh single-use link for another browser on the same machine.
    const again = await agent.claimLink();
    expect(again).not.toBe(claimUrl);
    expect((await alice.post('/api/portal/devices/claim', { token: again.split('#')[1] })).status).toBe(200);
  });

  it('check-ins update posture from real facts; certificate renewal rotates the key', async () => {
    facts = { ...healthy, diskEncrypted: false };
    expect((await agent.checkin()).status).toBe('blocked');
    facts = { ...healthy };
    expect((await agent.checkin()).status).toBe('healthy');
    const oldKey = agent.state!.keyPem; const oldCert = agent.state!.certPem;
    expect(await agent.renewIfDue()).toBe(false); // fresh certificate: not due
    const later = new Date(agent.state!.certNotAfter!).getTime() - 24 * 3600_000; // one day before expiry
    expect(await agent.renewIfDue(later)).toBe(true);
    expect(agent.state!.keyPem).not.toBe(oldKey);
    expect(agent.state!.certPem).not.toBe(oldCert);
  });

  it('expired codes are refused; revocation stops the running agent', async () => {
    const r = await alice.post('/api/portal/devices/enrollments');
    await h.db.query(`UPDATE device_enrollments SET expires_at = now() - interval '1 second' WHERE id = $1`, [r.body.id]);
    await expect(new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnba-')), log: quiet, collect: async () => facts }).enroll(url, r.body.code)).rejects.toBeInstanceOf(AgentError);
    expect((await alice.get(`/api/portal/devices/enrollments/${r.body.id}`)).body.status).toBe('expired');

    const admin = new Client(h.app); await admin.login('admin');
    expect((await admin.post(`/api/devices/${deviceId}/revoke-certificate`)).status).toBe(200);
    const logs: string[] = [];
    const again = new DeviceAgent({ stateDir: agent.stateDir, log: (_l, m) => logs.push(m), collect: async () => facts });
    await again.run(60_000);
    expect(again.running).toBe(false);
    expect(logs.join(' ')).toMatch(/revoked/);
  });

  it('refuses plain http to non-local control planes', async () => {
    await expect(new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnba-')), log: quiet, collect: async () => facts }).enroll('http://cp.example.com', 'dnbe_x')).rejects.toThrow(/https/);
  });

  it('enrolls THIS machine with its real collected facts (no stubs)', async () => {
    if (process.platform !== 'linux' && process.platform !== 'darwin' && process.platform !== 'win32') return;
    const r = await alice.post('/api/portal/devices/enrollments');
    const real = new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnba-')), log: quiet });
    const e = await real.enroll(url, r.body.code);
    const row = await h.db.one<{ os_type: string; os_version: string; hostname: string }>(`SELECT os_type, os_version, hostname FROM devices WHERE id = $1`, [e.deviceId]);
    expect(row!.os_type).toBe(e.facts.osType);
    expect(row!.hostname).toBe((await import('node:os')).hostname());
    expect(e.facts.evidence.disk).toBeTruthy();
    expect((await real.checkin()).status).toMatch(/healthy|warning|blocked/);
  });
});

it('enrolling with sudo stores the device where the service looks for it', async () => {
  const { readFileSync } = await import('node:fs'); const packaged = (f: string) => readFileSync(`apps/agent/packaging/${f}`, 'utf8');
  expect(packaged('dnb-agent.service')).toContain(`DNB_AGENT_STATE_DIR=${defaultStateDir('linux', true)}\n`);
  expect(packaged('com.donotbelieve.agent.plist')).toContain(`<string>${defaultStateDir('darwin', true)}</string>`);
  expect(defaultStateDir('linux', false)).toMatch(/dnb-agent$/); expect(defaultStateDir('linux', false)).not.toBe(defaultStateDir('linux', true));
});
