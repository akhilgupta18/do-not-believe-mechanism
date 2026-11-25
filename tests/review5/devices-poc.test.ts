/** Review 5 — devices: PoCs for NEW findings (each passing test demonstrates the problem). */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHmac, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { DeviceAgent, defaultStateDir } from '../../apps/agent/src/agent.ts';
import { evaluatePosture, DEFAULT_POSTURE_PROFILE } from '@dnb/policy';
import { rowToFacts } from '../../apps/api/src/services/posture.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const HDR = 'x-client-cert';
const healthy = { osType: 'macos' as const, osVersion: '15.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true, hostname: 'mbp', evidence: {} };
const facts = { osType: 'macos', osVersion: '15.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true };
async function csr() {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
  return (await x509.Pkcs10CertificateRequestGenerator.create({ name: 'CN=x', keys, signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' } })).toString('pem');
}

describe('mTLS harness', () => {
  let h: Harness; let url = '';
  beforeAll(async () => {
    h = await createHarness({ clientCertHeader: HDR });
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  });
  afterAll(async () => { await h?.close(); });

  it('DV5-1: two consecutive lost renewal responses still lock the device out (prev is overwritten by a never-delivered cert)', async () => {
    const alice = new Client(h.app); await alice.login('alice');
    const code = (await alice.post('/api/portal/devices/enrollments')).body.code;
    const agent = new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'dnb5-')), log: () => undefined, collect: async () => healthy });
    await agent.enroll(url, code, 'dv5-1');
    const call = (payload: object) => h.app.inject({ method: 'POST', url: '/api/device-agent/certificate', payload, headers: { authorization: `Bearer ${agent.state!.token}`, [HDR]: encodeURIComponent(agent.state!.certPem!) } });
    expect((await call({ csr: await csr() })).statusCode).toBe(200); // lost #1 (prev = original)
    expect((await call({ csr: await csr() })).statusCode).toBe(200); // retry with original via grace, lost #2 (prev = cert #1)
    expect((await call({ csr: await csr() })).statusCode).toBe(401); // original now matches neither → locked out
  });
});

describe('plain harness', () => {
  let h: Harness;
  beforeAll(async () => { h = await createHarness(); });
  afterAll(async () => { await h?.close(); });

  it('DV5-2: stored posture is never refreshed when a device goes stale: portal and inventory say "healthy" while access is denied', async () => {
    const alice = new Client(h.app); await alice.login('alice');
    expect((await alice.post('/api/portal/devices/dev_alice_mbp/use-demo')).status).toBe(200);
    await h.db.query(`UPDATE devices SET last_checkin_at = now() - interval '2 days' WHERE id = 'dev_alice_mbp'`);
    const me = (await alice.get('/api/portal/me')).body;
    expect(me.device.posture).toBe('healthy');
    expect(me.requiredActions.map((a: { kind: string }) => a.kind)).not.toContain('fix_posture');
    const admin = new Client(h.app); await admin.login('admin');
    const blocked = (await admin.get('/api/devices?posture=blocked')).body.items.map((d: { id: string }) => d.id);
    expect(blocked).not.toContain('dev_alice_mbp');
    // What access decisions use (services/context.ts livePosture): blocked by checkin_fresh.
    const row = await h.db.one<any>(`SELECT * FROM devices WHERE id = 'dev_alice_mbp'`);
    const live = evaluatePosture(rowToFacts(row), DEFAULT_POSTURE_PROFILE);
    expect(live).toMatchObject({ status: 'blocked', failed: ['checkin_fresh'] });
  });

  it('DV5-3: a vendor "off" verdict can never be cleared once its integration is deleted (device stuck blocked)', async () => {
    const alice = new Client(h.app); await alice.login('alice');
    const code = (await alice.post('/api/portal/devices/enrollments')).body.code;
    const enr = await h.app.inject({ method: 'POST', url: '/api/device-agent/enroll', payload: { ...facts, code, name: 'dv5-3' } });
    const { deviceId, agentToken } = enr.json();
    const admin = new Client(h.app); await admin.login('admin');
    const integ = (await admin.post('/api/integrations', { name: 'Old EDR', kind: 'edr' })).body;
    const body = JSON.stringify({ events: [{ type: 'edr.status', device: { id: deviceId }, edrRunning: false }] });
    const ts = String(Math.floor(Date.now() / 1000));
    await h.app.inject({ method: 'POST', url: `/hooks/v1/signals/${integ.id}`, payload: body, headers: { 'content-type': 'application/json', 'x-dnb-timestamp': ts, 'x-dnb-signature': 'v1=' + createHmac('sha256', integ.secret).update(`${ts}.${body}`).digest('hex') } });
    expect((await admin.del(`/api/integrations/${integ.id}`)).status).toBe(200); // vendor switched
    await admin.post(`/api/devices/${deviceId}/recheck`);
    const c = await h.app.inject({ method: 'POST', url: '/api/device-agent/checkin', payload: facts, headers: { authorization: `Bearer ${agentToken}` } });
    expect(c.json().failed).toContain('edr');
    expect((await h.db.one<{ vendor_edr_running: boolean }>(`SELECT vendor_edr_running FROM devices WHERE id = $1`, [deviceId]))!.vendor_edr_running).toBe(false);
  });
});

describe('agent / packaging', () => {
  it('DV5-4: the claim link is refused when the console (WEB_ORIGIN) and API (PUBLIC_URL) hosts differ', async () => {
    const argv = process.argv; const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    process.argv = [argv[0]!, 'dnb-agent', 'status', '--state-dir', mkdtempSync(join(tmpdir(), 'dnbcli-'))];
    let safeClaimUrl: (a: string, b: string) => string | null;
    try { ({ safeClaimUrl } = await import('../../apps/agent/src/cli.ts')); } finally { process.argv = argv; log.mockRestore(); }
    // enrollment command: --url ${PUBLIC_URL}; claim link: ${WEB_ORIGIN}/portal/device/claim#…
    expect(safeClaimUrl(`https://console.example.com/portal/device/claim#dnbcl_${'A'.repeat(43)}`, 'https://api.example.com')).toBeNull();
  });

  it('DV5-5: following the systemd unit instructions, `sudo dnb-agent enroll` writes state where the service never looks', () => {
    const unit = readFileSync(join(__dirname, '../../apps/agent/packaging/dnb-agent.service'), 'utf8');
    expect(unit).toMatch(/#\s+sudo dnb-agent enroll --url/);                 // no DNB_AGENT_STATE_DIR in the instruction
    expect(unit).toMatch(/Environment=DNB_AGENT_STATE_DIR=\/var\/lib\/dnb-agent/);
    const env = { ...process.env }; delete process.env.DNB_AGENT_STATE_DIR; delete process.env.XDG_CONFIG_HOME;
    try { expect(defaultStateDir()).not.toBe('/var/lib/dnb-agent'); } finally { process.env = env; }
  });
});
