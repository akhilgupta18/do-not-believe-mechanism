/**
 * Browser ↔ device proof (threat model R15): with "require browser certificate", app-origin requests
 * must present (via mutual TLS at the ingress, forwarded in DNB_CLIENT_CERT_HEADER) the certificate of
 * the device bound to the session.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const HDR = 'x-client-cert';
const healthy = { osType: 'macos' as const, osVersion: '15.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true, hostname: 'mbp', evidence: {} };
let h: Harness; let fc: FakeConnector; let url = '';
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: HDR });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  fc = new FakeConnector(h.app); await fc.register(h.enrollmentToken); await fc.heartbeat(); fc.start();
});
afterAll(async () => { fc?.stop(); await h?.close(); });

/** Enroll a device for alice with the real agent; returns the agent (cert + key) and a claim token. */
async function enroll(alice: Client, name: string) {
  const code = (await alice.post('/api/portal/devices/enrollments')).body.code;
  const agent = new DeviceAgent({ stateDir: mkdtempSync(join(tmpdir(), 'zbc-')), log: () => undefined, collect: async () => healthy });
  const r = await agent.enroll(url, code, name);
  return { agent, deviceId: r.deviceId, claim: r.claimUrl!.split('#')[1]! };
}
const pem = (a: DeviceAgent) => encodeURIComponent(a.state!.certPem!);
const appGet = (c: Client, cert?: string) => c.req('GET', '/dashboards', undefined, { host: 'grafana.apps.localhost:8080', 'x-csrf-token': '', ...(cert ? { [HDR]: cert } : {}) });

describe('require browser certificate', () => {
  let alice: Client; let dev1: Awaited<ReturnType<typeof enroll>>; let dev2: Awaited<ReturnType<typeof enroll>>;

  it('cannot be enabled without ingress mTLS (would lock everyone out)', async () => {
    const plain = await createHarness();
    try {
      const admin = new Client(plain.app); await admin.login('admin');
      const s = (await admin.get('/api/settings')).body;
      expect(s.mtlsConfigured).toBe(false);
      const r = await admin.patch('/api/settings', { posture: { ...s.settings.posture, requireBrowserCertificate: true } });
      expect(r.status).toBe(400);
    } finally { await plain.close(); }
  });

  it('setup: two enrolled devices for alice; the browser is bound to device 1; policy requires the certificate', async () => {
    alice = new Client(h.app); await alice.login('alice');
    dev1 = await enroll(alice, 'Alice laptop'); dev2 = await enroll(alice, 'Alice desktop');
    expect((await alice.post('/api/portal/devices/claim', { token: dev1.claim })).status).toBe(200);
    const admin = new Client(h.app); await admin.login('admin');
    for (const d of [dev1, dev2]) expect((await admin.patch(`/api/devices/${d.deviceId}`, { managed: true })).status).toBe(200);
    const s = (await admin.get('/api/settings')).body;
    expect(s.mtlsConfigured).toBe(true);
    expect((await admin.patch('/api/settings', { posture: { ...s.settings.posture, requireBrowserCertificate: true } })).status).toBe(200);
    const launched = await alice.openApp('app_grafana'); // the launch hop itself carries no certificate → refused
    expect(launched.page?.status).toBe(403);
  });

  it('the bound device\'s certificate is accepted; none, another device\'s, or a forged one is refused', async () => {
    expect((await appGet(alice, pem(dev1.agent))).status).toBe(200);
    expect((await appGet(alice)).status).toBe(403);                                    // copied cookie, no key
    expect((await appGet(alice, pem(dev2.agent))).status).toBe(403);                   // genuine cert, wrong device
    const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const real = new x509.X509Certificate(dev1.agent.state!.certPem!);
    const forged = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: '01', name: real.subject, keys, signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' }, notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + 86_400_000) });
    expect((await appGet(alice, encodeURIComponent(forged.toString('pem')))).status).toBe(403); // look-alike, not issued by the CA
    expect((await appGet(alice, 'garbage')).status).toBe(403);
    const refused = await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM audit_events WHERE action = 'access.browser_certificate_refused'`);
    expect(refused!.n).toBeGreaterThanOrEqual(4);
  });

  it('after a renewal the previous certificate keeps working for browsers (grace); revocation kills both', async () => {
    const old = pem(dev1.agent);
    // Renew through the "ingress" (agent presents its current certificate, as with mTLS check-ins).
    const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const csr = (await x509.Pkcs10CertificateRequestGenerator.create({ name: 'CN=renew', keys, signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' } })).toString('pem');
    const r = await h.app.inject({ method: 'POST', url: '/api/device-agent/certificate', payload: { csr }, headers: { authorization: `Bearer ${dev1.agent.state!.token}`, [HDR]: old } });
    expect(r.statusCode).toBe(200);
    const fresh = encodeURIComponent(r.json().certificate);
    expect((await appGet(alice, fresh)).status).toBe(200);
    expect((await appGet(alice, old)).status).toBe(200); // grace period for the browser's key store to follow
    const admin = new Client(h.app); await admin.login('admin');
    expect((await admin.post(`/api/devices/${dev1.deviceId}/revoke-certificate`)).status).toBe(200);
    // Revocation also ends the device's app sessions (302 = relaunch through the portal)…
    expect((await appGet(alice, fresh)).status).toBe(302);
    expect((await appGet(alice, old)).status).toBe(302);
    // …and a fresh launch is refused: the device has no certificate any more.
    const again = await alice.openApp('app_grafana');
    expect(again.page?.status).not.toBe(200);
    expect((await appGet(alice, old)).status).not.toBe(200);
  });
});
