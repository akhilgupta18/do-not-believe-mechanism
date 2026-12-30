/**
 * Browser ↔ device proof (threat model R15): with "require browser certificate", app-origin requests
 * must present (via mutual TLS at the ingress, forwarded in DNB_CLIENT_CERT_HEADER) the certificate of
 * the device bound to the session.
 */
import { newCsr, signedBy } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPrivateKey, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { fileKeyStore } from '../../apps/agent/src/keyStore.ts';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { Client, codeForAgent, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { memoryKeys } from '../helpers/certify.ts';
import { tempDir } from '../helpers/tmp.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const HDR = 'x-client-cert';
/** A certificate request signed with a key that is there already. */
async function csrOf(keyPem: string) {
  const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
  const { d: _d, key_ops: _o, ...pub } = createPrivateKey(keyPem).export({ format: 'jwk' }) as JsonWebKey;
  const pkcs8 = createPrivateKey(keyPem).export({ format: 'der', type: 'pkcs8' });
  const keys = {
    privateKey: await webcrypto.subtle.importKey('pkcs8', pkcs8, alg, true, ['sign']),
    publicKey: await webcrypto.subtle.importKey('jwk', pub, alg, true, ['verify']),
  } as CryptoKeyPair;
  return (await x509.Pkcs10CertificateRequestGenerator.create({ name: 'CN=x', keys, signingAlgorithm: alg })).toString(
    'pem',
  );
}
const healthy = {
  osType: 'macos' as const,
  osVersion: '26.1',
  diskEncrypted: true,
  edrRunning: true,
  firewallEnabled: true,
  hostname: 'mbp',
  evidence: {},
};
let h: Harness;
let fc: FakeConnector;
let url = '';
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: HDR });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

/** Enroll a device for alice with the real agent; returns the agent (cert + key) and a claim token. */
async function enroll(alice: Client, name: string) {
  const agent = new DeviceAgent({
    stateDir: tempDir('zbc-'),
    log: () => undefined,
    collect: async () => healthy,
    browserStore: { makeKey: memoryKeys().makeKey, install: () => [{ store: 'x', ok: true }], remove: () => [] },
  });
  const r = await agent.enroll(url, await codeForAgent(agent, url, alice), name);
  return { agent, deviceId: r.deviceId, claim: r.claimUrl!.split('#')[1]! };
}
const pem = (a: DeviceAgent) => encodeURIComponent(a.state!.browserCertPem!);
const appGet = (c: Client, cert?: string) =>
  c.req('GET', '/dashboards', undefined, {
    host: 'grafana.apps.localhost:8080',
    'x-csrf-token': '',
    ...(cert ? { [HDR]: cert } : {}),
  });

describe('require browser certificate', () => {
  let alice: Client;
  let dev1: Awaited<ReturnType<typeof enroll>>;
  let dev2: Awaited<ReturnType<typeof enroll>>;

  it('cannot be enabled without ingress mTLS (would lock everyone out)', async () => {
    const plain = await createHarness();
    try {
      const admin = new Client(plain.app);
      await admin.login('admin');
      const s = (await admin.get('/api/settings')).body;
      expect(s.mtlsConfigured).toBe(false);
      const r = await admin.patch('/api/settings', {
        posture: { ...s.settings.posture, requireBrowserCertificate: true },
      });
      expect(r.status).toBe(400);
    } finally {
      await plain.close();
    }
  });

  it('setup: two enrolled devices for alice; the browser is bound to device 1; policy requires the certificate', async () => {
    alice = new Client(h.app);
    await alice.login('alice');
    dev1 = await enroll(alice, 'Alice laptop');
    dev2 = await enroll(alice, 'Alice desktop');
    expect((await alice.post('/api/portal/devices/claim', { token: dev1.claim })).status).toBe(200);
    const admin = new Client(h.app);
    await admin.login('admin');
    for (const d of [dev1, dev2])
      expect((await admin.patch(`/api/devices/${d.deviceId}`, { managed: true })).status).toBe(200);
    const s = (await admin.get('/api/settings')).body;
    expect(s.mtlsConfigured).toBe(true);
    expect(
      (await admin.patch('/api/settings', { posture: { ...s.settings.posture, requireBrowserCertificate: true } }))
        .status,
    ).toBe(200);
    const launched = await alice.openApp('app_grafana'); // the launch hop itself carries no certificate → refused
    expect(launched.page?.status).toBe(403);
  });

  it("the bound device's certificate is accepted; none, another device's, or a forged one is refused", async () => {
    expect((await appGet(alice, pem(dev1.agent))).status).toBe(200);
    expect((await appGet(alice)).status).toBe(403); // copied cookie, no key
    expect((await appGet(alice, pem(dev2.agent))).status).toBe(403); // genuine cert, wrong device
    const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const real = new x509.X509Certificate(dev1.agent.state!.certPem!);
    const forged = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: '01',
      name: real.subject,
      keys,
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + 86_400_000),
    });
    expect((await appGet(alice, encodeURIComponent(forged.toString('pem')))).status).toBe(403); // look-alike, not issued by the CA
    expect((await appGet(alice, 'garbage')).status).toBe(403);
    const refused = await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE action = 'access.browser_certificate_refused'`,
    );
    expect(refused!.n).toBeGreaterThanOrEqual(4);
  });

  it("the agent's certificate opens nothing in a browser, and the browser's nothing for an agent", async () => {
    const { agent, deviceId } = dev1;
    expect((await appGet(alice, encodeURIComponent(agent.state!.certPem!))).status, 'a copy of the agent’s').toBe(403);
    const path = '/api/device-agent/browser-certificate';
    const ask = (body: { csr: string }, headers: Record<string, string>) =>
      h.app.inject({ method: 'POST', url: path, payload: body, headers });
    // Whoever has the browser's key and even the agent's token can't speak for the agent.
    const key = await fileKeyStore.newKey('thief');
    const { certificate } = (await ask({ csr: key.csr }, signedBy(agent, path, { csr: key.csr }))).json();
    expect(certificate).toMatch(/BEGIN CERTIFICATE/);
    expect((await appGet(alice, encodeURIComponent(certificate))).status, 'it is one for browsers').toBe(200);
    const thief = { state: { ...agent.state!, keyPem: key.ref, certPem: certificate } } as DeviceAgent;
    const more = await newCsr('more');
    expect((await ask({ csr: more }, signedBy(thief, path, { csr: more }))).statusCode).toBe(401);
    // Another request than the one that was signed for, no signature at all, and the agent's own key.
    expect((await ask({ csr: more }, signedBy(agent, path, { csr: key.csr }))).statusCode).toBe(401);
    expect((await ask({ csr: more }, { authorization: `Bearer ${agent.state!.token}` })).statusCode).toBe(401);
    const own = await csrOf(agent.state!.keyPem);
    const r = await ask({ csr: own }, signedBy(agent, path, { csr: own }));
    expect([r.statusCode, r.json().error.message]).toEqual([400, expect.stringContaining('a key of their own')]);
    // Never more than ten; each earlier one ends within a week. The oldest stays among them: where new ones never get into the store,
    // the browser still has that one.
    const inUse = pem(agent);
    for (let i = 0; i < 11; i++) {
      const csr = await newCsr(`n${i}`);
      expect((await ask({ csr }, signedBy(agent, path, { csr }))).statusCode).toBe(200);
    }
    const { c } = (await h.db.one<{ c: { until: string }[] }>(`SELECT browser_certs AS c FROM devices WHERE id = $1`, [
      deviceId,
    ]))!;
    expect(c).toHaveLength(10);
    const days = c.map((x) => Math.round((Date.parse(x.until) - Date.now()) / 86_400_000));
    expect(days).toEqual([30, ...Array(9).fill(7)]);
    expect((await appGet(alice, inUse)).status).toBe(200);
    // Browsers of their own on one computer (Linux): a newer certificate shortens only the earlier ones of the same one.
    await h.db.query(`UPDATE devices SET browser_certs = '[]' WHERE id = $1`, [deviceId]);
    const [one, two] = ['a'.repeat(16), 'b'.repeat(16)];
    for (const store of [one, two, one, undefined]) {
      const csr = await newCsr('s');
      expect(
        (await ask({ csr, ...(store ? { store } : {}) } as never, signedBy(agent, path, { csr }))).statusCode,
      ).toBe(200);
    }
    const left = (await h.db.one<{ c: { until: string; store?: string }[] }>(
      `SELECT browser_certs AS c FROM devices WHERE id = $1`,
      [deviceId],
    ))!.c;
    expect(left.map((x) => [x.store, Math.round((Date.parse(x.until) - Date.now()) / 86_400_000)])).toEqual([
      [undefined, 30],
      [one, 30],
      [one, 7],
      [two, 30],
    ]);
    for (const store of ['', 'x', 'A'.repeat(16), '../../etc/passwd'])
      expect((await ask({ csr: more, store } as never, signedBy(agent, path, { csr: more }))).statusCode, store).toBe(
        400,
      );
    await h.db.query(`UPDATE devices SET browser_certs = '[]' WHERE id = $1`, [deviceId]);
    await agent.syncBrowserCert();
    // One whose time is over.
    await h.db.query(
      `UPDATE devices SET browser_certs = jsonb_set(browser_certs, '{0,until}', to_jsonb((now() - interval '1 minute')::text)) WHERE id = $1`,
      [deviceId],
    );
    expect((await appGet(alice, pem(agent))).status).toBe(403);
    await agent.syncBrowserCert();
    expect((await appGet(alice, pem(agent))).status).toBe(200);
  });

  it('after a renewal the previous certificate keeps working for browsers (grace); revocation kills both', async () => {
    const old = pem(dev1.agent);
    await dev1.agent.renewIfDue(Date.now(), true);
    const fresh = pem(dev1.agent);
    expect(fresh).not.toBe(old);
    expect((await appGet(alice, fresh)).status).toBe(200);
    expect((await appGet(alice, old)).status).toBe(200); // grace period for the browser's key store to follow
    const admin = new Client(h.app);
    await admin.login('admin');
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
