import { remember, signed } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import { createHmac, webcrypto } from 'node:crypto';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { parseForwardedCert } from '../../apps/api/src/services/deviceCa.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;

/** What a device agent does: generate a key pair locally and build a CSR. */
async function makeCsr(
  alg: { name: string; namedCurve?: string; hash: string; modulusLength?: number; publicExponent?: Uint8Array } = ALG,
) {
  const keys = (await webcrypto.subtle.generateKey(alg as never, true, ['sign', 'verify'])) as CryptoKeyPair;
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: 'CN=device',
    keys,
    signingAlgorithm: alg as never,
  });
  await remember(keys);
  return { keys, pem: csr.toString('pem') };
}
const hdr = (pem: string) => encodeURIComponent(pem); // nginx $ssl_client_escaped_cert format

let h: Harness;
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: 'x-client-cert' });
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
});
afterAll(async () => {
  await h?.close();
});

async function registerDevice(user = 'carol', name = 'Agent laptop') {
  const c = new Client(h.app);
  await c.login(user);
  const r = await c.post('/api/portal/devices', {
    name,
    osType: 'macos',
    osVersion: '26.1',
    diskEncrypted: true,
    edrRunning: true,
    managed: true,
  });
  expect(r.status).toBe(201);
  return { c, id: r.body.id as string, token: r.body.agentToken as string };
}
const agent = (token: string, url: string, payload: unknown, cert?: string) =>
  h.app.inject({
    method: 'POST',
    url,
    payload: payload as object,
    headers: cert
      ? { ...signed({ token, certPem: cert, path: url, payload }), 'x-client-cert': hdr(cert) }
      : { authorization: `Bearer ${token}` },
  });
const facts = {
  osType: 'macos',
  osVersion: '26.1',
  diskEncrypted: true,
  edrRunning: true,
  serialNumber: 'C02XYZ123',
  hostname: 'carol-mbp',
};

describe('device certificates (platform CA)', () => {
  let dev: Awaited<ReturnType<typeof registerDevice>>;
  let certPem = '';

  it('issues a 30-day clientAuth certificate bound to the device from a CSR (key never leaves the device)', async () => {
    dev = await registerDevice();
    const { pem } = await makeCsr();
    const r = await agent(dev.token, '/api/device-agent/certificate', { csr: pem });
    expect(r.statusCode, r.body).toBe(200);
    certPem = r.json().certificate;
    const cert = new x509.X509Certificate(certPem);
    const ca = new x509.X509Certificate(r.json().caCertificate);
    expect(cert.subject).toBe(`CN=${dev.id}`);
    expect(await cert.verify({ publicKey: ca.publicKey, date: new Date() })).toBe(true);
    const days = (cert.notAfter.getTime() - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(29);
    expect(days).toBeLessThan(31);
    expect(cert.getExtension(x509.ExtendedKeyUsageExtension)!.usages).toContain('1.3.6.1.5.5.7.3.2');
    expect(cert.getExtension(x509.SubjectAlternativeNameExtension)!.names.toJSON()).toContainEqual({
      type: 'url',
      value: `urn:dnb:device:${dev.id}`,
    });
    expect(cert.getExtension(x509.BasicConstraintsExtension)!.ca).toBe(false);
    // The CA is downloadable for ingress trust configuration.
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.get('/api/devices/ca.pem')).text).toBe(r.json().caCertificate);
  });

  it("reads the certificate from a gateway's header in the format of nginx, Caddy and Envoy; two certificates count as none", () => {
    const own = new x509.X509Certificate(certPem).serialNumber;
    const enc = encodeURIComponent(certPem);
    const read = (v: string) => parseForwardedCert(v)?.serialNumber;
    for (const v of [
      certPem,
      enc,
      `Hash=ab12;Cert="${enc}"`,
      `By=spiffe://x/y;Hash=ab12;Subject="CN=a;b,c";Cert="${enc}"`,
    ])
      expect(read(v), v.slice(0, 30)).toBe(own);
    for (const v of [
      `Hash=1;Cert="${enc}",Hash=2;Cert="${enc}"`,
      'Hash=ab12',
      'Hash=ab12;Cert=""',
      `Hash=1;Subject="Cert=${enc}"`,
      '',
    ])
      expect(read(v), v.slice(0, 30)).toBeUndefined();
  });
  it('rejects CSRs that fail proof of possession or use weak keys', async () => {
    const d = await registerDevice('alice', 'CSR tests');
    const { pem } = await makeCsr();
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    der.writeUInt8(der.readUInt8(der.length - 5) ^ 0xff, der.length - 5); // corrupt the signature
    const bad = `-----BEGIN CERTIFICATE REQUEST-----\n${der.toString('base64')}\n-----END CERTIFICATE REQUEST-----`;
    expect((await agent(d.token, '/api/device-agent/certificate', { csr: bad })).statusCode).toBe(400);
    // One kind of key and signature only, also among strong ones.
    const rsa = { name: 'RSASSA-PKCS1-v1_5', publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
    for (const alg of [
      { ...rsa, modulusLength: 1024 },
      { ...rsa, modulusLength: 3072 },
      { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' },
      { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-1' },
    ]) {
      const r = await agent(d.token, '/api/device-agent/certificate', { csr: (await makeCsr(alg)).pem });
      expect(r.statusCode, JSON.stringify(alg)).toBe(400);
      expect(r.json().error.message).toMatch(/must be ECDSA P-256.*SHA-256/);
    }
    expect((await agent(d.token, '/api/device-agent/certificate', { csr: pem })).statusCode).toBe(200);
  });

  it("with mTLS enforced, check-ins must present the device's own certificate", async () => {
    expect((await agent(dev.token, '/api/device-agent/checkin', facts, certPem)).statusCode).toBe(200);
    // Stolen agent token used from another machine without the certificate.
    expect((await agent(dev.token, '/api/device-agent/checkin', facts)).statusCode).toBe(401);
    // Another device's (valid) certificate.
    const other = await registerDevice('alice', 'Other');
    const { pem } = await makeCsr();
    const otherCert = (await agent(other.token, '/api/device-agent/certificate', { csr: pem })).json().certificate;
    expect((await agent(dev.token, '/api/device-agent/checkin', facts, otherCert)).statusCode).toBe(401);
    // A certificate from a foreign CA with the right subject.
    const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const forged = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: '01',
      name: `CN=${dev.id}`,
      notBefore: new Date(Date.now() - 1000),
      notAfter: new Date(Date.now() + 86_400_000),
      signingAlgorithm: ALG,
      keys,
    });
    await remember(keys);
    expect((await agent(dev.token, '/api/device-agent/checkin', facts, forged.toString('pem'))).statusCode).toBe(401);
    const rejections = await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'device.certificate_rejected'`);
    expect(rejections.length).toBeGreaterThanOrEqual(2);
  });

  it('"require device certificate" posture: no cert → blocked; enrolled + presented → healthy; revoked → blocked', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    await admin.patch('/api/settings', { posture: { requireDeviceCertificate: true } });
    const d = await registerDevice('carol', 'Cert policy laptop');
    let r = await agent(d.token, '/api/device-agent/checkin', facts);
    expect(r.json()).toMatchObject({ status: 'blocked' });
    expect(r.json().failed).toContain('device_certificate');
    const { pem } = await makeCsr();
    const cert = (await agent(d.token, '/api/device-agent/certificate', { csr: pem })).json().certificate;
    r = await agent(d.token, '/api/device-agent/checkin', facts, cert);
    expect(r.json().status).toBe('healthy');
    const rev = await admin.post(`/api/devices/${d.id}/revoke-certificate`);
    expect(rev.body.posture.failed).toContain('device_certificate');
    // The revoked certificate is no longer accepted.
    expect((await agent(d.token, '/api/device-agent/checkin', facts, cert)).statusCode).toBe(401);
    const acts = (await admin.get(`/api/audit?targetId=${d.id}`)).body.items.map((e: any) => e.action);
    expect(acts).toEqual(expect.arrayContaining(['device.certificate_issued', 'device.certificate_revoked']));
    await admin.patch('/api/settings', { posture: { requireDeviceCertificate: false } });
  });
});

describe('MDM / EDR signal webhooks', () => {
  let mdm: { id: string; secret: string; webhookUrl: string };
  let edr: { id: string; secret: string };
  const send = (integ: { id: string; secret: string }, body: unknown, opts: { ts?: number; secret?: string } = {}) => {
    const raw = JSON.stringify(body);
    const ts = String(opts.ts ?? Math.floor(Date.now() / 1000));
    const sig =
      'v1=' +
      createHmac('sha256', opts.secret ?? integ.secret)
        .update(`${ts}.${raw}`)
        .digest('hex');
    return h.app.inject({
      method: 'POST',
      url: `/hooks/v1/signals/${integ.id}`,
      payload: raw,
      headers: { 'content-type': 'application/json', 'x-dnb-timestamp': ts, 'x-dnb-signature': sig },
    });
  };

  beforeAll(async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    mdm = (await admin.post('/api/integrations', { name: 'Intune', kind: 'mdm' })).body;
    edr = (await admin.post('/api/integrations', { name: 'CrowdStrike', kind: 'edr' })).body;
    expect(mdm.webhookUrl).toBe(`http://localhost:8080/hooks/v1/signals/${mdm.id}`);
  });

  it('rejects bad signatures, stale timestamps and unknown integrations', async () => {
    expect((await send(mdm, { events: [] }, { secret: 'wrong' })).statusCode).toBe(401);
    expect(
      (
        await send(
          mdm,
          { events: [{ type: 'device.compliance', device: { id: 'x' } }] },
          { ts: Math.floor(Date.now() / 1000) - 600 },
        )
      ).statusCode,
    ).toBe(401);
    expect((await send({ id: 'intg_nope', secret: 'x' }, { events: [] })).statusCode).toBe(401);
  });

  it('MDM non-compliance blocks the device; compliance + managed attests it (users can never self-assert)', async () => {
    const d = await registerDevice('erin', 'Contractor laptop');
    await agent(d.token, '/api/device-agent/checkin', { ...facts, serialNumber: 'SN-ERIN-1' }).catch(() => undefined);
    // mTLS is on in this harness but the device has no certificate yet, so token-only check-in is fine.
    // The agent-reported serial is NOT trusted for MDM matching (a personal laptop could claim it)...
    let r = await send(mdm, {
      events: [{ type: 'device.compliance', device: { serialNumber: 'sn-erin-1' }, compliant: true, managed: true }],
    });
    expect(r.json().results[0].status).toBe('unmatched');
    // ...until an admin binds the MDM serial to this device.
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.patch(`/api/devices/${d.id}`, { mdmSerial: 'SN-ERIN-1' })).status).toBe(200);
    expect((await admin.patch(`/api/devices/dev_alice_mbp`, { mdmSerial: 'sn-erin-1' })).status).toBe(409); // one device per MDM serial
    r = await send(mdm, {
      events: [{ type: 'device.compliance', device: { serialNumber: 'sn-erin-1' }, compliant: false }],
    });
    expect(r.json()).toMatchObject({ accepted: 1, results: [{ status: 'applied', deviceId: d.id }] });
    let dev = (await h.db.one<{ posture_status: string; failed_checks: string[] }>(
      `SELECT posture_status, failed_checks FROM devices WHERE id = $1`,
      [d.id],
    ))!;
    expect(dev.posture_status).toBe('blocked');
    expect(dev.failed_checks).toContain('mdm_compliant');
    r = await send(mdm, {
      events: [{ type: 'device.compliance', device: { id: d.id }, compliant: true, managed: true }],
    });
    dev = (await h.db.one(`SELECT posture_status, managed, mdm_source FROM devices WHERE id = $1`, [d.id]))!;
    expect(dev).toMatchObject({ managed: true, mdm_source: 'Intune' });
  });

  it('EDR alerts become risk signals that immediately deny sensitive access', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await c.post('/api/portal/apps/app_grafana/access')).status).toBe(201);
    const r = await send(edr, {
      events: [
        {
          type: 'edr.alert',
          device: { id: 'dev_alice_mbp' },
          severity: 'critical',
          title: 'Ransomware behaviour detected',
        },
      ],
    });
    expect(r.json().accepted).toBe(1);
    const denied = await c.post('/api/portal/apps/app_grafana/access');
    expect(denied.status).toBe(403);
    expect(denied.body.error.details.code).toBe('RISK_TOO_HIGH');
    const sig = await h.db.one<{ source: string; kind: string }>(
      `SELECT source, kind FROM risk_signals WHERE device_id = 'dev_alice_mbp' AND status = 'open'`,
    );
    expect(sig).toMatchObject({ source: 'CrowdStrike', kind: 'edr_alert' });
  });

  it('enforces event types per integration kind and reports unmatched/invalid events', async () => {
    const r = await send(edr, {
      events: [
        { type: 'device.compliance', device: { id: 'dev_bob_win' }, compliant: true, managed: true }, // EDR may not attest management
        { type: 'edr.status', device: { serialNumber: 'does-not-exist' }, edrRunning: false },
        { type: 'edr.alert', severity: 'extreme', title: 'x' },
      ],
    });
    expect(r.json().results.map((x: any) => x.status)).toEqual(['not_allowed', 'unmatched', 'invalid']);
    expect(
      (await h.db.one<{ managed: boolean }>(`SELECT managed FROM devices WHERE id = 'dev_bob_win'`))!.managed,
    ).toBe(true); // unchanged seed value
  });

  it('deleted integrations stop working; only device admins manage integrations', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.del(`/api/integrations/${edr.id}`)).status).toBe(200);
    expect(
      (await send(edr, { events: [{ type: 'edr.status', device: { id: 'dev_alice_mbp' }, edrRunning: true }] }))
        .statusCode,
    ).toBe(401);
    const u = new Client(h.app);
    await u.login('dave');
    expect((await u.post('/api/integrations', { name: 'x', kind: 'mdm' })).status).toBe(403);
  });
});
