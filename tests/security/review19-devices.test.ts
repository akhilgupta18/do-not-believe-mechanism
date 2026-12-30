import { newCsr, signedBy } from '../helpers/deviceKey.ts';
import { join } from 'node:path';
import { Agent as HttpsAgent, createServer as createHttps, get as httpsGet } from 'node:https';
import { Connector } from '../../apps/connector/src/connector.ts';
/** Fixes of the review of 2026-12-22: device agent, its credentials, MDM/EDR signals, and what stays when someone leaves. */
import { createHmac, webcrypto } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import net, { type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import { WebSocketServer } from 'ws';
import { DeviceAgent, privateOnWindows } from '../../apps/agent/src/agent.ts';
import { isEnrollLink } from '../../apps/agent/src/enrollCommand.ts';
import { serve } from '../../apps/cli/src/client.ts';
import { getCa } from '../../apps/api/src/services/deviceCa.ts';
import { Client, codeForAgent, createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const HDR = 'x-client-cert';
const facts = {
  osType: 'macos' as const,
  osVersion: '26.1',
  diskEncrypted: true,
  edrRunning: true,
  firewallEnabled: true,
};
let h: Harness;
let url = '';
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: HDR });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
});
afterAll(async () => {
  await h?.close();
});
const as = async (w: string) => {
  const c = new Client(h.app);
  await c.login(w);
  return c;
};
const enroll = async (who = 'alice') => {
  const c = await as(who);
  const agent = new DeviceAgent({
    stateDir: tempDir('r19-'),
    log: () => undefined,
    collect: async () => ({ ...facts, hostname: 'mbp', evidence: {} }),
  });
  const r = await agent.enroll(url, await codeForAgent(agent, url, c), 'Laptop');
  return { agent, id: r.deviceId };
};
const post = (agent: DeviceAgent, path: string, payload: object, headers: Record<string, string> = {}) =>
  h.app.inject({
    method: 'POST',
    url: path,
    payload,
    headers: { authorization: `Bearer ${agent.state!.token}`, ...headers },
  });
const checkin = (agent: DeviceAgent, more: object = {}) =>
  post(
    agent,
    '/api/device-agent/checkin',
    { ...facts, ...more },
    { ...signedBy(agent, '/api/device-agent/checkin'), [HDR]: encodeURIComponent(agent.state!.certPem!) },
  );
/** The agent's certificate as one that ended yesterday, signed by the organization's own CA. */
async function expire(agent: DeviceAgent, id: string) {
  const { tenant_id } = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM devices WHERE id = $1`, [id]))!;
  const ca = (await getCa(h.db, h.app.deps.keys, tenant_id)) as unknown as {
    cert: x509.X509Certificate;
    key?: CryptoKey;
    keys?: CryptoKeyPair;
    privateKey?: CryptoKey;
  };
  const cur = new x509.X509Certificate(agent.state!.certPem!);
  const signingKey = ca.key ?? ca.privateKey ?? ca.keys!.privateKey;
  const old = await x509.X509CertificateGenerator.create({
    serialNumber: '0a',
    subject: cur.subject,
    issuer: ca.cert.subject,
    publicKey: cur.publicKey,
    signingKey,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
    notBefore: new Date(Date.now() - 30 * 86_400_000),
    notAfter: new Date(Date.now() - 86_400_000),
    extensions: [new x509.ExtendedKeyUsageExtension(['1.3.6.1.5.5.7.3.2'], false)],
  });
  const fp = Buffer.from(await webcrypto.subtle.digest('SHA-256', old.rawData)).toString('hex');
  await h.db.query(`UPDATE devices SET cert_fingerprint = $2 WHERE id = $1`, [id, fp]);
  agent.state = { ...agent.state!, certPem: old.toString('pem'), certNotAfter: old.notAfter.toISOString() };
  (agent as unknown as { save(): void }).save();
}

describe('device certificates', () => {
  it('one that expired while the computer was off is renewed without being shown to the ingress', async () => {
    const { agent, id } = await enroll();
    await expire(agent, id);
    expect((await post(agent, '/api/device-agent/checkin', facts)).statusCode).toBe(401); // the token alone is not enough
    expect((await post(agent, '/api/device-agent/certificate', { csr: 'x'.repeat(200) })).statusCode).toBe(401);
    expect(await agent.renewIfDue()).toBe(true);
    expect(new Date(agent.state!.certNotAfter!).getTime()).toBeGreaterThan(Date.now());
    expect((await checkin(agent)).statusCode).toBe(200);
  });
  it('the proof belongs to one request, one moment and one device', async () => {
    const a = await enroll();
    const b = await enroll();
    await expire(a.agent, a.id);
    await expire(b.agent, b.id);
    const path = '/api/device-agent/certificate';
    const csr = await newCsr();
    const other = await newCsr();
    const proof = (say?: Record<string, unknown>, x = a.agent) => signedBy(x, path, { csr }, say);
    const good = proof();
    const go = (body: string, headers: Record<string, string>) =>
      post(a.agent, path, { csr: body }, headers).then((r) => r.statusCode);
    const now = Math.floor(Date.now() / 1000);
    expect(await go(other, proof()), 'another request in its place').toBe(401);
    expect(await go(csr, proof({ csr: undefined })), 'which request is not said').toBe(401);
    expect(await go(csr, { ...proof({}, b.agent), authorization: good.authorization! }), 'another device').toBe(401);
    expect(await go(csr, proof({ iat: now - 400 }))).toBe(401);
    expect(await go(csr, proof({ iat: now + 400 }))).toBe(401);
    expect(await go(csr, proof({ htm: 'GET' }))).toBe(401);
    expect(await go(csr, proof({ htu: 'https://any.name/api/device-agent/checkin' }))).toBe(401);
    expect(
      await go(csr, { ...good, [HDR]: encodeURIComponent(b.agent.state!.certPem!) }),
      'over a connection of another device',
    ).toBe(401);
    expect(await go(csr, good)).toBe(200);
  });
  it('two lost answers in a row do not lock the device out', async () => {
    const { agent } = await enroll();
    const renew = async () => {
      const csr = await newCsr();
      return (
        await post(
          agent,
          '/api/device-agent/certificate',
          { csr },
          signedBy(agent, '/api/device-agent/certificate', { csr }),
        )
      ).statusCode;
    };
    expect([await renew(), await renew(), await renew()]).toEqual([200, 200, 200]);
  });
});

describe('signals from device management', () => {
  const sendAs = async (kind: string) => {
    const c = await as('admin');
    const i = (await c.post('/api/integrations', { name: `r19 ${kind}`, kind })).body;
    return (events: object[]) => {
      const raw = JSON.stringify({ events });
      const ts = String(Math.floor(Date.now() / 1000));
      return {
        ts,
        raw,
        go: () =>
          h.app.inject({
            method: 'POST',
            url: `/hooks/v1/signals/${i.id}`,
            payload: raw,
            headers: {
              'content-type': 'application/json',
              'x-dnb-timestamp': ts,
              'x-dnb-signature': `v1=${createHmac('sha256', i.secret).update(`${ts}.${raw}`).digest('hex')}`,
            },
          }),
      };
    };
  };
  it('the version device management reports is not undone by the agent', async () => {
    const { agent, id } = await enroll();
    const send = await sendAs('mdm');
    expect((await send([{ type: 'device.compliance', device: { id }, osVersion: '10.0' }]).go()).json().accepted).toBe(
      1,
    );
    await checkin(agent);
    expect(
      (await h.db.one<{ os_version: string }>(`SELECT os_version FROM devices WHERE id = $1`, [id]))?.os_version,
    ).toBe('10.0');
  });
  it('after an error in the middle nothing is kept, and the same request is taken again', async () => {
    const { id } = await enroll();
    const send = await sendAs('edr');
    const title = `Malware ${Date.now()}`;
    const m = send([
      { type: 'edr.alert', device: { id }, severity: 'high', title },
      { type: 'edr.status', device: { id }, edrRunning: false },
    ]);
    await h.db.ownerTx((t) =>
      t.query(`ALTER TABLE devices ADD CONSTRAINT r19 CHECK (vendor_edr_running IS NOT false) NOT VALID`),
    );
    expect((await m.go()).statusCode).toBe(500);
    const n = async () =>
      (await h.db.one<{ n: number }>(`SELECT count(*)::int n FROM risk_signals WHERE description LIKE $1`, [
        `${title}%`,
      ]))!.n;
    expect(await n()).toBe(0);
    await h.db.ownerTx((t) => t.query(`ALTER TABLE devices DROP CONSTRAINT r19`));
    expect((await m.go()).json().accepted).toBe(2);
    expect(await n()).toBe(1);
    expect((await m.go()).statusCode).toBe(409);
  });
});

it('when someone leaves, their computers and delegations stop, and what they still own is named', async () => {
  const { agent, id } = await enroll('erin');
  const admin = await as('admin');
  const uid = (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = 'erin@demo.dnb.local'`))!.id;
  await admin.patch(`/api/users/${uid}`, { status: 'disabled' });
  const off = await checkin(agent);
  expect(off.statusCode).toBe(403);
  expect(off.json().error.details.reason).toBe('OWNER_DISABLED'); // not "revoked": it may come back
  await admin.patch(`/api/users/${uid}`, { status: 'active' });
  expect((await checkin(agent)).statusCode).toBe(200);
  await h.db.query(`UPDATE applications SET owner_user_id = $1 WHERE id = 'app_grafana'`, [uid]);
  const del = await admin.del(`/api/users/${uid}`);
  expect(del.status).toBe(200);
  expect(del.body.stillOwns.apps.length).toBe(1);
  expect(del.body.devicesRemoved).toBeGreaterThan(0);
  expect((await checkin(agent)).statusCode).toBe(401);
  expect(
    (await h.db.one<{ d: Date | null }>(`SELECT deleted_at d FROM devices WHERE id = $1`, [id]))?.d,
  ).not.toBeNull();
});

describe('the agent on its own computer', () => {
  it("opens only a portal's enrollment page", () => {
    const c = 'a'.repeat(43);
    for (const ok of [
      `https://access.example.com/portal/device?enroll=${c}`,
      `http://localhost:5173/portal/device?enroll=${c}`,
    ])
      expect([ok, isEnrollLink(ok)]).toEqual([ok, true]);
    for (const no of [
      'file://attacker/share/evil.exe',
      `http://access.example.com/portal/device?enroll=${c}`,
      `https://a:b@x.example/portal/device?enroll=${c}`,
      `https://x.example/other?enroll=${c}`,
      `https://x.example/portal/device?enroll=${c}&next=/`,
      'javascript:alert(1)',
      'nonsense',
    ])
      expect([no, isEnrollLink(no)]).toEqual([no, false]);
  });
  it('an answer that is cut off ends the wait', async () => {
    const s: Server = createServer((_q, r) => {
      r.writeHead(200, { 'content-type': 'application/json', 'content-length': '500' });
      r.write('{"st');
      setTimeout(() => r.destroy(), 30);
    });
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
    const a = new DeviceAgent({
      stateDir: tempDir('r19-'),
      log: () => undefined,
      collect: async () => ({ ...facts, evidence: {} }) as never,
    });
    a.state = { url: `http://127.0.0.1:${(s.address() as { port: number }).port}`, deviceId: 'd', token: 't' } as never;
    await expect(a.checkin()).rejects.toThrow(/cut off|aborted|hang up/);
    s.close();
  }, 5000);
  it('on Windows a folder it makes is made private, or nothing is stored', () => {
    const ran: string[][] = [];
    privateOnWindows('C:\\x', (cmd, args) => {
      ran.push([cmd, ...args]);
      return /powershell/.test(cmd) ? 'S-1-5-32-544' : '"PC\\anna","S-1-5-21-1-2-3-1001"';
    });
    expect(ran).toHaveLength(4);
    expect(ran[3]!.slice(1)).toEqual([
      'C:\\x',
      '/inheritance:r',
      '/grant:r',
      '*S-1-5-21-1-2-3-1001:(OI)(CI)F',
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
    ]);
    expect(() => privateOnWindows('C:\\x', () => 'no idea')).toThrow(/no key is stored/);
    const dir = join(tempDir('r19-'), 'new');
    const made: string[] = [];
    const a = new DeviceAgent({
      stateDir: dir,
      log: () => undefined,
      secureDir: (d) => {
        made.push(d);
        throw new Error('no');
      },
    });
    a.state = { deviceId: 'd' } as never;
    expect(() => (a as unknown as { save(): void }).save()).toThrow('no');
    expect(made).toEqual([dir]);
  });
});

it('dnb connect: a program that stops sending still gets its answer, and is not kept for ever', async () => {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
  await new Promise((r) => wss.once('listening', r));
  let closed = 0;
  wss.on('connection', (ws) => {
    ws.on('message', () => setTimeout(() => ws.send('RESPONSE'), 150));
    ws.on('close', () => closed++);
  });
  const s = await serve({
    url: `http://127.0.0.1:${(wss.address() as { port: number }).port}`,
    token: 't',
    localPort: 0,
    halfOpenMs: 400,
  } as never);
  const got = await new Promise<string>((res) => {
    let t = '';
    const c = net.connect(
      { port: (s.address() as { port: number }).port, host: '127.0.0.1', allowHalfOpen: true },
      () => c.end('REQUEST'),
    );
    c.on('data', (d) => (t += d));
    c.on('end', () => res(t));
  });
  expect(got).toBe('RESPONSE');
  await expect.poll(() => closed).toBe(1); // the server hears of it a moment after the program does
  s.close();
  wss.close();
}, 10_000);

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
it('neither a connector nor a device agent resumes a TLS session: one from before client certificates were asked for would hide theirs', async () => {
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '0c',
    name: 'CN=localhost',
    keys,
    signingAlgorithm: ALG,
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 3_600_000),
    extensions: [new x509.SubjectAlternativeNameExtension([{ type: 'dns', value: 'localhost' }])],
  });
  const key = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----\n`;
  const ca = cert.toString('pem');
  const reused: boolean[] = [];
  const s = createHttps({ key, cert: ca }, (_q, r) => {
    r.setHeader('connection', 'close');
    r.end('{}');
  });
  s.on('secureConnection', (x) => reused.push(x.isSessionReused()));
  await new Promise<void>((r) => s.listen(0, 'localhost', () => r()));
  const url = `https://localhost:${(s.address() as AddressInfo).port}`;
  try {
    const c = new Connector({
      controlPlaneUrl: url,
      stateDir: tempDir('conn-tls-'),
      log: () => undefined,
    }) as unknown as { agent: HttpsAgent; cpFetch: typeof fetch };
    const d = new DeviceAgent({ stateDir: tempDir('agent-tls-'), log: () => undefined }) as unknown as {
      https: HttpsAgent;
      post(u: string, p: string, b: object | null): Promise<unknown>;
    };
    const plain = new HttpsAgent({ ca });
    const usual = () =>
      new Promise<void>((ok, no) => {
        httpsGet(url, { agent: plain }, (r) => {
          r.resume();
          r.on('close', () => ok());
        }).on('error', no);
      });
    c.agent.options.ca = ca;
    d.https.options.ca = ca;
    for (const go of [() => c.cpFetch(`${url}/x`), () => d.post(url, '/x', null)])
      for (let i = 0; i < 3; i++) {
        await go();
        await new Promise((r) => setTimeout(r, 50));
      }
    expect(reused).toEqual([false, false, false, false, false, false]);
    for (let i = 0; i < 2; i++) {
      await usual();
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(reused.at(-1)).toBe(true); // Node's default would
  } finally {
    s.close();
  }
});
