import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as x509 from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import WebSocket from 'ws';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { tempDir } from '../helpers/tmp.ts';
import { fingerprintOf, getCa } from '../../apps/api/src/services/deviceCa.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
const makeCsr = async () => {
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  return (
    await x509.Pkcs10CertificateRequestGenerator.create({ name: 'CN=connector', keys, signingAlgorithm: ALG })
  ).toString('pem');
};
const hdr = (pem: string) => encodeURIComponent(pem); // nginx $ssl_client_escaped_cert

let h: Harness;
let admin: Client;
beforeAll(async () => {
  h = await createHarness({ clientCertHeader: 'x-client-cert', connectorCertRequired: true });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
});

const token = async () =>
  (await admin.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body.token as string;
const register = async (csr?: string) => {
  const r = await h.app.inject({
    method: 'POST',
    url: '/connector/v1/register',
    payload: { token: await token(), name: 'cert-test', ...(csr ? { csr } : {}) },
  });
  expect(r.statusCode, r.body).toBe(201);
  return r.json() as {
    connectorId: string;
    secret: string;
    certificate?: string;
    caCertificate?: string;
    notAfter?: string;
  };
};
const call = (url: string, secret: string, cert?: string, payload: object = {}) =>
  h.app.inject({
    method: 'POST',
    url,
    payload,
    headers: { authorization: `Bearer ${secret}`, ...(cert ? { 'x-client-cert': hdr(cert) } : {}) },
  });
const beat = (secret: string, cert?: string) => call('/connector/v1/heartbeat', secret, cert, { version: '0.1.0' });
const reason = (r: { json: () => any }) => r.json().error?.details?.reason;

describe('connector certificates', () => {
  it('registration with a CSR returns a 7-day clientAuth certificate bound to the connector, from the tenant CA', async () => {
    const r = await register(await makeCsr());
    const cert = new x509.X509Certificate(r.certificate!);
    const ca = new x509.X509Certificate(r.caCertificate!);
    expect(await cert.verify({ publicKey: ca.publicKey })).toBe(true);
    expect(cert.subject).toBe(`CN=${r.connectorId}`);
    expect(cert.getExtension(x509.SubjectAlternativeNameExtension)!.names.toJSON()).toEqual([
      { type: 'url', value: `urn:dnb:connector:${r.connectorId}` },
    ]);
    expect(cert.getExtension(x509.ExtendedKeyUsageExtension)!.usages).toEqual(['1.3.6.1.5.5.7.3.2']);
    const days = (cert.notAfter.getTime() - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(6.9);
    expect(days).toBeLessThan(7.1);
  });

  it('a bad CSR is refused without spending the enrollment token', async () => {
    const t = await token();
    const bad = await h.app.inject({
      method: 'POST',
      url: '/connector/v1/register',
      payload: {
        token: t,
        csr: '-----BEGIN CERTIFICATE REQUEST-----\n' + 'A'.repeat(200) + '\n-----END CERTIFICATE REQUEST-----',
      },
    });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe('VALIDATION_FAILED');
    const ok = await h.app.inject({
      method: 'POST',
      url: '/connector/v1/register',
      payload: { token: t, csr: await makeCsr() },
    });
    expect(ok.statusCode, ok.body).toBe(201);
  });

  it('behind mTLS, a connector with a certificate must present it: the secret alone is refused, without counting as a revocation', async () => {
    const r = await register(await makeCsr());
    const alone = await beat(r.secret);
    expect(alone.statusCode).toBe(401);
    expect(reason(alone)).toBe('CONNECTOR_CERTIFICATE_REQUIRED');
    expect((await beat(r.secret, r.certificate)).statusCode).toBe(200);
  });

  it("refuses another connector's certificate and a forged self-signed one", async () => {
    const a = await register(await makeCsr());
    const b = await register(await makeCsr());
    const other = await beat(a.secret, b.certificate);
    expect(other.statusCode).toBe(401);
    expect(reason(other)).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    // A self-signed certificate that claims to be this connector.
    const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
    const forged = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: '01',
      name: `CN=${a.connectorId}`,
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + 86_400_000),
      keys,
      signingAlgorithm: ALG,
    });
    expect(reason(await beat(a.secret, forged.toString('pem')))).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    // Audited, but at most once a minute per connector: a broken connector retries forever.
    const audit = await h.db.query<{ action: string }>(
      `SELECT action FROM audit_events WHERE action = 'connector.certificate_rejected' AND target_id = $1`,
      [a.connectorId],
    );
    expect(audit).toHaveLength(1);
  });

  it('renewal rotates the certificate AND the secret; the old pair expires 5 minutes after the new one is first used', async () => {
    const r = await register(await makeCsr());
    const n = await call('/connector/v1/certificate', r.secret, r.certificate, { csr: await makeCsr() });
    expect(n.statusCode, n.body).toBe(200);
    const fresh = n.json() as { secret: string; certificate: string };
    expect(fresh.secret).not.toBe(r.secret);
    // Pairs only: the new secret with the old certificate, or the old secret with the new one, is refused.
    expect(reason(await beat(fresh.secret, r.certificate))).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    expect(reason(await beat(r.secret, fresh.certificate))).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    // Grace period: the old pair still works (the connector may have lost the response).
    expect((await beat(r.secret, r.certificate)).statusCode).toBe(200);
    const until = async () =>
      new Date(
        (await h.db.one<{ t: string }>(`SELECT prev_valid_until AS t FROM connectors WHERE id = $1`, [r.connectorId]))!
          .t,
      ).getTime();
    expect(await until()).toBeGreaterThan(Date.now() + 23 * 3_600_000); // a day, while the new pair is unused
    // The new pair is used: the old one now expires within 5 minutes, not at once. A request that was
    // already on its way with it (a poll, a stream reconnect, a large upload) still gets through.
    expect((await beat(fresh.secret, fresh.certificate)).statusCode).toBe(200);
    expect(await until()).toBeLessThanOrEqual(Date.now() + 5 * 60_000 + 1000);
    expect((await beat(r.secret, r.certificate)).statusCode).toBe(200);
    // Using the new pair again does not extend the old one.
    const t1 = await until();
    expect((await beat(fresh.secret, fresh.certificate)).statusCode).toBe(200);
    expect(await until()).toBe(t1);
    // After those 5 minutes, the old pair is refused for good.
    await h.db.query(`UPDATE connectors SET prev_valid_until = now() - interval '1 second' WHERE id = $1`, [
      r.connectorId,
    ]);
    const old = await beat(r.secret, r.certificate);
    expect(old.statusCode).toBe(401);
    expect(reason(old)).toBe('CONNECTOR_CREDENTIAL_REVOKED');
  });

  it('a connector that lost the renewal response renews again with its old credential and never locks itself out', async () => {
    const r = await register(await makeCsr());
    const lost = await call('/connector/v1/certificate', r.secret, r.certificate, { csr: await makeCsr() });
    expect(lost.statusCode).toBe(200);
    // Still on the old pair: the heartbeat asks the connector to renew now; on the current pair it doesn't.
    expect((await beat(r.secret, r.certificate)).json().renewCredential).toBe(true);
    const again = await call('/connector/v1/certificate', r.secret, r.certificate, { csr: await makeCsr() });
    expect(again.statusCode, again.body).toBe(200);
    // The first (lost) pair is gone; the old pair is still the fallback until the newest one is used.
    expect(reason(await beat(lost.json().secret, lost.json().certificate))).toBe('CONNECTOR_CREDENTIAL_REVOKED');
    expect((await beat(r.secret, r.certificate)).statusCode).toBe(200);
    expect((await beat(again.json().secret, again.json().certificate)).statusCode).toBe(200);
  });

  it('revoking a connector kills the current AND the previous credential', async () => {
    const r = await register(await makeCsr());
    const n = (await call('/connector/v1/certificate', r.secret, r.certificate, { csr: await makeCsr() })).json();
    expect((await admin.del(`/api/connectors/${r.connectorId}`)).status).toBe(200);
    expect(reason(await beat(r.secret, r.certificate))).toBe('CONNECTOR_CREDENTIAL_REVOKED');
    expect(reason(await beat(n.secret, n.certificate))).toBe('CONNECTOR_CREDENTIAL_REVOKED');
  });

  it('an older connector without a certificate keeps working with its secret and can get one', async () => {
    const r = await register();
    expect(r.certificate).toBeUndefined();
    expect((await beat(r.secret)).statusCode).toBe(200);
    const n = await call('/connector/v1/certificate', r.secret, undefined, { csr: await makeCsr() });
    expect(n.statusCode, n.body).toBe(200);
    const actions = (
      await h.db.query<{ action: string }>(
        `SELECT action FROM audit_events WHERE target_id = $1 ORDER BY occurred_at`,
        [r.connectorId],
      )
    ).map((x) => x.action);
    expect(actions).toContain('connector.certificate_issued');
    // From now on the certificate is required.
    expect(reason(await beat(n.json().secret))).toBe('CONNECTOR_CERTIFICATE_REQUIRED');
    expect((await beat(n.json().secret, n.json().certificate)).statusCode).toBe(200);
  });

  it('the stream channel applies the same check: a certificate problem closes with 4495, a revoked credential with 4401', async () => {
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const base = `ws://127.0.0.1:${(h.app.server.address() as AddressInfo).port}/connector/v1/stream`;
    const closeCode = (headers: Record<string, string>) =>
      new Promise<number>((res) => {
        const ws = new WebSocket(base, { headers });
        ws.on('close', (code) => res(code));
        ws.on('error', () => undefined);
      });
    const r = await register(await makeCsr());
    expect(await closeCode({ authorization: `Bearer ${r.secret}` })).toBe(4495);
    expect(await closeCode({ authorization: 'Bearer dnbcon_nope' })).toBe(4401);
    const ws = new WebSocket(base, {
      headers: { authorization: `Bearer ${r.secret}`, 'x-client-cert': hdr(r.certificate!) },
    });
    const opened = await new Promise<boolean>((res) => {
      ws.on('open', () => setTimeout(() => res(ws.readyState === ws.OPEN), 200));
      ws.on('close', () => res(false));
    });
    expect(opened).toBe(true);
    ws.close();
  });
});

/** What an ingress that checks client certificates does: it shows ours, and answers 400 itself for an expired one. */
describe("a connector that was off for longer than its certificate's life (review 2026-12-22)", () => {
  const expired = async (days = 2) => {
    const r = await register(await makeCsr());
    const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
    const { tenant_id } = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM connectors WHERE id = $1`, [
      r.connectorId,
    ]))!;
    const ca = await getCa(h.db, h.app.deps.keys, tenant_id);
    const ended = new Date(Date.now() - days * 86_400_000);
    const old = await x509.X509CertificateGenerator.create({
      serialNumber: '0b',
      subject: `CN=${r.connectorId}`,
      issuer: ca.cert.subject,
      publicKey: keys.publicKey,
      signingKey: ca.key,
      signingAlgorithm: ALG,
      notBefore: new Date(ended.getTime() - 7 * 86_400_000),
      notAfter: ended,
      extensions: [new x509.ExtendedKeyUsageExtension(['1.3.6.1.5.5.7.3.2'], false)],
    });
    await h.db.query(`UPDATE connectors SET cert_fingerprint = $2, cert_not_after = $3 WHERE id = $1`, [
      r.connectorId,
      fingerprintOf(old),
      ended.toISOString(),
    ]);
    const keyPem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----\n`;
    const dir = tempDir('conn-exp-');
    writeFileSync(
      join(dir, 'connector.json'),
      JSON.stringify({
        connectorId: r.connectorId,
        secret: r.secret,
        connectorGroupId: 'cg_hq',
        keyPem,
        certPem: old.toString('pem'),
        certNotAfter: ended.toISOString(),
      }),
    );
    const sent: Record<string, string>[] = [];
    const c = new Connector({
      controlPlaneUrl: 'https://cp.test',
      stateDir: dir,
      log: () => undefined,
      fetchImpl: (async (u: string, i: RequestInit) => {
        const headers = i.headers as Record<string, string>;
        sent.push(headers);
        const x = await h.app.inject({ method: 'POST', url: new URL(u).pathname, payload: String(i.body), headers });
        return new Response(x.body, { status: x.statusCode });
      }) as unknown as typeof fetch,
    });
    await c.ensureRegistered();
    return { c, r, sent, tls: () => (c as unknown as { tls(): object }).tls() };
  };
  it('does not show the expired certificate, and renews with a proof of its key', async () => {
    const { c, r, tls } = await expired();
    expect(tls()).toEqual({});
    expect(reason(await beat(r.secret))).toBe('CONNECTOR_CERTIFICATE_REQUIRED'); // the secret alone is not enough
    expect(await c.renewIfDue()).toBe(true);
    expect(Object.keys(tls())).toEqual(['cert', 'key']);
    const now = (c as unknown as { state: { secret: string; certPem: string } }).state;
    expect((await beat(now.secret, now.certPem)).statusCode).toBe(200);
  });
  it('the proof is for one certificate request and one connector', async () => {
    const a = await expired();
    const b = await expired();
    await b.c.renewIfDue();
    const other = b.sent[0]!;
    const proof = (csr: string) =>
      (a.c as unknown as { renewalProof(c: string): Record<string, string> }).renewalProof(csr);
    const go = async (csr: string, headers: Record<string, string>) =>
      reason(
        await h.app.inject({
          method: 'POST',
          url: '/connector/v1/certificate',
          payload: { csr },
          headers: { authorization: `Bearer ${a.r.secret}`, ...headers },
        }),
      );
    const csr = await makeCsr();
    expect(await go(csr, {})).toBe('CONNECTOR_CERTIFICATE_REQUIRED');
    expect(await go(await makeCsr(), proof(csr))).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    expect(
      await go(csr, {
        'x-dnb-renewal-cert': other['x-dnb-renewal-cert']!,
        'x-dnb-renewal-proof': other['x-dnb-renewal-proof']!,
      }),
    ).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    expect(await go(csr, proof(csr))).toBeUndefined();
  });
});

describe('connector certificates by default (DNB_CONNECTOR_CERT_REQUIRED not set)', () => {
  it("its secret ends 30 days after its certificate: an old copy of a connector's file opens nothing", async () => {
    const d = await createHarness({ clientCertHeader: 'x-client-cert' });
    try {
      const a = new Client(d.app);
      await a.login('admin');
      const t = (await a.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body.token;
      const r = (
        await d.app.inject({
          method: 'POST',
          url: '/connector/v1/register',
          payload: { token: t, csr: await makeCsr() },
        })
      ).json();
      const after = async (days: number) => {
        await d.db.query(`UPDATE connectors SET cert_not_after = now() - make_interval(days => $2) WHERE id = $1`, [
          r.connectorId,
          days,
        ]);
        const x = await d.app.inject({
          method: 'POST',
          url: '/connector/v1/heartbeat',
          payload: { version: '0.1.0' },
          headers: { authorization: `Bearer ${r.secret}` },
        });
        return [x.statusCode, x.json().error?.details?.reason ?? x.json().error?.code];
      };
      expect((await after(29))[0]).toBe(200);
      expect(await after(31)).toEqual([401, 'CONNECTOR_CREDENTIAL_REVOKED']);
    } finally {
      await d.close();
    }
  });
  it('a connector that reaches the API without the ingress (no certificate) still works; a wrong certificate is still refused', async () => {
    const d = await createHarness({ clientCertHeader: 'x-client-cert' });
    try {
      const a = new Client(d.app);
      await a.login('admin');
      const t = (await a.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 2 })).body.token;
      const reg = async () =>
        (
          await d.app.inject({
            method: 'POST',
            url: '/connector/v1/register',
            payload: { token: t, csr: await makeCsr() },
          })
        ).json();
      const r = await reg();
      const other = await reg();
      const hb = (secret: string, cert?: string) =>
        d.app.inject({
          method: 'POST',
          url: '/connector/v1/heartbeat',
          payload: { version: '0.1.0' },
          headers: { authorization: `Bearer ${secret}`, ...(cert ? { 'x-client-cert': hdr(cert) } : {}) },
        });
      expect((await hb(r.secret)).statusCode).toBe(200);
      expect((await hb(r.secret, r.certificate)).statusCode).toBe(200);
      const wrong = await hb(r.secret, other.certificate);
      expect(wrong.statusCode).toBe(401);
      expect(wrong.json().error.details.reason).toBe('CONNECTOR_CERTIFICATE_REJECTED');
    } finally {
      await d.close();
    }
  });
});

describe('connector client', () => {
  it('registers with a CSR, keeps the key local, and renews with a new key and a new secret', async () => {
    const plain = await createHarness(); // no mTLS header: the client logic only
    try {
      await plain.app.listen({ port: 0, host: '127.0.0.1' });
      const a = new Client(plain.app);
      await a.login('admin');
      const t = (await a.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body.token;
      const dir = tempDir('dnb-cc-');
      const c = new Connector({
        controlPlaneUrl: `http://127.0.0.1:${(plain.app.server.address() as AddressInfo).port}`,
        enrollmentToken: t,
        stateDir: dir,
        log: () => undefined,
        pollWaitSeconds: 1,
      });
      await c.start();
      const file = join(dir, 'connector.json');
      const s1 = JSON.parse(readFileSync(file, 'utf8'));
      expect(s1.certPem).toContain('BEGIN CERTIFICATE');
      expect(s1.keyPem).toContain('BEGIN PRIVATE KEY');
      expect(statSync(file).mode & 0o777).toBe(0o600);
      expect(await c.renewIfDue()).toBe(false); // fresh: not due
      // Two thirds of the life gone: due.
      expect(await c.renewIfDue(Date.now() + 5 * 86_400_000)).toBe(true);
      const s2 = JSON.parse(readFileSync(file, 'utf8'));
      expect(s2.secret).not.toBe(s1.secret);
      expect(s2.keyPem).not.toBe(s1.keyPem);
      expect(s2.certPem).not.toBe(s1.certPem);
      expect(await c.heartbeat()).toBe(true);
      // The state folder becomes read-only: a renewal whose credential can't be saved must not be used, or a
      // restart would find a secret on disk that the server has already dropped.
      chmodSync(dir, 0o500);
      try {
        await expect(c.renewIfDue(Date.now(), true)).rejects.toThrow();
        expect(JSON.parse(readFileSync(file, 'utf8')).secret).toBe(s2.secret);
        expect(await c.heartbeat()).toBe(true); // still the saved pair (accepted as the previous one)
      } finally {
        chmodSync(dir, 0o700);
      }
      // That heartbeat told the connector it is on the previous credential: it renews at once, although its
      // certificate is far from due (otherwise it would be locked out when the one-day grace period ends).
      expect(await c.renewIfDue()).toBe(true);
      const s3 = JSON.parse(readFileSync(file, 'utf8'));
      expect(s3.secret).not.toBe(s2.secret);
      expect(await c.heartbeat()).toBe(true);
      expect(await c.renewIfDue()).toBe(false); // back to normal: not due
      c.stop();
      // A restart with the saved state works.
      const again = new Connector({
        controlPlaneUrl: `http://127.0.0.1:${(plain.app.server.address() as AddressInfo).port}`,
        stateDir: dir,
        log: () => undefined,
        pollWaitSeconds: 1,
      });
      await again.ensureRegistered();
      expect(await again.heartbeat()).toBe(true);
    } finally {
      await plain.close();
    }
  });
});

describe('connector over real mutual TLS (a TLS proxy in front)', () => {
  it('presents its certificate on HTTP calls and on the stream channel, and keeps working after a renewal', async () => {
    const https = await import('node:https');
    const http = await import('node:http');
    const net = await import('node:net');
    const mtls = await createHarness({ clientCertHeader: 'x-client-cert', connectorCertRequired: true });
    const { getCACertificates, setDefaultCACertificates } = await import('node:tls');
    const usual = getCACertificates('default');
    let proxy: import('node:https').Server | undefined;
    let c: Connector | undefined;
    try {
      await mtls.app.listen({ port: 0, host: '127.0.0.1' });
      const appPort = (mtls.app.server.address() as AddressInfo).port;
      const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
      const serverCert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: '02',
        name: 'CN=127.0.0.1',
        notBefore: new Date(Date.now() - 60_000),
        notAfter: new Date(Date.now() + 86_400_000),
        keys,
        signingAlgorithm: ALG,
        extensions: [new x509.SubjectAlternativeNameExtension([{ type: 'ip', value: '127.0.0.1' }])],
      });
      setDefaultCACertificates([...usual, serverCert.toString('pem')]); // as NODE_EXTRA_CA_CERTS does for a company's own authority: checked, not switched off
      const keyPem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----\n`;
      const seen: boolean[] = [];
      // Like nginx: ask for a client certificate, verify nothing (optional_no_ca), pass it on in a header it always overwrites.
      const forwardHeaders = (req: import('node:http').IncomingMessage) => {
        const peer = (req.socket as import('node:tls').TLSSocket).getPeerCertificate();
        const headers: Record<string, string | string[] | undefined> = { ...req.headers };
        delete headers['x-client-cert'];
        if (peer?.raw)
          headers['x-client-cert'] = encodeURIComponent(new x509.X509Certificate(peer.raw).toString('pem'));
        seen.push(!!peer?.raw);
        return headers;
      };
      proxy = https.createServer(
        { key: keyPem, cert: serverCert.toString('pem'), requestCert: true, rejectUnauthorized: false },
        (req, res) => {
          const up = http.request(
            { host: '127.0.0.1', port: appPort, method: req.method, path: req.url, headers: forwardHeaders(req) },
            (ur) => {
              res.writeHead(ur.statusCode ?? 502, ur.headers);
              ur.pipe(res);
            },
          );
          up.on('error', () => res.destroy());
          req.pipe(up);
        },
      );
      proxy.on('upgrade', (req, socket, head) => {
        const headers = forwardHeaders(req);
        const up = net.connect(appPort, '127.0.0.1', () => {
          let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
          for (const [k, v] of Object.entries(headers)) for (const one of [v ?? []].flat()) raw += `${k}: ${one}\r\n`;
          up.write(raw + '\r\n');
          up.write(head);
          socket.pipe(up);
          up.pipe(socket);
        });
        up.on('error', () => socket.destroy());
        socket.on('error', () => up.destroy());
      });
      await new Promise<void>((res) => proxy!.listen(0, '127.0.0.1', res));
      const url = `https://127.0.0.1:${(proxy.address() as AddressInfo).port}`;

      const a = new Client(mtls.app);
      await a.login('admin');
      const t = (await a.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body.token;
      c = new Connector({
        controlPlaneUrl: url,
        enrollmentToken: t,
        stateDir: tempDir('dnb-mtls-'),
        log: () => undefined,
        pollWaitSeconds: 1,
      });
      await c.start();
      expect(await c.heartbeat()).toBe(true);
      // Registration had no certificate yet; every later call presented one.
      expect(seen[0]).toBe(false);
      expect(seen.slice(1).every(Boolean)).toBe(true);
      const streamUp = async () => {
        for (let i = 0; i < 50; i++) {
          const n = await mtls.db.one<{ n: number }>(
            `SELECT count(*)::int AS n FROM audit_events WHERE action = 'connector.stream_connected' AND actor_id = $1`,
            [c!.id],
          );
          if (n!.n > 0) return n!.n;
          await new Promise((r) => setTimeout(r, 100));
        }
        return 0;
      };
      expect(await streamUp()).toBeGreaterThan(0);
      // Renewal over mTLS (old certificate), then the NEW certificate is presented.
      expect(await c.renewIfDue(Date.now(), true)).toBe(true);
      expect(await c.heartbeat()).toBe(true);
      const row = await mtls.db.one<{ until: string }>(
        `SELECT prev_valid_until AS until FROM connectors WHERE id = $1`,
        [c.id],
      );
      expect(new Date(row!.until).getTime()).toBeLessThanOrEqual(Date.now() + 5 * 60_000 + 1000); // the new pair was used: the old one expires soon
    } finally {
      c?.stop();
      setDefaultCACertificates(usual);
      await new Promise((res) => (proxy ? proxy.close(() => res(undefined)) : res(undefined)));
      proxy?.closeAllConnections?.();
      await mtls.close();
    }
  });
});

describe('connector client: renewal answers it must handle', () => {
  const withState = () => {
    const dir = tempDir('dnb-cr-');
    writeFileSync(
      join(dir, 'connector.json'),
      JSON.stringify({ connectorId: 'con_x', secret: 'dnbcon_old', connectorGroupId: 'cg_hq' }),
      { mode: 0o600 },
    );
    return dir;
  };
  const answer =
    (status: number, body: object = {}) =>
    async () =>
      new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  it('a rejected certificate is retried later; a revoked credential stops the connector; a server error throws', async () => {
    const logs: string[] = [];
    let revoked = 0;
    const mk = (f: typeof fetch) =>
      new Connector({
        controlPlaneUrl: 'http://127.0.0.1:1',
        stateDir: withState(),
        log: (_l, m) => logs.push(m),
        fetchImpl: f,
        onRevoked: () => {
          revoked++;
        },
      });
    const rejected = mk(
      answer(401, { error: { details: { reason: 'CONNECTOR_CERTIFICATE_REJECTED' } } }) as typeof fetch,
    );
    await rejected.ensureRegistered();
    expect(await rejected.renewIfDue()).toBe(false);
    expect(revoked).toBe(0);
    expect(logs.some((m) => m.includes('rejected this connector'))).toBe(true);
    const gone = mk(answer(401, { error: { details: { reason: 'CONNECTOR_CREDENTIAL_REVOKED' } } }) as typeof fetch);
    await gone.ensureRegistered();
    expect(await gone.renewIfDue()).toBe(false);
    expect(revoked).toBe(1);
    const broken = mk(answer(500) as typeof fetch);
    await broken.ensureRegistered();
    await expect(broken.renewIfDue()).rejects.toThrow(/HTTP 500/);
  });
});
