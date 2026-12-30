/** What DNB and its programs say when settings, keys, providers or servers are wrong. Nothing here may be guessed or passed over. */
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { envFlag, envNumber, loadConfig } from '../../apps/api/src/config.ts';
import { DpopError, verifyProof } from '../../apps/api/src/lib/dpop.ts';
import { openReleases, signReleases } from '../../apps/api/src/lib/releases.ts';
import { assertSafeOutboundUrl, safeFetchJson } from '../../apps/api/src/lib/ssrf.ts';
import { providerFromEnv, VaultTransitProvider } from '../../apps/api/src/services/keys.ts';
import { discover, verifyIdToken } from '../../apps/api/src/services/oidc.ts';
import { parseIdpMetadata, samlFor } from '../../apps/api/src/services/saml.ts';
import { TunnelHub } from '../../apps/api/src/services/tunnel.ts';
import { forgetKeys, trustedClaims } from '../../apps/api/src/services/workloadIdentity.ts';
import { checkUrl, connect } from '../../apps/cli/src/client.ts';
import { Service } from '../../apps/cli/src/service.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { DnbAgent } from '../../docs/examples/dnb-agent.mjs';
import { tempDir } from '../helpers/tmp.ts';

/** A server that answers what the test says: [status, body] for each path. */
let web: Server;
let base = '';
let answers: Record<string, [number, unknown]> = {};
beforeAll(async () => {
  web = createServer((q, r) => {
    const [status, body] = answers[q.url!.split('?')[0]!] ?? [404, {}];
    r.statusCode = status;
    r.setHeader('content-type', 'application/json');
    r.end(typeof body === 'string' ? body : JSON.stringify(body));
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
});
afterAll(() => {
  web.close();
});
afterEach(() => {
  answers = {};
});
/** These settings, for this call only. */
const withEnv = <T>(env: Record<string, string | undefined>, fn: () => T): T => {
  const old = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  const put = (e: Record<string, string | undefined>) => {
    for (const [k, v] of Object.entries(e))
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
  };
  put(env);
  try {
    return fn();
  } finally {
    put(old);
  }
};
const KEY = randomBytes(32).toString('base64');

describe('settings: a wrong one stops the start and is named', () => {
  it('numbers, switches, keys and addresses', () => {
    for (const v of ['ten', '-1', '1.5', '0x'])
      expect(() => withEnv({ DNB_N: v }, () => envNumber('DNB_N', 1)), v).toThrow(/DNB_N must be a whole number/);
    expect(withEnv({ DNB_N: ' ' }, () => envNumber('DNB_N', 7))).toBe(7);
    expect(() => withEnv({ DNB_N: '0' }, () => envNumber('DNB_N', 1, { min: 1 }))).toThrow(/≥ 1/);
    for (const v of ['1', 'yes', 'TRUE'])
      expect(() => withEnv({ DNB_F: v }, () => envFlag('DNB_F')), v).toThrow(/"true" or "false"/);
    expect(withEnv({ DNB_F: 'true' }, () => envFlag('DNB_F'))).toBe(true);
    expect(() => withEnv({ DNB_ENCRYPTION_KEY: Buffer.from('short').toString('base64') }, () => loadConfig())).toThrow(
      /DNB_ENCRYPTION_KEY must be 32 bytes/,
    );
    for (const u of ['ftp://access.example.com', 'access.example.com', 'javascript:alert(1)'])
      expect(() => withEnv({ DNB_ENCRYPTION_KEY: KEY }, () => loadConfig({ publicUrl: u })), u).toThrow(
        /PUBLIC_URL must/,
      );
  });
  it("production starts with everything it needs, and without any one of them it doesn't", () => {
    const good = {
      NODE_ENV: 'production',
      DNB_ENCRYPTION_KEY: KEY,
      DATABASE_URL: 'postgres://x',
      PUBLIC_URL: 'https://access.example.com',
      DNB_APPS_DOMAIN: 'apps.example.net',
      DNB_DEMO_MODE: undefined,
      DNB_SEED: undefined,
      WEB_ORIGIN: undefined,
      DNB_UPDATE_URL: undefined,
    };
    const start = (over: Record<string, string | undefined>) => withEnv({ ...good, ...over }, () => loadConfig());
    expect(start({}).env).toBe('production');
    for (const [over, why] of [
      [{ DNB_ENCRYPTION_KEY: undefined }, /DNB_ENCRYPTION_KEY is required/],
      [{ DATABASE_URL: undefined }, /DATABASE_URL is required/],
      [{ PUBLIC_URL: 'http://access.example.com' }, /https/],
      [{ DNB_UPDATE_URL: 'http://x.test/r.json' }, /DNB_UPDATE_URL must be https/],
      [{ DNB_GEO_DB: 'http://x.test/c.mmdb' }, /DNB_GEO_DB must be https/],
      ...[
        'SESSION_IDLE_MINUTES',
        'SESSION_TTL_MINUTES',
        'DNB_SIGNIN_IP_PER_MINUTE',
        'DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE',
      ].map((k) => [{ [k]: '0' }, new RegExp(k)] as [Record<string, string>, RegExp]),
      [{ DNB_DEMO_MODE: 'true' }, /demo/i],
    ] as [Record<string, string | undefined>, RegExp][])
      expect(() => start(over), JSON.stringify(over)).toThrow(why);
  });
});

describe('the encryption key', () => {
  it('unknown providers, half a Vault, and old keys that are none', () => {
    const p = (env: Record<string, string | undefined>) =>
      withEnv({ DNB_KMS_PROVIDER: undefined, DNB_ENCRYPTION_KEYS_PREVIOUS: undefined, ...env }, () =>
        providerFromEnv(randomBytes(32)),
      );
    expect(p({}).name).toBe('local');
    expect(p({ DNB_ENCRYPTION_KEYS_PREVIOUS: KEY }).name).toBe('local');
    expect(() => p({ DNB_KMS_PROVIDER: 'aws' })).toThrow(/Unknown DNB_KMS_PROVIDER "aws"/);
    expect(() => p({ DNB_KMS_PROVIDER: 'vault-transit', DNB_VAULT_ADDR: 'https://vault' })).toThrow(
      /needs DNB_VAULT_ADDR, DNB_VAULT_TOKEN/,
    );
    expect(() => p({ DNB_ENCRYPTION_KEYS_PREVIOUS: 'abc' })).toThrow(/32-byte base64 keys/);
  });
  it('Vault says no, or something else: never a guess', async () => {
    const v = new VaultTransitProvider({ addr: base, token: 't', key: 'dnb' });
    answers = {
      '/v1/transit/encrypt/dnb': [403, { errors: ['permission denied'] }],
      '/v1/transit/keys/dnb': [200, { data: {} }],
    };
    await expect(v.wrap(randomBytes(32), 'x')).rejects.toThrow(/HTTP 403 permission denied/);
    await expect(v.currentKekId()).rejects.toThrow(/keys\/dnb: HTTP 200/);
    answers['/v1/transit/keys/dnb'] = [503, { errors: ['sealed'] }];
    await expect(v.currentKekId()).rejects.toThrow(/sealed/);
    const sealed = withEnv({ DNB_KMS_PROVIDER: undefined }, () => providerFromEnv(randomBytes(32)));
    await expect(sealed.unwrap('not.sealed', await sealed.currentKekId(), 'x')).rejects.toThrow(/malformed ciphertext/);
    await expect(sealed.unwrap('a.b.c', 'local:other', 'x')).rejects.toThrow(/not configured/);
  });
});

describe('identity providers that answer wrongly', () => {
  const disco = (over: object = {}) => ({
    issuer: base,
    authorization_endpoint: `${base}/auth`,
    token_endpoint: `${base}/token`,
    jwks_uri: `${base}/keys`,
    ...over,
  });
  const at = '/.well-known/openid-configuration';
  it('discovery: incomplete, for somebody else, an error, no JSON, nobody there', async () => {
    for (const k of ['issuer', 'token_endpoint', 'jwks_uri']) {
      answers = { [at]: [200, disco({ [k]: undefined })] };
      await expect(discover(base, true)).rejects.toThrow(`missing "${k}"`);
    }
    answers = { [at]: [200, disco({ issuer: 'https://evil.example' })] };
    await expect(discover(base, true)).rejects.toThrow(/Issuer mismatch/);
    answers = { [at]: [500, { error: 'down' }] };
    await expect(discover(base, true)).rejects.toThrow(/HTTP 500/);
    answers = { [at]: [200, '<html>'] };
    await expect(discover(base, true)).rejects.toThrow(/non-JSON/);
    await expect(discover('http://127.0.0.1:1', true)).rejects.toThrow(/Could not reach/);
    answers = { [at]: [200, disco()] };
    expect((await discover(base, true)).issuer).toBe(base);
  });
  it("tokens that aren't any; names nobody knows", async () => {
    await expect(verifyIdToken('abc', disco(), 'x', 'n', true, { keys: [] })).rejects.toThrow(/Malformed id_token/);
    await expect(assertSafeOutboundUrl('https://no-such-host.invalid', false)).rejects.toThrow(/Could not resolve/);
    await expect(safeFetchJson('https://user:pw@example.com', false)).rejects.toThrow(/must not contain credentials/);
  });
  it('SAML: metadata without a provider, without a certificate, and a provider without either', () => {
    const wrap = (inner: string, id = ' entityID="https://idp"') =>
      `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"${id}>${inner}</EntityDescriptor>`;
    const sso =
      '<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/sso"/>';
    const cert =
      '<KeyDescriptor use="signing"><KeyInfo><X509Data><X509Certificate>AAAA</X509Certificate></X509Data></KeyInfo></KeyDescriptor>';
    expect(() => parseIdpMetadata('<other/>')).toThrow(/No IdP SSO descriptor/);
    expect(() => parseIdpMetadata(wrap(''))).toThrow(/No IdP SSO descriptor/);
    for (const inner of [sso, cert])
      expect(() => parseIdpMetadata(wrap(`<IDPSSODescriptor>${inner}</IDPSSODescriptor>`))).toThrow(
        /must contain the entity ID/,
      );
    expect(() => parseIdpMetadata(wrap(`<IDPSSODescriptor>${cert}${sso}</IDPSSODescriptor>`, ''))).toThrow(
      /must contain the entity ID/,
    );
    expect(parseIdpMetadata(wrap(`<IDPSSODescriptor>${cert}${sso}</IDPSSODescriptor>`))).toEqual({
      entityId: 'https://idp',
      ssoUrl: 'https://idp/sso',
      certs: ['AAAA'],
    });
    expect(() =>
      samlFor({} as never, {} as never, { id: 'x', saml_sso_url: null, saml_idp_cert: null } as never, {} as never),
    ).toThrow(/missing its SSO URL or signing certificate/);
  });
  it('platforms of jobs: another issuer, no keys, nobody there; and no second question within a minute', async () => {
    const ask = () =>
      trustedClaims({ issuer: base, subject: 'x', claims: {} } as never, 'a.b.c', {
        audiences: ['me'],
        allowPrivate: true,
      });
    for (const [a, why] of [
      [{ [at]: [200, { issuer: 'https://evil', jwks_uri: `${base}/keys` }] }, /says it is another issuer/],
      [{ [at]: [200, { issuer: base, jwks_uri: `${base}/keys` }], '/keys': [200, {}] }, /shows no keys/],
      [{}, /could not be fetched/],
    ] as [typeof answers, RegExp][]) {
      forgetKeys();
      answers = a;
      await expect(ask()).rejects.toThrow(why);
    }
    answers = { [at]: [200, { issuer: base, jwks_uri: `${base}/keys` }], '/keys': [200, { keys: [] }] };
    await expect(ask()).rejects.toThrow(/could not be fetched/);
    forgetKeys();
  });
});

describe('signed files and proofs', () => {
  it("release files: the right one opens; another kind of key, a changed text, and a format from the future don't", () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ed = generateKeyPairSync('ed25519');
    const pub = ed.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    const source = {
      format: 1,
      minimumSupported: '0.1.0',
      releases: [{ version: '0.1.0', date: '2026-12-25', notes: [] }],
      advisories: [],
    };
    const file = signReleases(source, ed.privateKey);
    expect(openReleases(file, [pub]).minimumSupported).toBe('0.1.0');
    expect(() => signReleases(source, rsa.privateKey)).toThrow(/must be an Ed25519 key/);
    expect(() => openReleases(file)).toThrow(/signature of this release file is not valid/);
    expect(() => openReleases(file.replace('0.1.0', '0.0.9'), [pub])).toThrow(/signature/);
    const payload = JSON.stringify({ format: 2 });
    const later = JSON.stringify({
      payload,
      signature: sign(null, Buffer.from(`dnb-releases-v1\n${payload}`), ed.privateKey).toString('base64'),
    });
    expect(() => openReleases(later, [pub])).toThrow(/newer format. Upgrade DNB/);
    for (const bad of ['', '{}', '{"payload":1}']) expect(() => openReleases(bad, [pub])).toThrow(/not a release file/);
  });
  it('proofs of a key: half a key, another curve', () => {
    const proof = (jwk: object, alg = 'ES256') =>
      `${Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg, jwk })).toString('base64url')}.${Buffer.from(JSON.stringify({ jti: 'x'.repeat(20), htm: 'GET', htu: 'https://x/', iat: Math.floor(Date.now() / 1000) })).toString('base64url')}.AAAA`;
    const check = (p: string) => () => verifyProof(p, { method: 'GET', urls: ['https://x/'] } as never);
    expect(check(proof({ kty: 'EC', crv: 'P-256', x: 'AAAA' }))).toThrow(/incomplete/);
    const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ format: 'jwk' });
    expect(check(proof(p384))).toThrow(/ES256 needs a P-256 key/);
    expect(check(proof({ kty: 'OKP', crv: 'X25519', x: 'AAAA' }, 'EdDSA'))).toThrow(/EdDSA needs a Ed25519 key/);
    expect(check(proof(p384))).toThrow(DpopError);
  });
});

describe('the programs', () => {
  it("dnb: only over https, a refusal in the server's words, and three tries for the code", async () => {
    expect(() => checkUrl('http://access.example.com')).toThrow(/must use https/);
    expect(checkUrl('http://localhost:8080').port).toBe('8080');
    const run = (ask: () => Promise<string>) =>
      connect({ url: base, alias: 'x', localPort: 0, show: () => undefined, ask });
    answers = { '/api/tunnel/start': [404, { error: { message: 'No such app\u001b[2J' } }] };
    await expect(run(() => Promise.resolve('x'))).rejects.toThrow('No such app [2J');
    answers = {};
    await expect(run(() => Promise.resolve('x'))).rejects.toThrow(/HTTP 404/);
    let asked = 0;
    answers = {
      '/api/tunnel/start': [200, { url: 'https://x/portal' }],
      '/api/tunnel/exchange': [401, { error: { code: 'INVALID_CREDENTIALS', message: 'This code is not right' } }],
    };
    await expect(
      run(() => {
        asked++;
        return Promise.resolve('AAAAA-BBBBB');
      }),
    ).rejects.toThrow(/not right/);
    expect(asked).toBe(3);
  });
  it('dnb in a job, and the example for agents: no token, and why', async () => {
    const job = new Service({ url: base, clientId: 'zag_x', env: { DNB_ID_TOKEN: 'a.b.c' } });
    answers = {
      '/oauth2/token': [401, { error: 'invalid_client', error_description: 'The token is for another job' }],
    };
    await expect(job.access()).rejects.toThrow(/another job/);
    answers = { '/oauth2/token': [502, 'x'] };
    await expect(job.access()).rejects.toThrow(/HTTP 502/);
    // Kept while it lives; after DNB refused it, the next connection gets a new one.
    answers = { '/oauth2/token': [200, { access_token: 'one', expires_in: 900 }] };
    expect(await job.access()).toBe('one');
    answers = { '/oauth2/token': [200, { access_token: 'two', expires_in: 900 }] };
    expect(await job.access()).toBe('one');
    job.forget();
    expect(await job.access()).toBe('two');
    answers = { '/oauth2/token': [401, { error_description: 'Unknown client or wrong secret.' }] };
    await expect(new DnbAgent({ url: base, clientId: 'x', clientSecret: 'y' }).fetch(`${base}/api`)).rejects.toThrow(
      /No token: Unknown client/,
    );
  });
  it('the connector: without a token, and with one that is refused, it keeps nothing', async () => {
    const c = (enrollmentToken?: string) =>
      new Connector({
        controlPlaneUrl: base,
        enrollmentToken,
        stateDir: tempDir('dnbc-'),
        log: () => undefined,
        allowInsecure: true,
      });
    await expect(c().ensureRegistered()).rejects.toThrow(/No saved credential and no enrollment token/);
    answers = { '/connector/v1/register': [401, { error: { message: 'Token expired' } }] };
    await expect(c('dnbe_x').ensureRegistered()).rejects.toThrow('Registration failed: Token expired');
    answers = { '/connector/v1/register': [201, {}] };
    await expect(c('dnbe_x').ensureRegistered()).rejects.toThrow('Registration failed: HTTP 201');
  });
  it('the device agent: an answer that is incomplete, or holds no certificate, changes nothing', async () => {
    const facts = {
      hostname: 'pc',
      osType: 'linux',
      osVersion: '1',
      diskEncrypted: true,
      edrRunning: true,
      firewallEnabled: true,
      evidence: {},
    } as never;
    for (const [answer, why] of [
      [{ deviceId: 'dev_1' }, /answer is incomplete/],
      [{ deviceId: 'dev_1', agentToken: 't', certificate: 'none' }, /holds no certificate. Nothing was changed/],
    ] as [object, RegExp][]) {
      const dir = tempDir('dnba-');
      const a = new DeviceAgent({ stateDir: dir, log: () => undefined, collect: () => Promise.resolve(facts) });
      answers = {
        '/api/device-agent/start': [200, { url: 'https://x' }],
        '/api/device-agent/enroll': [201, answer],
        '/api/device-agent/redeem': [201, answer],
      };
      await a.beginEnroll(base);
      await expect(a.enroll(base, 'AAAAA-BBBBB', undefined, { browserCert: false })).rejects.toThrow(why);
      expect(existsSync(join(dir, 'state.json'))).toBe(false);
    }
  });
});

describe('jobs for connectors', () => {
  it('nobody there: said soon, and at another replica at once', async () => {
    const hub = new TunnelHub();
    const job = { kind: 'probe', appId: 'a', host: 'x', port: 1 } as never;
    await expect(hub.dispatch('g', job, 3000, { localOnly: true })).rejects.toThrow(/no connector is waiting here/);
    await expect(hub.dispatch('g', job, 10_000)).rejects.toThrow(/no connector is asking/);
    const other = new TunnelHub();
    other.forwarder = () => new Promise((r) => setTimeout(() => r(null), 30));
    await expect(other.dispatch('g', job, 10)).rejects.toThrow(/did not respond in time/);
  });
});
