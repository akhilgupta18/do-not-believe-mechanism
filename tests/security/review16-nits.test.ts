/**
 * The small findings of the 2026-12-15 review that the six fix steps didn't cover. Each test is the finding's
 * scenario, which worked (wrongly) before.
 */
import { createServer, type Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { evaluateAgent, type Policy } from '@dnb/policy';
import { discover } from '../../apps/api/src/services/oidc.ts';
import { isFederatedEmail, federatedName } from '../../apps/api/src/services/federation.ts';
import { parseIdpMetadata } from '../../apps/api/src/services/saml.ts';
import { redact } from '../../apps/api/src/lib/audit.ts';
import { buildOpenApi } from '../../apps/api/src/lib/http.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
let token = '';
const T = 'tnt_demo0000000000000000000000000';
const scim = (method: string, url: string, body?: unknown) =>
  h.app
    .inject({
      method: method as 'GET',
      url: `/scim/v2${url}`,
      payload: body === undefined ? undefined : JSON.stringify(body),
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
    })
    .then((r) => ({ status: r.statusCode, body: r.body ? r.json() : undefined }));
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000 });
  admin = new Client(h.app);
  await admin.login('admin');
  token = (await admin.post('/api/scim-tokens', { name: 'Okta' })).body.token;
});
afterAll(async () => {
  await h?.close();
});

describe('sign-in providers', () => {
  let idp: Server;
  let endpoint = '';
  beforeAll(async () => {
    idp = createServer((_q, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          issuer: `http://127.0.0.1:${(idp.address() as { port: number }).port}`,
          authorization_endpoint: endpoint,
          token_endpoint: 'https://x/t',
          jwks_uri: 'https://x/j',
        }),
      );
    });
    await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
  });
  afterAll(() => {
    idp?.close();
  });
  it('a sign-in address that is not https (javascript:, data:) is refused at discovery', async () => {
    const issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
    endpoint = 'javascript:alert(document.cookie)//';
    await expect(discover(issuer, true)).rejects.toThrow(/must be an https address/);
    endpoint = `${issuer}/authorize`; // http only for private test providers
    await expect(discover(issuer, true)).resolves.toMatchObject({ authorization_endpoint: endpoint });
  });

  it('names and addresses from a provider meet the rules invitations and SCIM apply', () => {
    expect(isFederatedEmail('anna@corp.test')).toBe(true);
    for (const bad of [
      'anna@corp.test\r\nx-dnb-user: admin',
      'anna corp@corp.test',
      'anna@@corp.test',
      `${'a'.repeat(250)}@corp.test`,
      'anna',
    ])
      expect(isFederatedEmail(bad), bad).toBe(false);
    expect(federatedName('Anna\r\nX-Injected: 1\u0000 Miller')).toBe('Anna X-Injected: 1 Miller');
    expect(federatedName('x'.repeat(300))).toHaveLength(120);
  });

  it('SAML metadata: two certificate blocks both count; a provider offering only HTTP-POST is refused with the reason', () => {
    const cert = (c: string) => `<ds:X509Data><ds:X509Certificate>${c}</ds:X509Certificate></ds:X509Data>`;
    const md = (
      sso: string,
      keyInfo: string,
    ) => `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example/x"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:KeyDescriptor use="signing"><ds:KeyInfo>${keyInfo}</ds:KeyInfo></md:KeyDescriptor>${sso}</md:IDPSSODescriptor></md:EntityDescriptor>`;
    const redirect =
      '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/>';
    const post =
      '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/post"/>';
    expect(parseIdpMetadata(md(redirect + post, cert('OLDCERT') + cert('NEWCERT'))).certs).toEqual([
      'OLDCERT',
      'NEWCERT',
    ]);
    expect(parseIdpMetadata(md(post + redirect, cert('ONE'))).ssoUrl).toBe('https://idp.example/sso');
    expect(() => parseIdpMetadata(md(post, cert('ONE')))).toThrow(/only with HTTP-POST/);
  });
});

describe('SCIM', () => {
  let uid = '';
  it('one name part alone keeps the name; null and empty values are never stored as names; externalId can be removed', async () => {
    const u = await scim('POST', '/Users', {
      userName: 'anna@corp.test',
      name: { givenName: 'Anna', familyName: 'Miller' },
      externalId: 'ext-1',
      active: true,
    });
    expect(u.status).toBe(201);
    uid = u.body.id;
    const name = async () =>
      (await h.db.one<{ display_name: string; scim_external_id: string | null }>(
        `SELECT display_name, scim_external_id FROM users WHERE id = $1`,
        [uid],
      ))!;
    expect((await name()).display_name).toBe('Anna Miller');
    expect(
      (
        await scim('PATCH', `/Users/${uid}`, {
          schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
          Operations: [{ op: 'replace', path: 'name.familyName', value: 'Smith' }],
        })
      ).status,
    ).toBe(200);
    expect((await name()).display_name).toBe('Anna Miller');
    await scim('PATCH', `/Users/${uid}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'replace', value: { name: { givenName: 'Anna', familyName: 'Smith' } } }],
    });
    expect((await name()).display_name).toBe('Anna Smith');
    await scim('PATCH', `/Users/${uid}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [
        { op: 'replace', path: 'displayName', value: null },
        { op: 'replace', path: 'name.formatted', value: '' },
      ],
    });
    expect((await name()).display_name).toBe('Anna Smith');
    await scim('PATCH', `/Users/${uid}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'replace', path: 'externalId', value: null }],
    });
    expect((await name()).scim_external_id).toBeNull();
  });

  it('the audit log names whose membership provisioning changed, also without a path', async () => {
    const g = await scim('POST', '/Groups', { displayName: 'prod-db', members: [{ value: uid }] });
    expect(g.status).toBe(201);
    let ev = await h.db.one<{ details: { userIds: string[] } }>(
      `SELECT details FROM audit_events WHERE action = 'scim.group_created' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.details.userIds).toEqual([uid]);
    const other = (await scim('POST', '/Users', { userName: 'ben@corp.test', displayName: 'Ben', active: true })).body
      .id as string;
    await scim('PATCH', `/Groups/${g.body.id}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [
        { op: 'add', value: { members: [{ value: other }] } },
        { op: 'remove', path: `members[value eq "${uid}"]` },
      ],
    });
    ev = await h.db.one(
      `SELECT details FROM audit_events WHERE action = 'scim.group_updated' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.details).toMatchObject({ added: 1, removed: 1, addedUserIds: [other], removedUserIds: [uid] });
    await scim('PUT', `/Groups/${g.body.id}`, { displayName: 'prod-db', members: [{ value: uid }, { value: other }] });
    ev = await h.db.one(
      `SELECT details FROM audit_events WHERE action = 'scim.group_updated' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.details).toMatchObject({ added: 1, removed: 0, addedUserIds: [uid] });
  });

  it("deactivation forgets the person's known browsers, like disabling, deleting and revoking a passkey", async () => {
    await h.db.query(
      `INSERT INTO sign_in_browsers (tenant_id, user_id, token_hash, expires_at) VALUES ($1, $2, 'h1', now() + interval '1 day'), ($1, 'usr_bob', 'h2', now() + interval '1 day'), ($1, 'usr_erin', 'h3', now() + interval '1 day')`,
      [T, uid],
    );
    const known = async (u: string) =>
      (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM sign_in_browsers WHERE user_id = $1`, [u]))!.n;
    await scim('PATCH', `/Users/${uid}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'replace', path: 'active', value: false }],
    });
    expect(await known(uid)).toBe(0);
    expect((await admin.req('PATCH', '/api/users/usr_bob', { status: 'disabled' })).status).toBe(200);
    expect(await known('usr_bob')).toBe(0);
    await admin.req('PATCH', '/api/users/usr_bob', { status: 'active' });
    expect((await admin.req('DELETE', '/api/users/usr_erin')).status).toBe(200);
    expect(await known('usr_erin')).toBe(0);
  });
});

describe('console answers', () => {
  it('an invitation naming a group twice works; claiming a verified domain again says it is verified, with no new claim', async () => {
    const grp = (await h.db.one<{ id: string }>(`SELECT id FROM groups WHERE tenant_id = $1 LIMIT 1`, [T]))!.id;
    const r = await admin.post('/api/users/invite', {
      email: 'twice@corp.test',
      displayName: 'Twice',
      groupIds: [grp, grp],
    });
    expect(r.status, r.text).toBe(201);
    await h.db.query(
      `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at) VALUES ($1, 'verified-corp.test', 'tok', now())`,
      [T],
    );
    const claims = async () =>
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE action = 'tenant.domain_claimed' AND target_label = 'verified-corp.test'`,
      ))!.n;
    const again = await admin.post('/api/settings/domains', { domain: 'verified-corp.test' });
    expect(again.status).toBe(200);
    expect(again.body.verified).toBe(true);
    expect(await claims()).toBe(0);
    expect((await admin.post('/api/settings/domains', { domain: 'new-corp.test' })).status).toBe(201);
  });

  it('a key rotation with one unreadable secret still rotates the rest, says so and is audited', async () => {
    await h.db.query(`UPDATE audit_sinks SET signing_secret_enc = 'v2:broken' WHERE tenant_id = $1`, [T]);
    await h.db.query(
      `INSERT INTO audit_sinks (id, tenant_id, name, url, format, enabled, signing_secret_enc) VALUES ('snk_broken', $1, 'Broken', 'https://siem.example.com/x', 'json', false, 'v2:broken')`,
      [T],
    );
    const r = await admin.post('/api/settings/encryption/rotate');
    expect(r.status, r.text).toBe(200);
    expect(r.body.unreadable).toBeGreaterThanOrEqual(1);
    const ev = await h.db.one<{ result: string; reason: string }>(
      `SELECT result, reason FROM audit_events WHERE action = 'tenant.key_rotated' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev).toMatchObject({ result: 'failure' });
    expect(ev!.reason).toMatch(/could not be decrypted/);
    await h.db.query(`DELETE FROM audit_sinks WHERE id = 'snk_broken'`);
  });

  it('emergency mode ended by removing eligibility sends the same "ended" event as ending it by hand', async () => {
    await h.db.query(
      `UPDATE applications SET emergency_eligible = true, emergency_until = now() + interval '1 hour', emergency_reason = 'IdP outage drill', emergency_started_at = now() WHERE id = 'app_payroll'`,
    );
    expect((await admin.req('PUT', '/api/apps/app_payroll/emergency/eligible', { eligible: false })).status).toBe(200);
    const ev = await h.db.one<{ reason: string }>(
      `SELECT reason FROM audit_events WHERE action = 'app.emergency_mode_ended' AND target_id = 'app_payroll' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.reason).toMatch(/no longer eligible/);
  });

  it("the API description says device-agent routes take the agent's bearer token", () => {
    const doc = buildOpenApi('https://dnb.example') as {
      paths: Record<string, Record<string, { security?: unknown }>>;
      components: { securitySchemes: Record<string, unknown> };
    };
    expect(doc.paths['/api/device-agent/checkin']!.post!.security).toEqual([{ deviceBearer: [] }]);
    expect(doc.components.securitySchemes.deviceBearer).toMatchObject({ type: 'http', scheme: 'bearer' });
  });
});

describe('the rest', () => {
  it('audit masking reaches every depth: deeper than the limit the branch is left out, never kept unmasked', () => {
    let deep: Record<string, unknown> = { password: 'hunter2', note: 'ok' };
    for (let i = 0; i < 30; i++) deep = { level: deep };
    expect(JSON.stringify(redact(deep))).not.toContain('hunter2');
    expect(
      JSON.stringify(redact({ a: { b: { c: { d: { e: { f: { g: { clientSecret: 's3cret' } } } } } } } })),
    ).not.toContain('s3cret');
  });

  it('an agent without any policy for an app hears "not entitled" first, even for an unpublished or unreachable app', () => {
    const allow: Policy = {
      id: 'p',
      name: 'Bot → wiki',
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 100,
      subjects: { agents: ['agt_1'] },
      targets: { applications: ['app_wiki'] },
      conditions: {},
    };
    const ctx = (app: string, published: boolean, healthy: boolean) => ({
      agent: { id: 'agt_1', name: 'Bot', disabled: false },
      application: { id: app, name: app, sensitivity: 'low' as const, published, connectorHealthy: healthy },
      action: 'read' as const,
      network: { ip: '10.0.0.1' },
      method: 'GET',
      path: '/',
    });
    expect(evaluateAgent([allow], ctx('app_secret', false, true) as never).code).toBe('NOT_ENTITLED');
    expect(evaluateAgent([allow], ctx('app_secret', true, false) as never).code).toBe('NOT_ENTITLED');
    expect(evaluateAgent([allow], ctx('app_wiki', false, true) as never).code).toBe('APP_NOT_PUBLISHED'); // its own app: the real reason
  });
});

describe('headers a client could forge', () => {
  it('client-address and host override headers never reach the app as sent', async () => {
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    fc.start();
    try {
      const c = new Client(h.app);
      await c.login('alice');
      await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
      expect((await c.openApp('app_grafana')).page?.status).toBe(200);
      const forged = {
        'x-remote-ip': '10.9.9.9',
        'x-remote-addr': '10.9.9.9',
        'x-originating-ip': '10.9.9.9',
        'x-host': 'admin.internal',
        'x-original-host': 'admin.internal',
      };
      expect((await c.req('GET', '/dash', undefined, { host: 'grafana.apps.localhost:8080', ...forged })).status).toBe(
        200,
      );
      const sent = fc.served.at(-1)!.headers ?? {};
      for (const k of Object.keys(forged)) expect(sent[k], k).toBeUndefined();
    } finally {
      fc.stop();
    }
  });
});

describe("the review's open questions", () => {
  it('metrics, /internal and /tls/ask refuse anything a proxy relayed, however the proxy marks it', async () => {
    for (const relay of [
      { 'x-forwarded-for': '1.2.3.4' },
      { forwarded: 'for=1.2.3.4' },
      { via: '1.1 edge' },
      { 'x-real-ip': '1.2.3.4' },
    ]) {
      for (const url of ['/metrics', '/tls/ask?domain=wiki.apps.localhost']) {
        const r = await h.app.inject({ method: 'GET', url, headers: relay, remoteAddress: '10.0.0.5' });
        expect(r.statusCode, `${url} ${JSON.stringify(relay)}`).toBe(404);
      }
    }
    // The real address, and a call that gets further without the mark (to the signature check), so that 404 means "relayed".
    const internal = (headers: Record<string, string>) =>
      h.app
        .inject({
          method: 'POST',
          url: '/internal/v1/dispatch',
          payload: '{}',
          remoteAddress: '10.0.0.5',
          headers: { 'content-type': 'application/json', ...headers },
        })
        .then((r) => r.statusCode);
    for (const relay of [
      { 'x-forwarded-for': '1.2.3.4' },
      { forwarded: 'for=1.2.3.4' },
      { via: '1.1 edge' },
      { 'x-real-ip': '1.2.3.4' },
    ])
      expect([relay, await internal(relay as never)]).toEqual([relay, 404]);
    expect(await internal({})).not.toBe(404);
    expect((await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.5' })).statusCode).toBe(200); // a direct in-cluster scrape
  });

  it('connector and device routes check the credential before reading the body: no credential, no parsing', async () => {
    const big = JSON.stringify({ ok: true, bodyB64: 'A'.repeat(5 * 1024 * 1024) });
    for (const url of ['/connector/v1/respond/job_x', '/connector/v1/heartbeat', '/api/device-agent/checkin']) {
      const r = await h.app.inject({
        method: 'POST',
        url,
        payload: big,
        headers: { 'content-type': 'application/json', authorization: 'Bearer nope' },
      });
      expect(r.statusCode, url).toBe(401);
      expect(r.json().error.code).toBe('UNAUTHENTICATED');
    }
    // A bad body with no credential says "unauthenticated", not which fields are wrong.
    expect(
      (await h.app.inject({ method: 'POST', url: '/api/device-agent/checkin', payload: { nonsense: 1 } })).statusCode,
    ).toBe(401);
  });

  it("demo helpers don't exist outside demo mode", async () => {
    const prod = await createHarness({ demoMode: false });
    try {
      for (const url of [
        '/api/dev/mfa-code?email=admin@demo.dnb.local',
        '/api/dev/identity-code?email=admin@demo.dnb.local',
      ])
        expect((await prod.app.inject({ method: 'GET', url })).statusCode, url).toBe(404);
    } finally {
      await prod.close();
    }
  });
});
