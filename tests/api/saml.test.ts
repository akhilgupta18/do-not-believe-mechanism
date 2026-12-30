import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { SignedXml } from 'xml-crypto';
import { Client, createHarness, type Harness, DEMO_DOMAIN } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
let idpId = '';
const ACS = 'http://localhost:8080/api/auth/saml/acs';
const IDP_ENTITY = 'https://idp.example.test/saml';

function keypair(cn: string) {
  const dir = tempDir('saml-');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      join(dir, 'k.pem'),
      '-out',
      join(dir, 'c.pem'),
      '-subj',
      `/CN=${cn}`,
      '-days',
      '2',
    ],
    { stdio: 'ignore' },
  );
  return { key: readFileSync(join(dir, 'k.pem'), 'utf8'), cert: readFileSync(join(dir, 'c.pem'), 'utf8') };
}
const idpKeys = keypair('idp.example.test');
const attackerKeys = keypair('evil.example');

const iso = (offsetMs = 0) => new Date(Date.now() + offsetMs).toISOString();
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');

function assertion(o: {
  inResponseTo?: string;
  nameId: string;
  email: string;
  groups?: string[];
  audience?: string;
  notOnOrAfter?: string;
  authnContext?: string;
}) {
  const irt = o.inResponseTo ? ` InResponseTo="${o.inResponseTo}"` : '';
  return (
    `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a${Math.random().toString(16).slice(2)}" Version="2.0" IssueInstant="${iso()}">` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">${esc(o.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData${irt} NotOnOrAfter="${o.notOnOrAfter ?? iso(300_000)}" Recipient="${ACS}"/></saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${iso(-60_000)}" NotOnOrAfter="${o.notOnOrAfter ?? iso(300_000)}"><saml:AudienceRestriction><saml:Audience>${o.audience ?? `http://localhost:8080/api/auth/saml/${idpId}`}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${iso()}" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>${o.authnContext ?? 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>${esc(o.email)}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="displayName"><saml:AttributeValue>Sam L</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="groups">${(o.groups ?? []).map((g) => `<saml:AttributeValue>${esc(g)}</saml:AttributeValue>`).join('')}</saml:Attribute></saml:AttributeStatement>` +
    `</saml:Assertion>`
  );
}

function signAssertion(xml: string, key: string, cert: string) {
  const sig = new SignedXml({
    privateKey: key,
    publicCert: cert,
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  sig.addReference({
    xpath: "//*[local-name(.)='Assertion']",
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
  });
  sig.computeSignature(xml, {
    location: { reference: "//*[local-name(.)='Assertion']/*[local-name(.)='Issuer']", action: 'after' },
  });
  return sig.getSignedXml();
}

function response(signedAssertion: string, inResponseTo?: string) {
  const irt = inResponseTo ? ` InResponseTo="${inResponseTo}"` : '';
  const xml =
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r${Math.random().toString(16).slice(2)}" Version="2.0" IssueInstant="${iso()}" Destination="${ACS}"${irt}>` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${signedAssertion}</samlp:Response>`;
  return Buffer.from(xml).toString('base64');
}

/** SP-initiated start → the AuthnRequest ID we must answer. */
async function start(c: Client, test = false) {
  const r = await c.get(`/api/auth/saml/${idpId}/start${test ? '?test=1' : ''}`);
  expect(r.status, r.text).toBe(302);
  const u = new URL(String(r.headers.location));
  const req = inflateRawSync(Buffer.from(u.searchParams.get('SAMLRequest')!, 'base64')).toString('utf8');
  expect(u.searchParams.get('RelayState')).toBe(idpId);
  return /ID="([^"]+)"/.exec(req)![1]!;
}

/** The IdP's auto-submitting form: the browser sends its cookies: the SAML binding cookie (SameSite=None), but not the console's session (SameSite=Lax). */
async function post(c: Client, samlResponse: string, relay = idpId) {
  const cookie = c.cookieHeader();
  const r = await h.app.inject({
    method: 'POST',
    url: '/api/auth/saml/acs',
    payload: new URLSearchParams({ SAMLResponse: samlResponse, RelayState: relay }).toString(),
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      origin: 'https://idp.example.test',
      ...(cookie
        ? {
            cookie: cookie
              .split('; ')
              .filter((x) => !x.startsWith('dnb_session='))
              .join('; '),
          }
        : {}),
    },
  });
  for (const sc of ([] as string[]).concat((r.headers['set-cookie'] as string[]) ?? [])) {
    const [kv] = sc.split(';');
    const i = kv!.indexOf('=');
    c.cookies.set(kv!.slice(0, i), kv!.slice(i + 1));
  }
  return { status: r.statusCode, location: decodeURIComponent(String(r.headers.location ?? '')) };
}

beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
  const admin = new Client(h.app);
  await admin.login('admin');
  const r = await admin.post('/api/identity-providers', {
    name: 'Corp SAML',
    kind: 'saml',
    samlSsoUrl: 'https://idp.example.test/sso',
    samlIdpEntityId: IDP_ENTITY,
    samlCert: idpKeys.cert,
    groupMappings: [{ claim: 'eng', groupId: 'grp_engineering' }],
  });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  idpId = r.body.id;
  expect(r.body.acsUrl).toBe(ACS);
  // admin test login → enable
  const c = new Client(h.app);
  await c.login('admin');
  const id = await start(c, true);
  const t = await post(
    c,
    response(
      signAssertion(
        assertion({ inResponseTo: id, nameId: 'probe', email: 'probe@corp.test', groups: ['eng'] }),
        idpKeys.key,
        idpKeys.cert,
      ),
      id,
    ),
  );
  expect(t.location).toBe(`http://localhost:5173/admin/identity-providers/${idpId}?test=success`);
  expect((await admin.patch(`/api/identity-providers/${idpId}`, { enabled: true })).status).toBe(200);
});
afterAll(async () => {
  await h?.close();
});

describe('SAML 2.0 sign-in', () => {
  it('a new sign-in takes the place of the one the browser had', async () => {
    const c = new Client(h.app);
    const signIn = async (name: string) => {
      const id = await start(c);
      await post(
        c,
        response(
          signAssertion(
            assertion({ inResponseTo: id, nameId: name, email: `${name}@corp.test`, groups: [] }),
            idpKeys.key,
            idpKeys.cert,
          ),
          id,
        ),
      );
      return c.cookies.get('dnb_session')!;
    };
    const first = await signIn('twice-a');
    const second = await signIn('twice-b');
    expect(second).not.toBe(first);
    const who = async (token: string) =>
      (await h.app.inject({ method: 'GET', url: '/api/auth/session', cookies: { dnb_session: token } })).json().user
        ?.email ?? null;
    expect([await who(first), await who(second)]).toEqual([null, 'twice-b@corp.test']);
  });
  it('signed assertion → session with mapped groups and authn-context strength; providers list includes SAML', async () => {
    const c = new Client(h.app);
    const id = await start(c);
    const r = await post(
      c,
      response(
        signAssertion(
          assertion({
            inResponseTo: id,
            nameId: 'sam-001',
            email: 'Sam.L@corp.test',
            groups: ['eng', 'other'],
            authnContext: 'http://schemas.microsoft.com/claims/multipleauthn',
          }),
          idpKeys.key,
          idpKeys.cert,
        ),
        id,
      ),
    );
    expect(r.location).toBe('http://localhost:5173/');
    const s = (await c.get('/api/auth/session')).body.user;
    expect(s).toMatchObject({ email: 'sam.l@corp.test', authStrength: 'mfa', roles: ['user'] });
    const groups = await h.db.query<{ group_id: string }>(
      `SELECT group_id FROM group_memberships m JOIN users u ON u.id = m.user_id WHERE u.email = 'sam.l@corp.test'`,
    );
    expect(groups.map((g) => g.group_id)).toEqual(['grp_engineering']);
    const providers = (await new Client(h.app).get('/api/auth/providers')).body.providers;
    expect(providers).toContainEqual(
      expect.objectContaining({ kind: 'saml', startUrl: `/api/auth/saml/${idpId}/start` }),
    );
  });

  it('refuses a valid response posted by a browser that did not start the sign-in (login CSRF)', async () => {
    const attacker = new Client(h.app);
    const id = await start(attacker); // attacker starts a sign-in for THEIR account and keeps the response
    const resp = response(
      signAssertion(
        assertion({ inResponseTo: id, nameId: 'attacker-1', email: 'attacker@corp.test' }),
        idpKeys.key,
        idpKeys.cert,
      ),
      id,
    );
    const victim = new Client(h.app);
    await victim.get('/api/auth/session');
    const r = await post(victim, resp); // auto-submitted from the attacker's page in the victim's browser
    expect(r.location).toMatch(/error=sso_expired$/);
    expect((await victim.get('/api/auth/session')).body.user).toBeNull();
    // The binding cookie is SameSite=None (cross-site POST from the IdP), HttpOnly and Secure.
    const raw = await h.app.inject({ method: 'GET', url: `/api/auth/saml/${idpId}/start` });
    const sc = ([] as string[]).concat(raw.headers['set-cookie'] as string[]).find((x) => x.startsWith('dnb_saml='))!;
    expect(sc).toMatch(/HttpOnly/);
    expect(sc).toMatch(/SameSite=None/);
    expect(sc).toMatch(/Secure/);
    expect(sc).toMatch(/Path=\/;/);
  });

  it("an answer to one provider's request is not taken for another's, although the same company signs both", async () => {
    const other = `idp_${'b'.repeat(32)}`;
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, saml_sso_url, saml_idp_entity_id, saml_idp_cert) SELECT $1, tenant_id, 'Second', 'saml', true, saml_sso_url, saml_idp_entity_id, saml_idp_cert FROM identity_providers WHERE id = $2`,
      [other, idpId],
    );
    const c = new Client(h.app);
    const id = await start(c);
    const r = await post(
      c,
      response(
        signAssertion(
          assertion({
            inResponseTo: id,
            nameId: 'mix',
            email: 'mix@corp.test',
            audience: `http://localhost:8080/api/auth/saml/${other}`,
          }),
          idpKeys.key,
          idpKeys.cert,
        ),
        id,
      ),
      other,
    );
    expect(r.location).toMatch(/error=/);
    expect((await c.get('/api/auth/session')).body.user).toBeNull();
    await h.db.query(`DELETE FROM identity_providers WHERE id = $1`, [other]);
  });
  it('rejects a tampered assertion (email changed after signing)', async () => {
    const c = new Client(h.app);
    const id = await start(c);
    const signed = signAssertion(
      assertion({ inResponseTo: id, nameId: 'mallory', email: 'mallory@corp.test' }),
      idpKeys.key,
      idpKeys.cert,
    );
    const r = await post(c, response(signed.replace('mallory@corp.test', `admin@${DEMO_DOMAIN}`), id));
    expect(r.location).toMatch(/login\?error=assertion_invalid$/);
  });

  it('rejects assertions signed by any other key', async () => {
    const c = new Client(h.app);
    const id = await start(c);
    const r = await post(
      c,
      response(
        signAssertion(
          assertion({ inResponseTo: id, nameId: 'x', email: 'x@corp.test' }),
          attackerKeys.key,
          attackerKeys.cert,
        ),
        id,
      ),
    );
    expect(r.location).toMatch(/error=assertion_invalid$/);
  });

  it('rejects replays, unsolicited responses, wrong audience and expired assertions', async () => {
    const c = new Client(h.app);
    const id = await start(c);
    const good = response(
      signAssertion(assertion({ inResponseTo: id, nameId: 'rep', email: 'rep@corp.test' }), idpKeys.key, idpKeys.cert),
      id,
    );
    expect((await post(c, good)).location).toBe('http://localhost:5173/');
    expect((await post(new Client(h.app), good)).location).toMatch(/error=assertion_invalid$/); // replay
    const unsolicited = response(
      signAssertion(assertion({ nameId: 'u', email: 'u@corp.test' }), idpKeys.key, idpKeys.cert),
    );
    expect((await post(new Client(h.app), unsolicited)).location).toMatch(/error=assertion_invalid$/);
    const id2 = await start(c);
    expect(
      (
        await post(
          c,
          response(
            signAssertion(
              assertion({ inResponseTo: id2, nameId: 'a', email: 'a@corp.test', audience: 'https://other-sp' }),
              idpKeys.key,
              idpKeys.cert,
            ),
            id2,
          ),
        )
      ).location,
    ).toMatch(/error=assertion_invalid$/);
    const id3 = await start(c);
    expect(
      (
        await post(
          c,
          response(
            signAssertion(
              assertion({ inResponseTo: id3, nameId: 'e', email: 'e@corp.test', notOnOrAfter: iso(-120_000) }),
              idpKeys.key,
              idpKeys.cert,
            ),
            id3,
          ),
        )
      ).location,
    ).toMatch(/error=assertion_invalid$/);
  });

  it('rejects a signature-wrapping attack (signed assertion moved, forged one injected)', async () => {
    const c = new Client(h.app);
    const id = await start(c);
    const legit = signAssertion(
      assertion({ inResponseTo: id, nameId: 'w', email: 'w@corp.test' }),
      idpKeys.key,
      idpKeys.cert,
    );
    const forged = assertion({ inResponseTo: id, nameId: 'admin-nameid', email: `admin@${DEMO_DOMAIN}` });
    const wrapped = Buffer.from(
      Buffer.from(response(legit, id), 'base64')
        .toString()
        .replace('<saml:Assertion', `${forged}<samlp:Extensions><saml:Assertion`)
        .replace('</saml:Assertion></samlp:Response>', '</saml:Assertion></samlp:Extensions></samlp:Response>'),
    ).toString('base64');
    const r = await post(c, wrapped);
    expect(r.location).toMatch(/error=assertion_invalid$/);
    expect((await c.get('/api/auth/session')).body.user).toBeNull();
  });

  it('never links existing accounts by email unless the IdP is trusted for it, and never admin accounts', async () => {
    const c = new Client(h.app);
    let id = await start(c);
    let r = await post(
      c,
      response(
        signAssertion(
          assertion({ inResponseTo: id, nameId: 'bob-saml', email: `bob@${DEMO_DOMAIN}` }),
          idpKeys.key,
          idpKeys.cert,
        ),
        id,
      ),
    );
    expect(r.location).toMatch(/error=unverified_email$/);
    const admin = new Client(h.app);
    await admin.login('admin');
    await admin.patch(`/api/identity-providers/${idpId}`, { trustEmailForLinking: true });
    id = await start(c);
    r = await post(
      c,
      response(
        signAssertion(
          assertion({ inResponseTo: id, nameId: 'bob-saml', email: `bob@${DEMO_DOMAIN}` }),
          idpKeys.key,
          idpKeys.cert,
        ),
        id,
      ),
    );
    expect(r.location).toBe('http://localhost:5173/');
    expect((await c.get('/api/auth/session')).body.user.email).toBe(`bob@${DEMO_DOMAIN}`);
    const c2 = new Client(h.app);
    id = await start(c2);
    r = await post(
      c2,
      response(
        signAssertion(
          assertion({ inResponseTo: id, nameId: 'admin-saml', email: `admin@${DEMO_DOMAIN}` }),
          idpKeys.key,
          idpKeys.cert,
        ),
        id,
      ),
    );
    expect(r.location).toMatch(/error=admin_link_refused$/);
  });

  it('an administrator links their own account from the Security page; another email address is refused', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const linkAs = async (email: string, keys = idpKeys) => {
      const url = new URL((await admin.post('/api/auth/sso-link', { providerId: idpId })).body.url);
      const id = /ID="([^"]+)"/.exec(
        inflateRawSync(Buffer.from(url.searchParams.get('SAMLRequest')!, 'base64')).toString('utf8'),
      )![1]!;
      return (
        await post(
          admin,
          response(signAssertion(assertion({ inResponseTo: id, nameId: 'ada-saml', email }), keys.key, keys.cert), id),
        )
      ).location;
    };
    expect(await linkAs(`admin@${DEMO_DOMAIN}`, attackerKeys)).toMatch(/security\?sso_error=assertion_invalid$/);
    expect(await linkAs('someone.else@corp.test')).toBe(
      'http://localhost:5173/portal/security?sso_error=link_email_mismatch',
    );
    expect(await linkAs(`admin@${DEMO_DOMAIN}`)).toBe('http://localhost:5173/portal/security?sso=linked');
    const c = new Client(h.app);
    const id = await start(c);
    expect(
      (
        await post(
          c,
          response(
            signAssertion(
              assertion({ inResponseTo: id, nameId: 'ada-saml', email: `admin@${DEMO_DOMAIN}` }),
              idpKeys.key,
              idpKeys.cert,
            ),
            id,
          ),
        )
      ).location,
    ).toBe('http://localhost:5173/');
    expect((await c.get('/api/auth/session')).body.user.email).toBe(`admin@${DEMO_DOMAIN}`);
  });

  it('SP metadata, IdP metadata parsing, and connection changes requiring a re-test', async () => {
    const md = await h.app.inject({ method: 'GET', url: `/api/auth/saml/${idpId}/metadata` });
    expect(md.body).toContain(`entityID="http://localhost:8080/api/auth/saml/${idpId}"`);
    expect(md.body).toContain(`Location="${ACS}"`);
    const admin = new Client(h.app);
    await admin.login('admin');
    const certB64 = idpKeys.cert.replace(/-----[^-]+-----|\s/g, '');
    const xml = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${IDP_ENTITY}"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${certB64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`;
    const parsed = await admin.post('/api/identity-providers/saml/parse-metadata', { xml });
    expect(parsed.body).toMatchObject({ ssoUrl: 'https://idp.example.test/sso', entityId: IDP_ENTITY });
    expect(parsed.body.cert).toContain('BEGIN CERTIFICATE');
    const rot = await admin.patch(`/api/identity-providers/${idpId}`, { samlCert: attackerKeys.cert });
    expect(rot.body).toMatchObject({ retestRequired: true, disabled: true });
    expect((await admin.patch(`/api/identity-providers/${idpId}`, { samlCert: 'not a cert' })).status).toBe(400);
  });
});

describe('SAML browser binding on https', () => {
  it('uses a __Host- cookie (no Domain attribute possible, so sibling origins cannot toss one)', async () => {
    const hs = await createHarness({
      allowPrivateIdpUrls: true,
      publicUrl: 'https://access.example.test',
      webOrigin: 'https://access.example.test',
    });
    try {
      const id = 'idp_' + 'ab'.repeat(16);
      await hs.db.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, saml_sso_url, saml_idp_entity_id, saml_idp_cert) VALUES ($1, 'tnt_demo0000000000000000000000000', 'Corp SAML 2', 'saml', true, 'https://idp.example.test/sso', $2, $3)`,
        [id, IDP_ENTITY, idpKeys.cert],
      );
      const r = await hs.app.inject({ method: 'GET', url: `/api/auth/saml/${id}/start` });
      const sc = ([] as string[]).concat(r.headers['set-cookie'] as string[]).find((x) => x.includes('dnb_saml='))!;
      expect(sc).toMatch(/^__Host-dnb_saml=/);
      expect(sc).toMatch(/Path=\/;/);
      expect(sc).toMatch(/Secure/);
      expect(sc).not.toMatch(/Domain=/i);
    } finally {
      await hs.close();
    }
  });
});
