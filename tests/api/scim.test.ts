import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, type Harness, DEMO_DOMAIN } from '../helpers/harness.ts';

let h: Harness;
let token = '';
const scim = (method: string, url: string, body?: unknown, tok = token) =>
  h.app
    .inject({
      method: method as 'GET',
      url: `/scim/v2${url}`,
      payload: body === undefined ? undefined : JSON.stringify(body),
      headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/scim+json' },
    })
    .then((r) => ({ status: r.statusCode, body: r.body ? r.json() : undefined, type: r.headers['content-type'] }));

beforeAll(async () => {
  h = await createHarness();
  const admin = new Client(h.app);
  await admin.login('admin');
  const t = await admin.post('/api/scim-tokens', { name: 'Okta' });
  expect(t.status).toBe(201);
  expect(t.body.baseUrl).toBe('http://localhost:8080/scim/v2');
  token = t.body.token;
});
afterAll(async () => {
  await h?.close();
});

describe('SCIM 2.0 provisioning', () => {
  it('rejects missing or revoked tokens with SCIM errors', async () => {
    const r = await scim('GET', '/Users', undefined, 'nope');
    expect(r.status).toBe(401);
    expect(r.body.schemas).toEqual(['urn:ietf:params:scim:api:messages:2.0:Error']);
    expect(r.type).toContain('application/scim+json');
    expect((await scim('GET', '/ServiceProviderConfig')).body.patch.supported).toBe(true);
  });

  let uid = '';
  it('Okta flow: lookup by userName, create, then deactivate via PATCH', async () => {
    const lookup = await scim(
      'GET',
      `/Users?filter=${encodeURIComponent('userName eq "new.hire@corp.test"')}&startIndex=1&count=100`,
    );
    expect(lookup.body).toMatchObject({ totalResults: 0, Resources: [] });
    const created = await scim('POST', '/Users', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      userName: 'New.Hire@corp.test',
      externalId: '00u1abc',
      name: { givenName: 'New', familyName: 'Hire' },
      emails: [{ primary: true, value: 'new.hire@corp.test', type: 'work' }],
      active: true,
    });
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({
      userName: 'new.hire@corp.test',
      displayName: 'New Hire',
      active: true,
      externalId: '00u1abc',
    });
    uid = created.body.id;
    expect((await scim('POST', '/Users', { userName: 'new.hire@corp.test' })).body.scimType).toBe('uniqueness');
    const found = await scim('GET', `/Users?filter=${encodeURIComponent('userName eq "NEW.HIRE@corp.test"')}`);
    expect(found.body.totalResults).toBe(1);
    // Least privilege: provisioned users get the plain user role.
    const roles = await h.db.query<{ role_key: string }>(`SELECT role_key FROM role_assignments WHERE user_id = $1`, [
      uid,
    ]);
    expect(roles.map((r) => r.role_key)).toEqual(['user']);
  });

  it('Entra flow: path-less replace and "False" strings deactivate and sign the user out', async () => {
    // give the user a live session first
    await h.db.query(
      `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, expires_at) VALUES ('ses_scim', 'tnt_demo0000000000000000000000000', $1, 'h-scim', 'mfa', now() + interval '1 hour')`,
      [uid],
    );
    const r = await scim('PATCH', `/Users/${uid}`, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'Replace', path: 'active', value: 'False' }],
    });
    expect(r.status).toBe(200);
    expect(r.body.active).toBe(false);
    expect(
      (await h.db.one<{ revoked_at: Date | null }>(`SELECT revoked_at FROM user_sessions WHERE id = 'ses_scim'`))!
        .revoked_at,
    ).not.toBeNull();
    const r2 = await scim('PATCH', `/Users/${uid}`, {
      Operations: [
        { op: 'replace', value: { active: true, displayName: 'New H. Person', name: { givenName: 'New' } } },
      ],
    });
    expect(r2.body).toMatchObject({ active: true, displayName: 'New H. Person' });
    // The contact address (`emails`) is not the sign-in address: only userName changes that (as when creating or replacing).
    const r3 = await scim('PATCH', `/Users/${uid}`, {
      Operations: [{ op: 'replace', path: 'emails[type eq "work"].value', value: 'nh@corp.test' }],
    });
    expect(r3.status).toBe(200);
    expect(r3.body.userName).toBe(r2.body.userName);
    const r4 = await scim('PATCH', `/Users/${uid}`, {
      Operations: [
        { op: 'replace', path: 'urn:ietf:params:scim:schemas:core:2.0:User:userName', value: 'nh@corp.test' },
      ],
    });
    expect(r4.body.userName).toBe('nh@corp.test');
  });

  it('groups: create with members, add/remove members, rename, filter, delete', async () => {
    const g = await scim('POST', '/Groups', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
      displayName: 'Data Science',
      externalId: 'okta-grp-1',
      members: [{ value: uid }],
    });
    expect(g.status).toBe(201);
    expect(g.body.members.map((m: any) => m.value)).toEqual([uid]);
    const gid = g.body.id;
    await scim('PATCH', `/Groups/${gid}`, {
      Operations: [{ op: 'add', path: 'members', value: [{ value: 'usr_alice' }, { value: 'usr_nonexistent' }] }],
    });
    let cur = await scim('GET', `/Groups/${gid}`);
    expect(cur.body.members.map((m: any) => m.value).sort()).toEqual([uid, 'usr_alice'].sort());
    await scim('PATCH', `/Groups/${gid}`, {
      Operations: [
        { op: 'remove', path: `members[value eq "${uid}"]` },
        { op: 'replace', path: 'displayName', value: 'Data Science Team' },
      ],
    });
    cur = await scim('GET', `/Groups/${gid}`);
    expect(cur.body).toMatchObject({ displayName: 'Data Science Team', members: [{ value: 'usr_alice' }] });
    const byName = await scim(
      'GET',
      `/Groups?filter=${encodeURIComponent('displayName eq "data science team"')}&excludedAttributes=members`,
    );
    expect(byName.body.totalResults).toBe(1);
    expect(byName.body.Resources[0].members).toBeUndefined();
    // SCIM memberships survive an OIDC sign-in group sync (which only replaces source='idp').
    const src = await h.db.one<{ source: string }>(
      `SELECT source FROM group_memberships WHERE group_id = $1 AND user_id = 'usr_alice'`,
      [gid],
    );
    expect(src!.source).toBe('scim');
    expect((await scim('DELETE', `/Groups/${gid}`)).status).toBe(204);
    expect((await scim('GET', `/Groups/${gid}`)).status).toBe(404);
  });

  it('rejects unsupported filters and malformed PATCH bodies with SCIM error types', async () => {
    expect((await scim('GET', `/Users?filter=${encodeURIComponent('userName co "a"')}`)).body.scimType).toBe(
      'invalidFilter',
    );
    expect((await scim('PATCH', `/Users/${uid}`, { Operations: [{ op: 'move' }] })).body.scimType).toBe(
      'invalidSyntax',
    );
    expect((await scim('POST', '/Users', { userName: 'not-an-email' })).body.scimType).toBe('invalidValue');
    // A huge userName is rejected by length before the email regex can backtrack on it.
    const t0 = performance.now();
    const big = await scim('POST', '/Users', { userName: 'a@' + '.'.repeat(400_000) + '@' });
    expect(big.status).toBe(400);
    expect(big.body.scimType).toBe('invalidValue');
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it('paginates', async () => {
    const page = await scim('GET', '/Users?startIndex=2&count=2');
    expect(page.body).toMatchObject({ startIndex: 2, itemsPerPage: 2 });
    expect(page.body.totalResults).toBeGreaterThan(4);
  });

  it('cannot see or touch another tenant; DELETE deprovisions; everything is audited; revoked tokens stop working', async () => {
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_o', 'Other', 'other-scim')`);
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name) VALUES ('usr_o', 'tnt_o', 'x@other.test', 'X')`,
    );
    expect((await scim('GET', '/Users/usr_o')).status).toBe(404);
    expect((await scim('DELETE', `/Users/${uid}`)).status).toBe(204);
    expect((await scim('GET', `/Users/${uid}`)).status).toBe(404);
    const admin = new Client(h.app);
    await admin.login('admin');
    const actions = (await admin.get('/api/audit?action=scim.')).body.items.map((e: any) => e.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'scim.user_created',
        'scim.user_deactivated',
        'scim.user_activated',
        'scim.group_created',
        'scim.group_deleted',
        'scim.user_deleted',
        'scim.token_created',
      ]),
    );
    const list = await admin.get('/api/scim-tokens');
    await admin.del(`/api/scim-tokens/${list.body.items[0].id}`);
    expect((await scim('GET', '/Users')).status).toBe(401);
    expect(JSON.stringify(list.body)).not.toContain(token);
    void DEMO_DOMAIN;
  });
});
