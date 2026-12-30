/** Four-eyes approval: a risky change by one administrator is stored, and made only when a different one approves it. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { approvalSweep } from '../../apps/api/src/services/secondAdmin.ts';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'x');
const OP2 = 'op_'.padEnd(48, 'y');
let h: Harness;
let ada: Client;
let alice: Client;
let carol: Client; // Ada and Alice: super admins; Carol: security admin
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const role = (user: string, r: string) =>
  h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'test') ON CONFLICT DO NOTHING`,
    [T, user, r],
  );
const roles = async (u: string) =>
  (
    await h.db.query<{ r: string }>(`SELECT role_key AS r FROM role_assignments WHERE user_id = $1 ORDER BY 1`, [u])
  ).map((x) => x.r);
const waiting = async (c: Client) =>
  (await c.get('/api/approvals')).body.items as {
    id: string;
    summary: string;
    changes: string[];
    canDecide: boolean;
    mine: boolean;
    superOnly: boolean;
    requestedBy: string;
  }[];
/** The change is refused for now; returns the request it left. */
const asked = (r: { status: number; body: any }) => {
  expect(r.status, JSON.stringify(r.body)).toBe(409);
  expect(r.body.error.code).toBe('APPROVAL_REQUIRED');
  return r.body.error.details.approvalId as string;
};
const denyPolicy = (name: string, over: object = {}) => ({
  name,
  effect: 'deny',
  priority: 5,
  subjects: { users: ['usr_erin'] },
  targets: { applications: ['app_wiki'] },
  ...over,
});

beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  process.env.DNB_PLATFORM_APPROVER_TOKEN = OP2;
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  ada = await as('admin');
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  delete process.env.DNB_PLATFORM_APPROVER_TOKEN;
  await h?.close();
});

describe('switching it on', () => {
  it('needs two super admins who can sign in', async () => {
    const r = await ada.patch('/api/settings', { fourEyes: true });
    expect(r.status).toBe(400);
    expect(r.body.error.message).toMatch(/at least two super admins/);
    await role('usr_alice', 'super_admin');
    await role('usr_carol', 'security_admin');
    expect((await ada.patch('/api/settings', { fourEyes: true })).status).toBe(200);
    alice = await as('alice');
    carol = await as('carol');
    expect((await ada.get('/api/settings')).body.settings.fourEyes).toBe(true);
  });
});

describe('a risky change', () => {
  beforeEach(async () => {
    await h.db.query(`UPDATE admin_approvals SET status = 'cancelled' WHERE status = 'pending'`);
  });

  it('waits, is made when another administrator approves it, and both are in the audit log', async () => {
    const id = asked(await ada.put('/api/users/usr_bob/roles', { roles: ['super_admin'] }));
    expect(await roles('usr_bob')).toEqual(['user']);
    expect(await waiting(ada)).toMatchObject([{ id, mine: true, canDecide: false }]);
    expect(await waiting(alice)).toMatchObject([
      {
        id,
        mine: false,
        canDecide: true,
        summary: `Make bob@${DEMO_DOMAIN} super admin`,
        changes: ['Administrator roles: none → super admin'],
      },
    ]);
    expect((await ada.post(`/api/approvals/${id}/approve`)).status).toBe(403); // not your own
    expect((await carol.post(`/api/approvals/${id}/approve`)).status).toBe(403); // a security admin can't make super admins
    expect((await (await as('erin')).post(`/api/approvals/${id}/approve`)).status).toBe(403);
    expect(await roles('usr_bob')).toEqual(['user']);
    expect((await alice.post(`/api/approvals/${id}/approve`)).body).toEqual({ ok: true, status: 'done' });
    expect(await roles('usr_bob')).toEqual(['super_admin', 'user']);
    expect((await alice.post(`/api/approvals/${id}/approve`)).status).toBe(409); // once
    const ev = await h.db.query<{ action: string; actor_label: string }>(
      `SELECT action, actor_label FROM audit_events WHERE target_id = 'usr_bob' AND (action LIKE 'approval.%' OR action = 'user.roles_changed') ORDER BY seq`,
    );
    expect(ev.map((e) => `${e.action} ${e.actor_label.split('@')[0]}`)).toEqual([
      'approval.requested admin',
      'approval.approved alice',
      'user.roles_changed admin',
    ]);
    expect(await h.db.one(`SELECT request_enc, status FROM admin_approvals WHERE id = $1`, [id])).toEqual({
      request_enc: null,
      status: 'done',
    });
    expect((await alice.put('/api/users/usr_bob/roles', { roles: [] })).status).toBe(200); // taking power away needs nobody
  });

  it('two approvers at the same moment: made once', async () => {
    await role('usr_bob', 'super_admin');
    const bob = await as('bob');
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE user_id = 'usr_bob'`);
    const id = asked(await ada.del('/api/policies/pol_eng_code'));
    const r = await Promise.all([alice.post(`/api/approvals/${id}/approve`), bob.post(`/api/approvals/${id}/approve`)]);
    expect(r.map((x) => x.status).sort()).toEqual([200, 409]);
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE action = 'policy.deleted' AND target_id = 'pol_eng_code'`,
      ))!.n,
    ).toBe(1);
    // One that runs already is nobody else's to run, whatever the change is.
    const again = asked(await ada.del('/api/policies/pol_wiki'));
    await h.db.query(`UPDATE admin_approvals SET status = 'running' WHERE id = $1`, [again]);
    expect((await bob.post(`/api/approvals/${again}/approve`)).status).toBe(409);
    expect(await h.db.one(`SELECT deleted_at FROM policies WHERE id = 'pol_wiki'`)).toEqual({ deleted_at: null });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_bob' AND role_key = 'super_admin'`);
  });

  it('is refused if what it was about changed meanwhile, or if the person who asked lost the right to it', async () => {
    const pol = (await ada.post('/api/policies', denyPolicy('Block Erin'))).body.id;
    let id = asked(await ada.del(`/api/policies/${pol}`));
    await h.db.query(`UPDATE policies SET version = version + 1 WHERE id = $1`, [pol]);
    const r = await carol.post(`/api/approvals/${id}/approve`);
    expect(r.status).toBe(409);
    expect(r.body.error.message).toMatch(/changed after the request/);
    expect(await h.db.one(`SELECT 1 AS here FROM policies WHERE id = $1 AND deleted_at IS NULL`, [pol])).toEqual({
      here: 1,
    });
    expect(
      (await alice.get('/api/approvals?status=closed')).body.items.find((x: { id: string }) => x.id === id),
    ).toMatchObject({ status: 'failed', note: expect.stringMatching(/changed after/) });
    id = asked(await carol.del(`/api/policies/${pol}`));
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
    expect((await ada.post(`/api/approvals/${id}/approve`)).status).toBe(409);
    expect(await h.db.one(`SELECT 1 AS here FROM policies WHERE id = $1 AND deleted_at IS NULL`, [pol])).toEqual({
      here: 1,
    });
    await role('usr_carol', 'security_admin');
    id = asked(await carol.del(`/api/policies/${pol}`));
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_carol'`);
    expect((await ada.post(`/api/approvals/${id}/approve`)).body.error.message).toMatch(
      /no longer has an active account/,
    );
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_carol'`);
  });

  it('a policy that blocks: switching it off counts as deleting it, renaming it does not; new blocks need nobody', async () => {
    const made = await ada.post('/api/policies', denyPolicy('Block Erin again'));
    expect(made.status).toBe(201);
    const pol = made.body.id;
    expect((await ada.patch(`/api/policies/${pol}`, denyPolicy('Block Erin, renamed'))).status).toBe(200);
    const id = asked(await ada.patch(`/api/policies/${pol}`, denyPolicy('Block Erin, renamed', { enabled: false })));
    const w = (await waiting(carol)).find((x) => x.id === id)!;
    expect(w.canDecide).toBe(true);
    expect(w.changes[1]).toMatch(/^Then: \(off\)/);
    expect((await carol.post(`/api/approvals/${id}/approve`)).status).toBe(200);
    expect(await h.db.one(`SELECT enabled FROM policies WHERE id = $1`, [pol])).toEqual({ enabled: false });
    expect((await ada.del(`/api/policies/${pol}`)).status).toBe(200); // it did nothing any more
  });

  it("the organization's protections, all changes shown; supporting text needs nobody", async () => {
    expect((await ada.patch('/api/settings', { supportContact: 'Help desk, ext. 4000' })).status).toBe(200);
    expect((await ada.patch('/api/settings', { posture: { requireFirewall: true } })).status).toBe(200);
    const id = asked(await ada.patch('/api/settings', { enforceGuardrails: false, recoveryCooloffHours: 48 }));
    expect((await waiting(alice)).find((x) => x.id === id)).toMatchObject({
      superOnly: true,
      changes: ['minimum requirements per sensitivity: true → false', 'waiting time after a reset: 24 → 48'],
    });
    expect((await ada.get('/api/settings')).body.settings).toMatchObject({
      enforceGuardrails: true,
      recoveryCooloffHours: 24,
    });
    // Something else was saved meanwhile: no problem. The same setting: refused.
    expect((await ada.patch('/api/settings', { supportContact: 'Ext. 4001' })).status).toBe(200);
    expect((await alice.post(`/api/approvals/${id}/approve`)).status).toBe(200);
    expect((await ada.get('/api/settings')).body.settings).toMatchObject({
      enforceGuardrails: false,
      recoveryCooloffHours: 48,
      supportContact: 'Ext. 4001',
      fourEyes: true,
    });
    expect((await ada.patch('/api/settings', { enforceGuardrails: true })).status).toBe(200);
    const f = asked(await ada.patch('/api/settings', { posture: { requireFirewall: false } }));
    expect((await alice.post(`/api/approvals/${f}/approve`)).status).toBe(200);
    expect((await ada.get('/api/settings')).body.settings.posture.requireFirewall).toBe(false);
  });

  it("an app's sensitivity lowered, and an app made eligible for emergency mode", async () => {
    const id = asked(await carol.patch('/api/apps/app_gitlab', { sensitivity: 'low' }));
    expect(await h.db.one(`SELECT sensitivity FROM applications WHERE id = 'app_gitlab'`)).toEqual({
      sensitivity: 'high',
    });
    expect((await ada.post(`/api/approvals/${id}/approve`)).status).toBe(200);
    expect(await h.db.one(`SELECT sensitivity FROM applications WHERE id = 'app_gitlab'`)).toEqual({
      sensitivity: 'low',
    });
    expect((await carol.patch('/api/apps/app_gitlab', { sensitivity: 'high' })).status).toBe(200);
    asked(await ada.put('/api/apps/app_wiki/emergency/eligible', { eligible: true }));
  });

  it('an app changed in any way after the request: refused', async () => {
    await h.db.query(`UPDATE applications SET sensitivity = 'high' WHERE id = 'app_gitlab'`);
    const id = asked(await ada.patch('/api/apps/app_gitlab', { sensitivity: 'medium' }));
    expect((await ada.patch('/api/apps/app_gitlab', { internalHost: '127.0.0.2' })).status).toBe(200); // needs nobody, but it is another app now
    const r = await alice.post(`/api/approvals/${id}/approve`);
    expect(r.status, JSON.stringify(r.body)).toBe(409);
    expect(await h.db.one(`SELECT sensitivity, internal_host FROM applications WHERE id = 'app_gitlab'`)).toEqual({
      sensitivity: 'high',
      internal_host: '127.0.0.2',
    });
    await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1' WHERE id = 'app_gitlab'`);
  });

  it("no administrator role for someone who hasn't accepted their invitation: whoever invited them has the link", async () => {
    const i = await ada.post('/api/users/invite', {
      email: 'puppet@corp.test',
      displayName: 'Puppet',
      roles: ['user'],
    });
    expect(i.status, JSON.stringify(i.body)).toBe(201);
    const id = i.body.id as string;
    const r = await ada.put(`/api/users/${id}/roles`, { roles: ['super_admin'] });
    expect(r.status).toBe(409);
    expect(r.body.error.details.reason).toBe('GRANT_AFTER_SIGN_IN');
    expect(await waiting(alice)).toEqual([]);
    expect((await ada.put(`/api/users/${id}/roles`, { roles: ['auditor'] })).status).toBe(200); // who can't approve anything may have their role before
    await h.db.query(
      `UPDATE users SET status = 'active', password_hash = 'x', invite_token_hash = NULL WHERE id = $1`,
      [id],
    ); // accepted
    expect(asked(await ada.put(`/api/users/${id}/roles`, { roles: ['super_admin'] }))).toBeTruthy();
  });

  it('the approver sees every field of a policy that changes, also what the sentence leaves out', async () => {
    const made = await ada.post('/api/policies', {
      name: 'Healthy only',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { sensitivities: ['low'] },
      conditions: { device: 'healthy' },
    });
    expect(made.status, JSON.stringify(made.body)).toBe(201);
    const {
      id: _i,
      status: _s,
      version: _v,
      summary: _m,
      ...def
    } = (await ada.get(`/api/policies/${made.body.id}`)).body;
    asked(
      await ada.patch(`/api/policies/${made.body.id}`, {
        ...def,
        conditions: { ...def.conditions, allowUnmanagedViaIsolation: true },
      }),
    );
    const [now, then, ...fields] = (await waiting(alice))[0]!.changes as string[];
    expect(now!.slice(5)).not.toBe(then!.slice(6));
    expect(then).toMatch(/isolated browser/);
    expect(fields).toEqual(['allowUnmanagedViaIsolation: not set → true']);
  });

  it('can be withdrawn, refused with a note, replaced by a newer one, and ends after a week', async () => {
    const one = asked(await ada.del('/api/policies/pol_wiki'));
    const two = asked(await ada.del('/api/policies/pol_wiki'));
    expect((await waiting(alice)).map((x) => x.id)).toEqual([two]);
    expect((await alice.post(`/api/approvals/${one}/approve`)).status).toBe(409);
    expect((await alice.post(`/api/approvals/${two}/withdraw`)).status).toBe(403);
    expect((await ada.post(`/api/approvals/${two}/reject`)).status).toBe(403);
    expect((await ada.post(`/api/approvals/${two}/withdraw`)).status).toBe(200);
    const three = asked(await ada.del('/api/policies/pol_wiki'));
    expect((await alice.post(`/api/approvals/${three}/reject`, { note: 'Everyone needs the wiki' })).status).toBe(200);
    expect(
      (await ada.get('/api/approvals?status=closed')).body.items.find((x: { id: string }) => x.id === three),
    ).toMatchObject({ status: 'rejected', note: 'Everyone needs the wiki', decidedBy: `alice@${DEMO_DOMAIN}` });
    const four = asked(await ada.del('/api/policies/pol_wiki'));
    await h.db.query(`UPDATE admin_approvals SET expires_at = now() - interval '1 second' WHERE id = $1`, [four]);
    expect((await alice.post(`/api/approvals/${four}/approve`)).status).toBe(409);
    expect(await waiting(alice)).toEqual([]);
    await approvalSweep(h.db);
    expect(await h.db.one(`SELECT status, request_enc FROM admin_approvals WHERE id = $1`, [four])).toEqual({
      status: 'expired',
      request_enc: null,
    });
  });
});

describe('one person with two accounts', () => {
  it("can't make the second administrator alone: by role, invitation, an enabled account or another provider", async () => {
    asked(await ada.put('/api/users/usr_erin/roles', { roles: ['security_admin'] })); // she could approve policies then
    expect((await ada.put('/api/users/usr_erin/roles', { roles: ['auditor'] })).status).toBe(200);
    const inv = await ada.post('/api/users/invite', {
      email: 'puppet@corp.test',
      displayName: 'Puppet',
      roles: ['super_admin'],
    });
    expect(inv.status).toBe(409);
    expect(inv.body.error.details.reason).toBe('GRANT_AFTER_SIGN_IN');
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ('usr_new', $1, 'new@corp.test', 'New', 'invited', 'x', now())`,
      [T],
    );
    await role('usr_new', 'security_admin');
    expect((await ada.post('/api/users/usr_new/resend-invite', {})).body.error.details.reason).toBe(
      'GRANT_AFTER_SIGN_IN',
    );
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_carol'`);
    asked(await ada.patch('/api/users/usr_carol', { status: 'active' }));
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_carol'`);
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, client_id, issuer_url, claim_mappings, group_mappings) VALUES ('idp_x', $1, 'Corp', 'oidc', false, 'old', 'https://idp.corp.test', '{}', '[]')`,
      [T],
    );
    const id = asked(
      await ada.patch('/api/identity-providers/idp_x', { clientId: 'mine', clientSecret: 'very-secret-value' }),
    );
    const row =
      JSON.stringify(await h.db.one(`SELECT * FROM admin_approvals WHERE id = $1`, [id])) +
      JSON.stringify((await alice.get('/api/approvals')).body) +
      JSON.stringify(await h.db.query(`SELECT * FROM audit_events WHERE action = 'approval.requested'`));
    expect(row).not.toContain('very-secret-value');
    expect(row).toContain('Another client secret');
    expect((await ada.patch('/api/identity-providers/idp_x', { name: 'Corp SSO' })).status).toBe(200);
  });

  const approve = (id: string) => alice.post(`/api/approvals/${id}/approve`, {});
  it('nor switch on a new provider of their own: the approver sees all of it, not only the switch', async () => {
    const made = await ada.post('/api/identity-providers', {
      name: 'Side door',
      kind: 'oidc',
      issuerUrl: 'https://mine.corp.test',
      clientId: 'mine',
      trustEmailForLinking: true,
      allowedDomains: ['corp.test'],
      groupMappings: [{ claim: 'ops', groupId: 'grp_engineering' }],
    });
    expect(made.status, JSON.stringify(made.body)).toBe(201);
    const url = `/api/identity-providers/${made.body.id}`;
    const on = async () =>
      (await h.db.one<{ enabled: boolean }>(`SELECT enabled FROM identity_providers WHERE id = $1`, [made.body.id]))!
        .enabled;
    expect((await ada.patch(url, { enabled: true })).body.error.message).toMatch(/successful test login/);
    await h.db.query(
      `UPDATE identity_providers SET last_test_result = '{"ok":true}', last_test_at = now() WHERE id = $1`,
      [made.body.id],
    );
    const id = asked(await ada.patch(url, { enabled: true }));
    expect(await on()).toBe(false);
    const seen = (await waiting(alice)).find((x) => x.id === id)!;
    expect(seen.summary).toBe('Let people sign in with the identity provider "Side door"');
    const text = seen.changes.join('\n');
    for (const part of ['https://mine.corp.test', 'Trust its email addresses: true', 'corp.test', 'grp_engineering'])
      expect(text).toContain(part);
    expect((await approve(id)).status).toBe(200);
    expect(await on()).toBe(true);
    expect((await ada.patch(url, { enabled: false })).status).toBe(200); // off again needs nobody
  });
  it('the approver sees what is added to a long list, and the parts beside it', async () => {
    const many = Array.from({ length: 40 }, (_, i) => `partner-number-${i}.example`);
    await h.db.query(`UPDATE identity_providers SET allowed_domains = $1 WHERE id = 'idp_x'`, [many]);
    const id = asked(
      await ada.patch('/api/identity-providers/idp_x', {
        allowedDomains: [...many.slice(1), 'evil.test'],
        groupMappings: [{ claim: 'x', groupId: 'grp_engineering' }],
      }),
    );
    const { changes } = (await waiting(alice)).find((x) => x.id === id)!;
    expect(changes).toContain('Email domains: added evil.test; removed partner-number-0.example');
    expect(changes.join('\n')).toMatch(/Groups: none → .*grp_engineering/);
    expect((await ada.post(`/api/approvals/${id}/withdraw`, {})).status).toBe(200);
  });
  it('nor by disabling somebody who never signed in: the old invitation link must not open an administrator', async () => {
    const inv = await ada.post('/api/users/invite', {
      email: 'later@corp.test',
      displayName: 'Later',
      roles: ['user'],
    });
    expect(inv.status).toBe(201);
    const url = `/api/users/${inv.body.id}`;
    expect((await ada.put(`${url}/roles`, { roles: ['super_admin'] })).body.error.details.reason).toBe(
      'GRANT_AFTER_SIGN_IN',
    );
    expect((await ada.patch(url, { status: 'disabled' })).status).toBe(200);
    expect((await ada.put(`${url}/roles`, { roles: ['super_admin'] })).body.error.details.reason).toBe(
      'GRANT_AFTER_SIGN_IN',
    );
  });
  it('nor with links they made for the person before: the approver is told, and the links end', async () => {
    const hash = async () =>
      h.db.one<{ p: string | null; m: string | null }>(
        `SELECT password_reset_token_hash AS p, mfa_setup_token_hash AS m FROM users WHERE id = 'usr_dave'`,
      );
    await h.db.query(
      `UPDATE users SET password_reset_token_hash = 'p', password_reset_expires_at = now() + interval '1 day', mfa_setup_token_hash = 'm', mfa_setup_expires_at = now() + interval '1 day' WHERE id = 'usr_dave'`,
    );
    const note = (action: string) =>
      h.app.deps.audit.record({
        tenantId: T,
        actor: { type: 'user', id: 'usr_admin', label: 'admin@demo.dnb.local' },
        action,
        result: 'success',
        target: { type: 'user', id: 'usr_dave', label: 'dave' },
      });
    await note('user.mfa_reset');
    const first = asked(await ada.put('/api/users/usr_dave/roles', { roles: ['security_admin'] }));
    expect((await waiting(alice)).find((x) => x.id === first)!.changes.join('\n')).toMatch(
      /admin@demo.dnb.local reset the authenticator for this person on/,
    );
    await note('user.password_reset_link_issued'); // after the request: the approver has not seen it
    expect((await approve(first)).body.error.details.reason).toBe('CHANGED_SINCE_REQUEST');
    expect(await hash()).toEqual({ p: 'p', m: 'm' });
    const second = asked(await ada.put('/api/users/usr_dave/roles', { roles: ['security_admin'] }));
    expect((await approve(second)).status).toBe(200);
    expect(await hash()).toEqual({ p: null, m: null });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_dave' AND role_key = 'security_admin'`);
  });
  it('nor get around it: out of a group that is kept out, or a second app for a protected address', async () => {
    await h.db.query(
      `INSERT INTO groups (id, tenant_id, name) VALUES ('grp_blocked', $1, 'Blocked'), ('grp_free', $1, 'Free')`,
      [T],
    );
    for (const g of ['grp_blocked', 'grp_free'])
      expect((await ada.put(`/api/groups/${g}/members`, { userIds: ['usr_erin'] })).status).toBe(200);
    expect(
      (await ada.post('/api/policies', denyPolicy('Keep them out', { subjects: { groups: ['grp_blocked'] } }))).status,
    ).toBe(201);
    expect((await ada.del('/api/groups/grp_free/members/usr_erin')).status).toBe(200);
    expect((await ada.del('/api/groups/grp_blocked/members/usr_bob')).status).toBe(404);
    const id = asked(await ada.del('/api/groups/grp_blocked/members/usr_erin'));
    expect((await waiting(alice)).find((x) => x.id === id)!.changes).toEqual([
      'No longer applies to them: Keep them out',
    ]);
    expect((await approve(id)).status).toBe(200);
    expect(await h.db.one(`SELECT 1 FROM group_memberships WHERE group_id = 'grp_blocked'`)).toBeFalsy();

    await h.db.query(
      `UPDATE applications SET sensitivity = 'critical', internal_host = 'payroll.corp', internal_port = 443 WHERE id = 'app_gitlab'`,
    );
    const app = (alias: string, over: object = {}) => ({
      name: alias,
      appType: 'web',
      internalHost: 'Payroll.corp',
      internalPort: 443,
      publicAlias: alias,
      sensitivity: 'low',
      ...over,
    });
    asked(await ada.post('/api/apps', app('payroll-copy')));
    expect((await ada.post('/api/apps', app('payroll-twin', { sensitivity: 'critical' }))).status).toBe(201);
    const other = await ada.post('/api/apps', app('elsewhere', { internalHost: 'other.corp' }));
    expect(other.status).toBe(201);
    asked(await ada.patch(`/api/apps/${other.body.id}`, { internalHost: 'payroll.corp' })); // the same by a detour
  });

  it('nor take over the other administrator with an emailed code (they choose the mail server)', async () => {
    const r = await ada.post('/api/users/usr_alice/identity-checks', { purpose: 'mfa_reset', method: 'email' });
    expect(r.status).toBe(409);
    expect(r.body.error.details.reason).toBe('SECOND_ADMIN_NEEDED');
    expect((await ada.get('/api/users/usr_alice/identity-check-methods')).body.email.available).toBe(false);
    expect(
      (await ada.post('/api/users/usr_erin/identity-checks', { purpose: 'mfa_reset', method: 'email' })).status,
    ).toBe(201);
  });

  it('nor use an emergency account as the second one, or a sign-in that is hours old', async () => {
    const id = asked(await ada.del('/api/policies/pol_wiki'));
    await h.db.query(`UPDATE user_sessions SET break_glass = true WHERE user_id = 'usr_alice'`);
    await h.db.query(`UPDATE tenants SET updated_at = now()`);
    expect((await alice.post(`/api/approvals/${id}/approve`)).body.error.message).toMatch(/Emergency sessions/);
    await h.db.query(
      `UPDATE user_sessions SET break_glass = false, created_at = now() - interval '3 hours' WHERE user_id = 'usr_alice'`,
    );
    await h.db.query(`UPDATE tenants SET updated_at = now()`);
    expect((await alice.post(`/api/approvals/${id}/approve`)).body.error.code).toBe('REAUTH_REQUIRED');
    expect(await waiting(ada)).toEqual(expect.arrayContaining([expect.objectContaining({ id })])); // still open for a proper approval
    alice = await as('alice');
  });
});

describe('switching it off', () => {
  it('needs the second administrator too; the operator can, when nobody is left who could', async () => {
    const id = asked(await ada.patch('/api/settings', { fourEyes: false }));
    expect((await alice.post(`/api/approvals/${id}/approve`)).status).toBe(200);
    expect((await ada.del('/api/policies/pol_wiki')).status).toBe(200);
    expect((await ada.patch('/api/settings', { fourEyes: true })).status).toBe(200);
    const r = await h.app.inject({
      method: 'PATCH',
      url: `/platform/v1/tenants/${T}`,
      headers: { authorization: `Bearer ${OP}` },
      payload: { fourEyes: false },
    });
    expect(r.statusCode).toBe(200);
    expect((await ada.get('/api/settings')).body.settings.fourEyes).toBe(false);
  });
});

describe("destroying an organization's keys", () => {
  it("takes both operators' tokens, in this order, within a day", async () => {
    const call = (token: string, url: string, payload: object, method: 'POST' | 'PATCH' = 'POST') =>
      h.app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, payload });
    const t = (
      await call(OP, '/platform/v1/tenants', { name: 'Leaving', slug: 'leaving', adminEmail: 'a@leaving.test' })
    ).json().id;
    const url = `/platform/v1/tenants/${t}/crypto-shred`;
    const yes = { confirmSlug: 'leaving' };
    await h.app.deps.keys.encrypt(t, 'app.signing_secret', 'x');
    expect((await call(OP, `/platform/v1/tenants/${t}`, { status: 'suspended' }, 'PATCH')).statusCode).toBe(200);
    expect((await call(OP2, url, yes)).statusCode).toBe(409);
    expect((await call(OP, url, yes)).json().error.code).toBe('APPROVAL_REQUIRED');
    expect((await call(OP, url, yes)).json().error.code).toBe('APPROVAL_REQUIRED');
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM data_keys WHERE scope = $1 AND status = 'destroyed'`,
        [t],
      ))!.n,
    ).toBe(0);
    expect((await call(OP2, url, { confirmSlug: 'other' })).statusCode).toBe(400);
    expect(
      (await call(OP2, '/platform/v1/tenants', { name: 'Mine', slug: 'mine', adminEmail: 'a@mine.test' })).statusCode,
    ).toBe(401); // good for nothing else
    await h.db.query(
      `UPDATE admin_approvals SET expires_at = now() - interval '1 second' WHERE tenant_id = $1 AND kind = 'tenant.crypto_shred'`,
      [t],
    );
    expect((await call(OP2, url, yes)).statusCode, 'a day has passed').toBe(409);
    expect((await call(OP, url, yes)).json().error.code).toBe('APPROVAL_REQUIRED');
    expect((await call(OP2, url, yes)).json()).toEqual({ dataKeysDestroyed: 1 });
    // Two tokens, two people: the log says who confirmed it.
    const log = await h.db.query<{ who: string; id: string | null }>(
      `SELECT DISTINCT actor_label AS who, details->>'approvalId' AS id FROM audit_events WHERE details->>'dataKeysDestroyed' = '1' AND $1 IN (tenant_id, target_id)`,
      [t],
    );
    expect(log).toEqual([{ who: 'platform approver', id: expect.stringMatching(/./) }]);
    // Nothing is left to rotate: said so, not "something went wrong on our side".
    const again = await call(OP, `/platform/v1/tenants/${t}/rotate-key`, {});
    expect([again.statusCode, again.json().error.message]).toEqual([409, expect.stringMatching(/were destroyed/)]);
  });
});
