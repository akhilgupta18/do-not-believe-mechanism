/** Access reviews: owners say who still needs their apps; a "no" counts at once, silence at the deadline. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { entitled, evaluate, type AccessContext, type Policy } from '@dnb/policy';
import { afterMonths, accessReviewSweep } from '../../apps/api/src/services/accessReviews.ts';
import { Client, createHarness, DEMO_DOMAIN, FakeConnector, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
let ada: Client;
let carol: Client;
const smtp = new FakeSmtp(); // Carol owns the wiki, GitLab and Grafana
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
interface Item {
  id: string;
  app_name: string;
  application_id: string;
  user_id: string;
  user_email: string;
  via: string[];
  reviewer: string | null;
  decision: string | null;
  outcome: string | null;
  canDecide: boolean;
}
const start = async (over: object = {}) => {
  const r = await ada.post('/api/access-reviews', {
    name: 'Q1',
    scope: { applications: ['app_wiki', 'app_gitlab'] },
    ...over,
  });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.id as string;
};
const items = async (c: Client, id: string) => (await c.get(`/api/access-reviews/${id}`)).body.items as Item[];
const find = async (c: Client, id: string, app: string, user: string) =>
  (await items(c, id)).find((i) => i.application_id === app && i.user_id === user)!;
const answer = (c: Client, id: string, decision: string, ...list: string[]) =>
  c.post(`/api/access-reviews/${id}/decisions`, { decision, items: list });
const clean = async () => {
  for (const t of ['access_removals', 'access_review_items', 'access_reviews']) await h.db.query(`DELETE FROM ${t}`);
  await h.db.query(`UPDATE tenants SET updated_at = now()`);
};
const canOpen = async (c: Client, app: string) => (await c.post(`/api/portal/apps/${app}/access`)).status === 201;

beforeAll(async () => {
  await smtp.start();
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    smtpAllowedHosts: [`localhost:${smtp.port}`],
  });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  ada = await as('admin');
  carol = await as('carol');
  expect(
    (
      await ada.put('/api/settings/email', {
        host: 'localhost',
        port: smtp.port,
        security: 'none',
        fromAddress: 'it@corp.test',
        fromName: 'Corp IT',
      })
    ).status,
  ).toBe(200);
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
  await smtp.stop();
});

describe('the rule', () => {
  const p = (o: Partial<Policy>): Policy =>
    ({
      id: 'p',
      name: 'P',
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 100,
      subjects: { everyone: true },
      targets: { all: true },
      conditions: {},
      obligations: {},
      ...o,
    }) as Policy;
  const ctx = (removedApps: string[]) =>
    ({
      user: { id: 'u', email: 'u', groups: [], roles: ['user'], removedApps },
      authStrength: 'phishing_resistant',
      sessionStartedAt: new Date().toISOString(),
      device: { id: 'd', registered: true, managed: true, posture: 'healthy' },
      network: { ip: '1.1.1.1' },
      riskScore: 0,
      application: { id: 'a', name: 'App', sensitivity: 'low', published: true, connectorHealthy: true, type: 'web' },
      action: 'connect',
    }) as AccessContext;
  it('standing grants stop counting for that person and app; temporary ones and blocks still do', () => {
    expect(evaluate([p({})], ctx(['b'])).outcome).toBe('ALLOW');
    expect(evaluate([p({})], ctx(['a']))).toMatchObject({
      outcome: 'DENY',
      code: 'NOT_ENTITLED',
      reasons: ['Your access to App ended with an access review.'],
    });
    const soon = new Date(Date.now() + 60_000).toISOString();
    expect(evaluate([p({}), p({ id: 't', validUntil: soon, grant: true })], ctx(['a']))).toMatchObject({
      outcome: 'ALLOW',
      matchedPolicyId: 't',
    });
    expect(
      evaluate([p({ id: 'g', validUntil: soon })], ctx(['a'])).code,
      "a guest's invitation is standing access",
    ).toBe('NOT_ENTITLED');
    expect(
      evaluate([p({ id: 't', validUntil: soon, grant: true }), p({ id: 'x', effect: 'deny' })], ctx(['a'])).outcome,
    ).toBe('DENY');
    expect(entitled([p({})], ctx([]).user, ctx([]).application, 'read')).toBe(true);
    expect(entitled([p({})], ctx(['a']).user, ctx([]).application, 'read')).toBe(false); // nor through an AI agent
  });
});

describe('a review', () => {
  it('asks the owner about everyone but themselves, by email too; each sees only their questions', async () => {
    await clean();
    const id = await start();
    const mine = await items(carol, id);
    const all = await items(ada, id);
    expect(mine.length).toBeGreaterThan(2);
    expect(mine.every((i) => i.reviewer === `carol@${DEMO_DOMAIN}` && i.canDecide && i.user_id !== 'usr_carol')).toBe(
      true,
    );
    expect(all.filter((i) => i.user_id === 'usr_carol')).toMatchObject([
      { reviewer: null, canDecide: true },
      { reviewer: null, canDecide: true },
    ]);
    expect(all.find((i) => i.user_id === 'usr_admin')?.canDecide ?? false).toBe(false); // nobody about themselves
    expect(all.find((i) => i.application_id === 'app_gitlab' && i.user_id === 'usr_alice')!.via.length).toBeGreaterThan(
      0,
    );
    for (const who of ['bob', 'alice']) {
      const c = await as(who);
      expect((await c.get('/api/access-reviews')).status).toBe(403);
      expect((await c.get(`/api/access-reviews/${id}`)).status).toBe(403);
    }
    expect(
      (await (await as('dave')).get(`/api/access-reviews/${id}`)).body.items.every((i: Item) => !i.canDecide),
    ).toBe(true); // auditors look
    const mail = smtp.mails.at(-1)!;
    expect(JSON.stringify(mail)).toMatch(/still needs? your apps/);
    expect((await carol.post('/api/access-reviews', { name: 'x', scope: { all: true } })).status).toBe(403);
    expect(
      (await ada.post('/api/access-reviews', { name: 'x', scope: { applications: ['app_nothing'] } })).status,
    ).toBe(400);
    expect((await ada.post('/api/access-reviews', { name: 'x', scope: {} })).status).toBe(400);
  });

  it('"no" ends the access and the open sessions at once; "yes" afterwards brings it back', async () => {
    await clean();
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
    expect((await alice.appReq('wiki', 'GET', '/')).status).toBe(200);
    const id = await start();
    const i = await find(carol, id, 'app_wiki', 'usr_alice');
    expect((await answer(carol, id, 'remove', i.id)).body).toEqual({ ok: true, answered: 1 });
    expect((await alice.appReq('wiki', 'GET', '/')).status).not.toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(false);
    expect(
      (await ada.get('/api/apps/app_wiki/access')).body.items.some((u: { userId: string }) => u.userId === 'usr_alice'),
    ).toBe(false);
    expect((await ada.get('/api/access-removals?userId=usr_alice')).body.items).toMatchObject([
      { application_id: 'app_wiki', removed_by: `carol@${DEMO_DOMAIN}` },
    ]);
    expect((await answer(carol, id, 'keep', i.id)).status).toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(true);
    const ev = await h.db.query<{ action: string }>(
      `SELECT action FROM audit_events WHERE target_id = 'usr_alice' AND details->>'reviewId' = $1 ORDER BY seq`,
      [id],
    );
    expect(ev.map((e) => e.action)).toEqual(['access.removed', 'access.restored']);
  });

  it("an owner without the role to answer isn't asked: the security admins are, and choosing such an owner says so", async () => {
    await clean();
    const r = await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_erin' });
    expect(r.status).toBe(200);
    expect(r.body.note).toMatch(/doesn't have the app owner role/);
    try {
      const id = await start();
      const wiki = (await items(ada, id)).filter((i) => i.application_id === 'app_wiki');
      expect(wiki.length).toBeGreaterThan(1);
      expect(wiki.filter((i) => i.reviewer !== null)).toEqual([]);
      expect(wiki.find((i) => i.user_id === 'usr_alice')!.canDecide).toBe(true);
    } finally {
      const back = await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_carol' });
      expect(back.status).toBe(200);
      expect(back.body.note).toBeUndefined();
    }
    expect(
      (await items(carol, (await ada.get('/api/access-reviews')).body.items[0].id)).some(
        (i) => i.application_id === 'app_wiki',
      ),
    ).toBe(true); // the questions pass to an owner who can answer
  });

  it('a new owner can take back the former owner\'s "no", but not a security admin\'s', async () => {
    await clean();
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) SELECT tenant_id, id, 'app_owner' FROM users WHERE id = 'usr_erin'`,
    );
    const erin = await as('erin');
    const id = await start();
    const own = await find(carol, id, 'app_wiki', 'usr_alice');
    const admins = await find(carol, id, 'app_wiki', 'usr_bob');
    expect((await answer(carol, id, 'remove', own.id)).status).toBe(200);
    expect((await answer(ada, id, 'remove', admins.id)).status).toBe(200);
    try {
      expect((await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_erin' })).status).toBe(200);
      await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa', created_at = now() WHERE user_id = 'usr_erin'`);
      expect(await find(erin, id, 'app_wiki', 'usr_alice')).toMatchObject({ canDecide: true });
      expect(await find(erin, id, 'app_wiki', 'usr_bob')).toMatchObject({ canDecide: false });
      expect((await answer(erin, id, 'keep', admins.id)).status).toBe(403);
      expect((await answer(erin, id, 'keep', own.id)).status).toBe(200);
    } finally {
      await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_carol' });
      await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_erin' AND role_key = 'app_owner'`);
    }
  });

  it("what a security admin removed, the owner can't give back: not in that review, nor through another one", async () => {
    await clean();
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const first = await start();
    const second = await start();
    const [a, b] = [
      await find(carol, first, 'app_wiki', 'usr_alice'),
      await find(carol, second, 'app_wiki', 'usr_alice'),
    ];
    const other = await find(carol, second, 'app_gitlab', 'usr_alice');
    expect((await answer(carol, first, 'remove', a.id)).status).toBe(200);
    expect((await answer(ada, second, 'remove', b.id)).status).toBe(200);
    expect(await find(carol, second, 'app_wiki', 'usr_alice')).toMatchObject({ decision: 'remove', canDecide: false });
    expect(await find(ada, second, 'app_wiki', 'usr_alice')).toMatchObject({ canDecide: true });
    for (const decision of ['keep', 'remove'])
      expect((await answer(carol, second, decision, other.id, b.id)).status).toBe(403); // "remove" too: it would make the answer theirs
    expect((await find(carol, second, 'app_gitlab', 'usr_alice')).decision).toBeNull(); // all or nothing
    expect((await answer(carol, first, 'keep', a.id)).status).toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(false);
    expect((await answer(ada, second, 'keep', b.id)).status).toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(true);
    expect((await answer(carol, second, 'remove', b.id)).status).toBe(200);
    expect((await answer(carol, second, 'keep', b.id)).status).toBe(200); // their own "no" they can take back
  });

  it('a new owner of the app answers instead of the former one, but not about themselves', async () => {
    await clean();
    const id = await start();
    const i = await find(carol, id, 'app_wiki', 'usr_alice');
    expect((await answer(carol, id, 'remove', i.id)).status).toBe(200);
    try {
      await h.db.query(
        `INSERT INTO role_assignments (tenant_id, user_id, role_key) SELECT tenant_id, id, 'app_owner' FROM users WHERE id = 'usr_alice' ON CONFLICT DO NOTHING`,
      );
      expect((await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_alice' })).status).toBe(200);
      const wiki = (await items(ada, id)).filter((x) => x.application_id === 'app_wiki');
      expect(wiki.length).toBeGreaterThan(2);
      for (const x of wiki) expect(x.reviewer).toBe(x.user_id === 'usr_alice' ? null : `alice@${DEMO_DOMAIN}`);
      expect((await answer(carol, id, 'keep', i.id)).status).toBe(404);
      expect((await items(carol, id)).map((x) => x.application_id)).not.toContain('app_wiki');
      expect((await items(carol, id)).length).toBeGreaterThan(0);
    } finally {
      expect((await ada.patch('/api/apps/app_wiki', { ownerUserId: 'usr_carol' })).status).toBe(200);
    }
  });

  it("nobody answers for others' apps, for themselves, or in a review that isn't theirs", async () => {
    await clean();
    const id = await start();
    const own = await find(ada, id, 'app_wiki', 'usr_carol');
    const some = await find(ada, id, 'app_wiki', 'usr_alice');
    expect((await answer(carol, id, 'keep', own.id)).status).toBe(404);
    expect((await answer(await as('dave'), id, 'keep', some.id)).status).toBe(403);
    await h.db.query(`UPDATE access_review_items SET reviewer_id = NULL WHERE id = $1`, [some.id]);
    expect((await answer(carol, id, 'keep', some.id)).status).toBe(404);
    const other = await find(carol, id, 'app_gitlab', 'usr_alice');
    expect((await answer(carol, 'arev_other', 'keep', other.id)).status).toBe(404);
    expect((await answer(carol, id, 'remove', other.id, 'ari_unknown')).status).toBe(404);
    expect((await find(carol, id, 'app_gitlab', 'usr_alice')).decision).toBeNull(); // all or nothing
    expect((await answer(ada, id, 'keep', own.id)).status).toBe(200);
  });

  it('at the deadline what nobody confirmed is removed, exactly once; afterwards nothing can be answered', async () => {
    await clean();
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const id = await start({ scope: { applications: ['app_wiki'] } });
    const others = (await items(ada, id)).filter((i) => !['usr_alice', 'usr_bob'].includes(i.user_id));
    for (const i of others) await h.db.query(`UPDATE access_review_items SET decision = 'keep' WHERE id = $1`, [i.id]);
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_bob'`);
    await accessReviewSweep(h.app.deps);
    expect(await canOpen(alice, 'app_wiki')).toBe(true); // not yet
    await h.db.query(`UPDATE access_reviews SET due_at = now() - interval '1 second'`);
    await Promise.all([accessReviewSweep(h.app.deps), accessReviewSweep(h.app.deps)]);
    expect(await canOpen(alice, 'app_wiki')).toBe(false);
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_bob'`);
    const done = await items(ada, id);
    expect(done.find((i) => i.user_id === 'usr_alice')!.outcome).toBe('removed_unanswered');
    expect(done.find((i) => i.user_id === 'usr_bob')!.outcome).toBe('gone');
    expect(done.filter((i) => i.outcome === 'kept')).toHaveLength(others.length);
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE action = 'access_review.closed' AND target_id = $1`,
        [id],
      ))!.n,
    ).toBe(1);
    expect((await answer(carol, id, 'keep', done.find((i) => i.user_id === 'usr_alice')!.id)).status).toBe(409);
    // An administrator gives it back; nobody gives it to themselves.
    const m = (await ada.get('/api/access-removals?appId=app_wiki')).body.items[0];
    expect((await carol.del(`/api/access-removals/${m.id}`)).status).toBe(403);
    expect((await ada.del(`/api/access-removals/${m.id}`)).status).toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(true);
    await h.db.query(
      `INSERT INTO access_removals (id, tenant_id, user_id, application_id) VALUES ('arm_ada', $1, 'usr_admin', 'app_wiki')`,
      [T],
    );
    expect((await ada.del('/api/access-removals/arm_ada')).status).toBe(403);
  });

  it('"only report" and ending early: silence can also keep the access', async () => {
    await clean();
    const a = await start({ unanswered: 'keep' });
    await h.db.query(`UPDATE access_reviews SET due_at = now() - interval '1 second'`);
    await accessReviewSweep(h.app.deps);
    expect((await items(ada, a)).every((i) => i.outcome === 'kept_unanswered')).toBe(true);
    expect(await h.db.one(`SELECT 1 FROM access_removals`)).toBeFalsy();
    const b = await start();
    expect((await ada.post(`/api/access-reviews/${b}/close`, { unanswered: 'keep' })).body).toMatchObject({
      ok: true,
      removed_unanswered: 0,
    });
    expect((await ada.post(`/api/access-reviews/${b}/close`, { unanswered: 'remove' })).status).toBe(409);
  });

  it('every month means every month, also from the 31st', () => {
    const next = (from: string, n: number) => afterMonths(new Date(from), n).toISOString();
    expect(next('2027-01-31T09:00:00Z', 1)).toBe('2027-02-28T09:00:00.000Z');
    expect(next('2028-01-30T09:00:00Z', 1)).toBe('2028-02-29T09:00:00.000Z');
    expect(next('2027-11-30T09:00:00Z', 3)).toBe('2028-02-29T09:00:00.000Z');
    expect(next('2027-01-15T09:00:00Z', 12)).toBe('2028-01-15T09:00:00.000Z');
  });
  it('starting, ending and repeating reviews, and giving access back, ask for a recent sign-in', async () => {
    await clean();
    const id = await start();
    await answer(ada, id, 'remove', (await find(ada, id, 'app_wiki', 'usr_alice')).id);
    const removal = (await ada.get('/api/access-removals?userId=usr_alice')).body.items[0].id as string;
    const old = await as('admin');
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    const asked = [
      await old.post('/api/access-reviews', { name: 'x', scope: { applications: ['app_wiki'] } }),
      await old.post(`/api/access-reviews/${id}/close`, { unanswered: 'keep' }),
      await old.put('/api/access-reviews/schedule', {
        everyMonths: 1,
        days: 14,
        unanswered: 'keep',
        sensitivities: ['high'],
      }),
      await old.del(`/api/access-removals/${removal}`),
    ];
    expect(asked.map((r) => r.body.error?.code)).toEqual(Array(4).fill('REAUTH_REQUIRED'));
    expect((await ada.del(`/api/access-removals/${removal}`)).status).toBe(200);
  });

  it('removed people can still get temporary access', async () => {
    await clean();
    const id = await start({ scope: { applications: ['app_wiki'] } });
    await answer(carol, id, 'remove', (await find(carol, id, 'app_wiki', 'usr_alice')).id);
    expect((await ada.patch('/api/apps/app_wiki', { requestsEnabled: true, requestMaxMinutes: 60 })).status).toBe(200);
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect(await canOpen(alice, 'app_wiki')).toBe(false);
    const r = await alice.post('/api/portal/apps/app_wiki/requests', { reason: 'One page for the audit', minutes: 60 });
    expect(r.status).toBe(201);
    expect((await ada.post(`/api/access-requests/${r.body.id}/approve`, {})).status).toBe(200);
    expect(await canOpen(alice, 'app_wiki')).toBe(true);
    expect(
      (await start({ scope: { applications: ['app_wiki'] } }).then((x) => items(ada, x))).some(
        (i) => i.user_id === 'usr_alice',
      ),
    ).toBe(false); // no standing access, so no question
  });

  it("the export is evidence a spreadsheet can't be tricked with", async () => {
    await clean();
    await h.db.query(`UPDATE users SET display_name = '=HYPERLINK("http://evil")' WHERE id = 'usr_alice'`);
    const id = await start({ scope: { applications: ['app_wiki'] } });
    await h.db.query(`UPDATE users SET display_name = 'Alice Engineer' WHERE id = 'usr_alice'`);
    const r = await ada.get(`/api/access-reviews/${id}/export`);
    expect(r.headers['content-type']).toContain('text/csv');
    const lines = r.text.trim().split('\r\n');
    expect(lines).toHaveLength(1 + (await items(ada, id)).length);
    expect(lines[0]).toContain('application,person');
    expect(r.text).toContain(`"'=HYPERLINK(""http://evil"")"`);
    expect((await carol.get(`/api/access-reviews/${id}/export`)).status).toBe(403);
    expect((await (await as('dave')).get(`/api/access-reviews/${id}/export`)).status).toBe(200);
  });
});

describe('by itself', () => {
  it('starts on schedule, once; reminds owners three days before the end', async () => {
    await clean();
    const plan = { everyMonths: 3, days: 14, unanswered: 'keep', sensitivities: ['low'] };
    expect((await carol.put('/api/access-reviews/schedule', plan)).status).toBe(403);
    expect((await ada.put('/api/access-reviews/schedule', plan)).status).toBe(200);
    expect((await ada.get('/api/access-reviews/schedule')).body).toMatchObject({ ...plan, nextAt: expect.any(String) });
    await accessReviewSweep(h.app.deps);
    expect((await ada.get('/api/access-reviews')).body.items).toHaveLength(0);
    const later = new Date(afterMonths(new Date(), 3).getTime() + 86_400_000);
    await Promise.all([accessReviewSweep(h.app.deps, later), accessReviewSweep(h.app.deps, later)]);
    await h.db.query(`UPDATE access_reviews SET due_at = now() + interval '14 days'`);
    const r = (await ada.get('/api/access-reviews')).body.items;
    expect(r).toHaveLength(1);
    expect(r[0]).toMatchObject({
      name: expect.stringMatching(/^Scheduled review/),
      created_by: null,
      unanswered: 'keep',
    });
    const sent = smtp.mails.length;
    await h.db.query(
      `UPDATE access_reviews SET created_at = now() - interval '12 days', due_at = now() + interval '2 days'`,
    );
    await accessReviewSweep(h.app.deps);
    await accessReviewSweep(h.app.deps);
    expect(smtp.mails.length).toBe(sent + 1);
    expect(JSON.stringify(smtp.mails.at(-1))).toContain('Reminder');
  });
});
