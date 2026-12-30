/** An agent that suddenly does something else, although each request is allowed. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { forgetHabits, judgeAgent, shapeOf, type Doing } from '../../apps/api/src/services/agentHabits.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

const usual: Doing = { newApps: [], newChanges: 0, newReads: 0, requests: 40, busiest: 100, oddHour: false };
const judge = (x: Partial<Doing>) => judgeAgent({ ...usual, ...x });
describe('what is unusual', () => {
  it('nothing about ordinary work, a few new addresses, a busy hour, or an odd hour alone', () => {
    for (const x of [{}, { newChanges: 2, newReads: 14 }, { requests: 299 }, { requests: 499 }, { oddHour: true }])
      expect(judge(x), JSON.stringify(x)).toBeNull();
    expect(judge({ requests: 299, busiest: 1 }), 'little is never much').toBeNull();
  });
  it('one odd thing is an alert; two, or a flood, are strong', () => {
    for (const x of [{ newApps: ['Payroll'] }, { newChanges: 3 }, { newReads: 15 }, { requests: 500 }])
      expect(judge(x), JSON.stringify(x)).toMatchObject({ strong: false });
    for (const x of [
      { newApps: ['Payroll', 'HR'] },
      { newApps: ['Payroll'], oddHour: true },
      { newChanges: 10 },
      { newChanges: 3, requests: 500 },
      { requests: 2000 },
    ])
      expect(judge(x), JSON.stringify(x)).toMatchObject({ strong: true });
    expect(judge({ newApps: ['Payroll'], requests: 1500, busiest: 20, oddHour: true })!.description).toBe(
      'Used Payroll for the first time. Sent 1,500 requests in this hour; its busiest hour in the last 30 days had 20. At a time of day when it is never active.',
    );
  });
  it('addresses are compared without numbers and names of things', () => {
    expect(
      [
        '/orders/4711/lines/2?x=1',
        '/Orders/9',
        '/u/3f2b8a10-1111-2222-3333-444455556666',
        '/',
        '/a/b/c/d/e/f',
        `/x/${'y'.repeat(40)}`,
        '/v1/items',
      ].map(shapeOf),
    ).toEqual(['/orders/*/lines/*', '/orders/*', '/u/*', '/', '/a/b/c/d', '/x/*', '/v1/items']);
  });
});

describe('a real agent', () => {
  let h: Harness;
  let ada: Client;
  let fc: FakeConnector;
  let agent: { id: string; name: string };
  let token = '';
  let creds = '';
  const sql = (q: string, p: unknown[] = []) => h.db.query<Record<string, unknown>>(q, p as never);
  const login = async () => {
    token = (
      await h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: { grant_type: 'client_credentials' },
        headers: { authorization: `Basic ${creds}` },
      })
    ).json().access_token;
  };
  const call = async (method: 'GET' | 'POST', path: string, app = 'grafana') => {
    const r = h.app.inject({
      method,
      url: path,
      headers: {
        host: `${app}.apps.localhost`,
        authorization: `Bearer ${token}`,
        ...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
      },
      ...(method === 'POST' ? { payload: '{}' } : {}),
    });
    return (await r).statusCode;
  };
  const flush = () => h.app.deps.agentHabits.flush();
  const signals = () => sql(`SELECT severity, description, status FROM risk_signals WHERE kind = 'agent_unusual'`);
  /** As if it had worked like this for a while. */
  const history = async (days: number, perHour = 10) => {
    await sql(`UPDATE agent_habits SET first_at = now() - interval '20 days'`);
    await sql(`DELETE FROM agent_usage`);
    await sql(
      `INSERT INTO agent_usage (tenant_id, agent_id, hour, requests) SELECT tenant_id, id, date_trunc('hour', now()) - make_interval(days => d), $2 FROM agents, generate_series(1, $3::int) d WHERE id = $1`,
      [agent.id, perHour, days],
    );
  };
  beforeAll(async () => {
    h = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
    fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    fc.start();
    ada = new Client(h.app);
    await ada.login('admin');
    const r = (await ada.post('/api/agents', { name: 'Reporter', requireDpop: false })).body;
    agent = { id: r.id, name: 'Reporter' };
    creds = Buffer.from(`${r.credential.clientId}:${r.credential.clientSecret}`).toString('base64');
    expect(
      (
        await ada.post('/api/policies', {
          name: 'Reporter',
          effect: 'allow',
          subjects: { agents: [agent.id] },
          targets: { applications: ['app_grafana', 'app_wiki'] },
        })
      ).status,
    ).toBe(201);
    await login();
  });
  afterAll(async () => {
    fc?.stop();
    await h?.close();
  });
  beforeEach(async () => {
    await flush();
    await sql(`DELETE FROM risk_signals`);
  });

  it('learns first: nothing it does in its first days is unusual', async () => {
    expect(await call('GET', '/api/reports/12')).toBe(200);
    await call('GET', '/api/reports/13');
    await call('POST', '/api/reports/13');
    expect(await flush()).toBe(0);
    expect(await sql(`SELECT app_id, what, changes FROM agent_habits ORDER BY what`)).toEqual([
      { app_id: 'app_grafana', what: '', changes: false },
      { app_id: 'app_grafana', what: 'GET /api/reports/*', changes: false },
      { app_id: 'app_grafana', what: 'POST /api/reports/*', changes: true },
    ]);
    expect(await sql(`SELECT requests::int AS n FROM agent_usage`)).toEqual([{ n: 3 }]);
    await history(4);
    await call('GET', '/', 'wiki');
    expect(await flush()).toBe(0);
    await sql(`DELETE FROM agent_habits WHERE app_id = 'app_wiki'`);
  });
  it('the same work as ever stays quiet; a new app is one signal and one alert, not one a minute', async () => {
    await history(12);
    await call('GET', '/api/reports/99');
    expect(await flush()).toBe(0);
    await call('GET', '/', 'wiki');
    expect(await flush()).toBe(1);
    await call('GET', '/', 'wiki');
    expect(await flush()).toBe(0);
    expect(await signals()).toEqual([
      {
        severity: 'medium',
        status: 'open',
        description: 'Agent "Reporter" does something unusual. Used Team Wiki for the first time.',
      },
    ]);
    const e = (await ada.get('/api/audit?action=agent.unusual')).body.items;
    expect(e).toHaveLength(1);
    expect(e[0]).toMatchObject({ target_id: agent.id, reason: 'Used Team Wiki for the first time.' });
    expect((await ada.get(`/api/agents/${agent.id}`)).body).toMatchObject({ status: 'active', unusual: 'alert' });
    expect(await call('GET', '/api/reports/1')).toBe(200);
  });
  it('several at once are strong: with "suspend" the agent is stopped, its token too; let in again, it isn\'t stopped for the same', async () => {
    await history(12);
    await sql(`DELETE FROM agent_habits WHERE app_id = 'app_wiki'`);
    expect((await ada.patch(`/api/agents/${agent.id}`, { unusual: 'suspend' })).status).toBe(200);
    for (const x of ['users', 'keys', 'hooks']) expect(await call('POST', `/api/${x}`)).toBe(200);
    await call('GET', '/', 'wiki');
    expect(await flush()).toBe(1);
    expect((await ada.get(`/api/agents/${agent.id}`)).body).toMatchObject({
      status: 'disabled',
      disabled_reason: expect.stringMatching(
        /^Automatically suspended, because it does something unusual\. Used Team Wiki.*3 kinds of changes/,
      ),
    });
    expect(await call('GET', '/api/reports/1')).toBe(401);
    expect((await signals())[0]).toMatchObject({ severity: 'high' });
    expect((await ada.patch(`/api/agents/${agent.id}`, { status: 'active' })).status).toBe(200);
    await login();
    expect(await call('GET', '/', 'wiki')).toBe(200);
    expect(await flush()).toBe(0);
    expect((await ada.get(`/api/agents/${agent.id}`)).body.status).toBe('active');
  });
  it('let in again, something else is still noticed; what was reported is not, also when its signal was resolved first', async () => {
    await history(12);
    await sql(`UPDATE agents SET unusual = 'suspend', unusual_at = NULL`);
    const status = async () => (await ada.get(`/api/agents/${agent.id}`)).body.status;
    const letIn = async () => {
      expect((await ada.patch(`/api/agents/${agent.id}`, { status: 'active' })).status).toBe(200);
      await login();
    };
    for (let i = 0; i < 11; i++) await call('POST', `/first/${'abcdefghijk'[i]}`);
    expect(await flush()).toBe(1);
    expect(await status()).toBe('disabled');
    await letIn();
    await call('GET', '/api/reports/1');
    expect(await flush()).toBe(0);
    expect(await status()).toBe('active');
    await sql(`UPDATE risk_signals SET status = 'resolved', resolved_at = now()`);
    await call('GET', '/api/reports/1');
    expect(await flush(), 'resolved: still the same').toBe(0);
    for (let i = 0; i < 11; i++) await call('POST', `/second/${'abcdefghijk'[i]}`);
    expect(await flush()).toBe(1);
    expect(await status()).toBe('disabled');
    await letIn();
    for (let i = 0; i < 11; i++) await call('POST', `/third/${'abcdefghijk'[i]}`);
    expect(await flush(), 'with the last signal still open').toBe(1);
    expect(await status()).toBe('disabled');
    await letIn();
  });
  it("a name the database can't hold costs nothing else", async () => {
    await history(12);
    await sql(`UPDATE agents SET unusual = 'alert'`);
    const note = (what: string) =>
      h.app.deps.agentHabits.note(
        { tenantId: 'tnt_demo0000000000000000000000000', agentId: agent.id, agentName: 'Reporter' },
        { id: 'app_grafana', name: 'Grafana' },
        what,
        true,
      );
    note('tool gh_\u0000');
    note('tool gh_\ud800');
    for (let i = 0; i < 11; i++) note(`tool odd_${i}x`);
    expect(await flush()).toBe(1);
    expect(
      (await sql(`SELECT count(*)::int AS n FROM agent_habits WHERE what LIKE 'tool %'`))[0]!.n,
      'the two odd names look the same',
    ).toBe(12);
  });
  it('a flood is counted together with the hour so far', async () => {
    await history(12, 20);
    await sql(
      `INSERT INTO agent_usage (tenant_id, agent_id, hour, requests) SELECT tenant_id, id, date_trunc('hour', now()), 498 FROM agents WHERE id = $1`,
      [agent.id],
    );
    await sql(`UPDATE agents SET unusual = 'alert'`);
    await call('GET', '/api/reports/1');
    expect(await flush()).toBe(1);
    expect((await signals())[0]!.description).toMatch(
      /Sent 499 requests in this hour; its busiest hour in the last 30 days had 20/,
    );
  });
  it('switched off: nothing is learned or said; watching less needs a recent sign-in, watching more does not', async () => {
    expect((await ada.patch(`/api/agents/${agent.id}`, { unusual: 'sometimes' })).status).toBe(400);
    expect((await ada.patch(`/api/agents/${agent.id}`, { unusual: 'off' })).status).toBe(200);
    await history(12);
    await sql(`DELETE FROM agent_habits`);
    await call('GET', '/new/place', 'wiki');
    expect(await flush()).toBe(0);
    expect(await sql(`SELECT 1 FROM agent_habits`)).toEqual([]);
    const old = new Client(h.app);
    await old.login('admin');
    await ada.patch(`/api/agents/${agent.id}`, { unusual: 'suspend' });
    await sql(`UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin'`);
    await old.patch(`/api/agents/${agent.id}`, { description: 'x' });
    expect((await old.patch(`/api/agents/${agent.id}`, { unusual: 'alert' })).body.error.code).toBe('REAUTH_REQUIRED');
    expect((await old.patch(`/api/agents/${agent.id}`, { unusual: 'suspend' })).status).toBe(200);
  });
  it('old habits are forgotten, and an agent deleted meanwhile does no harm', async () => {
    await sql(
      `INSERT INTO agent_habits (agent_id, tenant_id, app_id, what, changes, last_at) SELECT id, tenant_id, 'app_old', '', false, now() - interval '61 days' FROM agents WHERE id = $1`,
      [agent.id],
    );
    await forgetHabits(h.db);
    expect(await sql(`SELECT 1 FROM agent_habits WHERE app_id = 'app_old'`)).toEqual([]);
    await call('GET', '/api/reports/1');
    h.app.deps.agentHabits.note(
      { tenantId: 'tnt_demo0000000000000000000000000', agentId: 'agt_gone', agentName: 'Gone' },
      { id: 'a', name: 'A' },
      'GET /',
      false,
    );
    await expect(flush()).resolves.toBeTypeOf('number');
  });
});
