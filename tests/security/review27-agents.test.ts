/** What a person approves is all that is sent; a new block counts at once with every setting; limits and modes can't be misspelt away. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../apps/api/src/config.ts';
import { toolCall } from '../../apps/api/src/services/agentApprovals.ts';
import { Client, createHarness, FakeConnector } from '../helpers/harness.ts';

afterEach(() => {
  vi.unstubAllEnvs();
});
describe('approving a tool call', () => {
  const call = (params: object, headers = {}) => {
    const r = toolCall('create_issue', { name: 'create_issue', arguments: { t: 'x' }, ...params }, headers);
    if (!r.ok) throw new Error(r.reason);
    return r;
  };
  const plain = call({});
  it('shows and covers every other parameter and header that reaches the server', () => {
    expect(plain.asked).toEqual({ what: 'create_issue', headers: {}, body: '{\n  "t": "x"\n}' });
    for (const [r, shown] of [
      [call({ _meta: { target: 'prod' } }), /"target": "prod"/],
      [call({ dryRun: false }), /"dryRun": false/],
      [call({}, { 'x-repo': 'acme/other' }), /acme\/other/],
      [call({ _meta: 'odd' }), /odd/],
      [
        toolCall(
          'create_issue',
          { name: 'create_issue', arguments: { t: 'x' } },
          {},
          'project=production',
        ) as typeof plain,
        /project=production/,
      ],
    ] as const) {
      expect(r.hash).not.toBe(plain.hash);
      expect(JSON.stringify(r.asked).replaceAll('\\"', '"')).toMatch(shown);
    }
  });
  it('is the same call with another progress token, or with headers that say nothing about it', () => {
    expect(call({ _meta: { progressToken: 7 } }).hash).toBe(plain.hash);
    expect(call({}, { accept: '*/*', 'content-type': 'application/json', dpop: 'x', 'mcp-session-id': 's' }).hash).toBe(
      plain.hash,
    );
  });
  it('is refused with parts nobody can see', () => {
    expect(toolCall('t', { arguments: {}, note: 'a\u202eb' }).ok).toBe(false);
    expect(toolCall('t', { arguments: {}, _meta: { x: 'y'.repeat(20_000) } }).ok).toBe(false);
  });
});
it.each(['0', '15'])(
  'a new block counts for a web app that is open, with DNB_AUTH_CACHE_SECONDS=%s',
  async (seconds) => {
    vi.stubEnv('DNB_AUTH_CACHE_SECONDS', seconds);
    const h = await createHarness();
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    fc.start();
    try {
      const alice = new Client(h.app);
      await alice.login('alice');
      await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
      expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
      expect((await alice.appReq('wiki', 'GET', '/')).status).toBe(200);
      const ada = new Client(h.app);
      await ada.login('admin');
      expect(
        (
          await ada.post('/api/policies', {
            name: 'Not Alice',
            effect: 'deny',
            subjects: { users: ['usr_alice'] },
            targets: { applications: ['app_wiki'] },
          })
        ).status,
      ).toBe(201);
      expect((await alice.appReq('wiki', 'GET', '/')).status).not.toBe(200);
    } finally {
      fc.stop();
      await h.close();
    }
  },
  60_000,
);
it('a misspelt NODE_ENV, or 0 as a limit, stops the start instead of taking the protection away', () => {
  for (const x of ['Production', 'prod', 'production ']) {
    vi.stubEnv('NODE_ENV', x);
    expect(() => loadConfig(), x).toThrow(/NODE_ENV must be production/);
  }
  vi.stubEnv('NODE_ENV', 'test');
  expect(loadConfig().env).toBe('test');
  for (const x of [
    'DNB_SIGNIN_ACCOUNT_PER_MINUTE',
    'DNB_SESSION_RATE_PER_MINUTE',
    'DNB_APP_SESSION_RATE_PER_MINUTE',
    'DNB_AGENT_RATE_PER_MINUTE',
  ]) {
    vi.stubEnv(x, '0');
    expect(() => loadConfig(), x).toThrow(new RegExp(x));
    vi.stubEnv(x, undefined);
  }
});
