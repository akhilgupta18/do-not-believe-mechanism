/**
 * Review 5 (cross-cutting) PoCs. Not part of the product suite.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { defaultStateDir } from '../../apps/agent/src/agent.ts';

let h: Harness; let fc: FakeConnector; let admin: Client;
const jobs: any[] = [];
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app, (job) => { jobs.push(job); return { ok: true, status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }; });
  await fc.register(h.enrollmentToken); await fc.heartbeat(); fc.start();
  admin = new Client(h.app); await admin.login('admin');
});
afterAll(async () => { fc?.stop(); await h?.close(); });

/** The verifier from docs/DESIGN.md §31.1, verbatim. */
function docVerifier(): (req: { method: string; url: string; headers: Record<string, string> }, raw: Buffer | string, secret: string) => any {
  const md = readFileSync(new URL('../../docs/DESIGN.md', import.meta.url), 'utf8');
  const sec = md.slice(md.indexOf('### 31.1'));
  const code = /```js\n([\s\S]*?)```/.exec(sec)![1]!
    .replace(/^import \{([^}]+)\} from 'node:crypto';/m, 'const {$1} = require("node:crypto");')
    .replace('export function', 'return function');
  return new Function('require', code)(createRequire(import.meta.url));
}

describe('X5 identity-header signature: docs §31.1 vs server', () => {
  it('a person (GET with query, POST with body) verifies with the documented code', async () => {
    const rot = await admin.post('/api/apps/app_gitlab/rotate-secret');
    expect(rot.status).toBe(200);
    const secret = rot.body.signingSecret as string;
    const alice = new Client(h.app); await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const { page } = await alice.openApp('app_gitlab', '/a%2Fb/c?q=1&x=%20y');
    expect(page?.status).toBe(200);
    const j = jobs.at(-1);
    const verify = docVerifier();
    expect(verify({ method: j.method, url: j.path, headers: j.headers }, Buffer.alloc(0), secret)).not.toBeNull();
  });
});

describe('X5 agent request signature verifies with the documented code', () => {
  it('agent POST with a JSON body via Proxy-Authorization', async () => {
    const rot = await admin.post('/api/apps/app_grafana/rotate-secret');
    const secret = rot.body.signingSecret as string;
    const ag = (await admin.post('/api/agents', { name: 'Sig bot', description: 't' })).body;
    await admin.post('/api/policies', { effect: 'allow', name: 'sig bot', subjects: { agents: [ag.id] }, targets: { applications: ['app_grafana'] }, conditions: { apiRules: { methods: ['GET', 'POST'], pathPrefixes: ['/api'] } } });
    const tok = (await h.app.inject({ method: 'POST', url: '/oauth2/token', payload: 'grant_type=client_credentials', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}` } })).json().access_token;
    const body = '{"a":1}';
    const r = await h.app.inject({ method: 'POST', url: '/api/x?y=1', payload: body, headers: { host: 'grafana.apps.localhost:8080', 'proxy-authorization': `Bearer ${tok}`, 'content-type': 'application/json' } });
    expect(r.statusCode).toBe(200);
    const j = jobs.at(-1);
    const raw = Buffer.from(j.bodyB64 ?? '', 'base64');
    expect(docVerifier()({ method: j.method, url: j.path, headers: j.headers }, raw, secret)).not.toBeNull();
  });
});

describe('X5 incident runbook "Suspected account compromise" (operations.md) leaves delegated agents running', () => {
  it('revoke sessions + critical risk signal: alice is blocked, an agent acting for alice is not', async () => {
    const ag = (await admin.post('/api/agents', { name: 'Assistant X5', description: 't' })).body;
    await admin.post('/api/policies', { effect: 'allow', name: 'assistant x5', subjects: { agents: [ag.id] }, targets: { applications: ['app_gitlab'] }, conditions: { delegatedOnly: true } });
    const alice = new Client(h.app); await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const dl = await alice.post('/api/portal/delegations', { agentId: ag.id, applications: ['app_gitlab'], actions: ['read'] });
    expect(dl.status).toBe(201);
    // Runbook: Users → alice → Revoke sessions, then raise a critical risk signal.
    expect((await admin.post('/api/users/usr_alice/revoke-sessions')).status).toBe(200);
    expect((await admin.post('/api/risk-signals', { userId: 'usr_alice', kind: 'account_compromise', severity: 'critical', description: 'suspected compromise' })).status).toBe(201);
    // Alice herself is now blocked from gitlab…
    const alice2 = new Client(h.app); await alice2.login('alice');
    await alice2.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const acc = await alice2.post('/api/portal/apps/app_gitlab/access', {});
    expect(acc.status).toBe(403);
    // …but an agent can still mint a token on her delegation and act for her.
    const tok = await h.app.inject({ method: 'POST', url: '/oauth2/token', payload: `grant_type=client_credentials&delegation_id=${dl.body.id}`, headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}` } });
    expect(tok.statusCode).toBe(200);
    const r = await h.app.inject({ method: 'GET', url: '/api/v4/projects', headers: { host: 'gitlab.apps.localhost:8080', 'proxy-authorization': `Bearer ${tok.json().access_token}` } });
    expect(r.statusCode).toBe(200);
    expect(jobs.at(-1).headers['x-dnb-user-email']).toMatch(/^alice@/);
  });
});

describe('X5 device agent state dir: portal command vs service units', () => {
  it('without DNB_AGENT_STATE_DIR (portal command, DESIGN §23.3 `sudo dnb-agent enroll`) state goes under $HOME, not /var/lib/dnb-agent', () => {
    const prev = process.env.DNB_AGENT_STATE_DIR; delete process.env.DNB_AGENT_STATE_DIR;
    const prevHome = process.env.HOME; process.env.HOME = '/root'; // what sudo sets on Ubuntu
    try {
      const dir = defaultStateDir();
      if (process.platform === 'linux') expect(dir).not.toBe('/var/lib/dnb-agent'); // systemd unit's DNB_AGENT_STATE_DIR
      expect(dir.startsWith('/root') || dir.includes('.config')).toBe(true);
    } finally { if (prev) process.env.DNB_AGENT_STATE_DIR = prev; process.env.HOME = prevHome; }
  });
});
