/**
 * Every route of the API with bodies, ids and questions that are broken at random, as an administrator, a person, a device agent,
 * a SCIM client and nobody. Whatever comes in: an answer that says what is wrong, never "internal error", and the server goes on.
 */
import { request } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ROUTE_DOCS, type RouteDoc } from '../../apps/api/src/lib/http.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { sampleBody } from '../helpers/sampleBody.ts';
import { attack, brokenJson, brokenText, type Dice } from './attack.ts';

let h: Harness;
let clients: Client[] = [];
let routes: RouteDoc[] = [];
let scim = '';
/** They end the session of the caller, stop something for everybody, or wait for the outside on purpose. */
const LEFT_OUT =
  /logout|\/api\/auth\/(login|mfa|emergency)|sessions\/revoke|kill-switch|\/users\/:id\/(disable|roles|revoke)|\/demo-|updates\/check|\/events$/;
const IDS = [
  'app_wiki',
  'usr_alice',
  'usr_bob',
  'dev_alice_mbp',
  'cg_hq',
  'grp_eng',
  'tnt_demo0000000000000000000000000',
  'x',
  '0',
  '-1',
  '__proto__',
];
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  const admin = new Client(h.app);
  await admin.login('admin');
  const alice = new Client(h.app);
  await alice.login('alice');
  clients = [admin, admin, admin, alice, new Client(h.app)];
  scim = (await admin.post('/api/scim-tokens', { name: 'fuzz' })).body.token;
  routes = ROUTE_DOCS.filter((r) => r.url.startsWith('/api/') && !LEFT_OUT.test(r.url));
});
afterAll(async () => {
  await h?.close();
});

const fill = (d: Dice, url: string) =>
  url.replace(
    /:[a-zA-Z]+|\*/g,
    () => encodeURIComponent((d.chance(0.7) ? d.pick(IDS) : brokenText(d, IDS)).toWellFormed()).slice(0, 400) || 'x',
  );
const question = (d: Dice) =>
  d.chance(0.5)
    ? ''
    : `?${d.some(3, () => `${d.pick(['q', 'limit', 'offset', 'before', 'cursor', 'from', 'to', 'status', 'action', 'appId', 'x'])}=${encodeURIComponent(brokenText(d, ['1', '50', 'alice', '2026-12-28T10:00:00Z', 'evt_1', '%', '_']).toWellFormed())}`).join('&')}`;

describe('every route', () => {
  it('answers what is broken with what is wrong', async () => {
    expect(routes.length).toBeGreaterThan(200);
    let refused = 0;
    let took = 0;
    await attack(
      async (d) => {
        const r = d.pick(routes);
        const url = fill(d, r.url) + question(d);
        const like = r.method === 'GET' ? undefined : sampleBody(r);
        const c = d.pick(clients);
        const body = like === undefined ? undefined : d.chance(0.15) ? like : brokenJson(d, like);
        const x = await c.req(r.method, url, body);
        if (x.status < 400) took++;
        else refused++;
        const said = `${r.method} ${url}\n${JSON.stringify(body)?.slice(0, 700)}\n${x.text.slice(0, 500)}`;
        expect(x.status, said).not.toBe(500);
        if (x.status >= 400 && x.text && !x.text.startsWith('<!doctype html>'))
          expect(String(x.body?.error?.code), said).toMatch(/^[A-Z_]+$/);
        expect(x.text, said).not.toMatch(/at [\w.]+ \(|node_modules|SELECT |syntax error at|violates/);
      },
      { slowMs: 5000, atLeast: 60 },
    );
    expect(refused + took).toBeGreaterThan(50);
  });
  it('accounts from an identity provider (SCIM): the same, in its own form', async () => {
    const USER = {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      userName: 'f@corp.test',
      active: true,
      name: { givenName: 'F', familyName: 'Z' },
      emails: [{ value: 'f@corp.test', primary: true }],
    };
    const PATCH = {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [
        { op: 'replace', path: 'active', value: false },
        { op: 'add', path: 'members', value: [{ value: 'usr_bob' }] },
        { op: 'remove', path: 'members[value eq "usr_bob"]' },
      ],
    };
    await attack(
      async (d) => {
        const kind = d.pick(['Users', 'Groups']);
        const method = d.pick(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
        const id =
          method === 'POST'
            ? ''
            : `/${encodeURIComponent(brokenText(d, ['usr_bob', 'grp_x']).toWellFormed()).slice(0, 200)}`;
        const ask =
          method === 'GET'
            ? `?filter=${encodeURIComponent(brokenText(d, ['userName eq "f@corp.test"', 'displayName eq "x" and active eq true', 'externalId eq "1"']).toWellFormed())}&startIndex=${d.pick(['1', '0', '-1', 'x', '99999999999'])}&count=${d.pick(['1', '0', '-1', '1e9'])}`
            : '';
        const like =
          method === 'PATCH' ? PATCH : kind === 'Users' ? USER : { displayName: 'G', members: [{ value: 'usr_bob' }] };
        const x = await h.app.inject({
          method: method as 'GET',
          url: `/scim/v2/${kind}${d.chance(0.5) && method === 'GET' ? '' : id}${ask}`,
          headers: { authorization: `Bearer ${scim}`, 'content-type': 'application/scim+json' },
          ...(method === 'GET' || method === 'DELETE'
            ? {}
            : { payload: JSON.stringify(brokenJson(d, like)) ?? 'null' }),
        });
        const said = `${method} ${kind}${id}${ask}: ${x.body.slice(0, 400)}`;
        expect(x.statusCode, said).not.toBe(500);
        expect(x.body, said).not.toMatch(/syntax error at|violates|node_modules/);
      },
      { slowMs: 5000, atLeast: 60 },
    );
  });
  it('bodies that are no JSON, and headers with anything in them, over a real connection', async () => {
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const { port } = h.app.server.address() as AddressInfo;
    const line = (t: string) => t.replace(/[^\x20-\x7e]/g, '').trim();
    const ask = (method: string, path: string, headers: Record<string, string>, body: string) =>
      new Promise<number>((done, fail) => {
        const r = request({ host: '127.0.0.1', port, method, path, headers }, (a) => {
          a.resume();
          a.on('end', () => {
            done(a.statusCode!);
          });
          a.on('error', fail);
        });
        r.on('error', (e: NodeJS.ErrnoException) => {
          if (['ECONNRESET', 'EPIPE'].includes(e.code ?? '')) done(400);
          else fail(e);
        });
        r.end(body);
      });
    await attack(
      async (d) => {
        const r = d.pick(routes.filter((x) => x.method !== 'GET'));
        const body = brokenText(d, ['{"a":1}', '[]', 'a=1&b=2', '']).toWellFormed();
        const headers = {
          'content-type': d.pick([
            'application/json',
            'text/plain',
            'application/x-www-form-urlencoded',
            'multipart/form-data; boundary=x',
            line(brokenText(d, ['application/json'])),
          ]),
          cookie: line(brokenText(d, ['dnb_session=x; dnb_csrf=y'])),
          authorization: line(brokenText(d, ['Bearer x', 'DPoP y', 'Basic eDp5'])),
          'x-forwarded-for': line(brokenText(d, ['1.2.3.4, 5.6.7.8'])),
          'content-length': String(Buffer.byteLength(body)),
        };
        expect(
          await ask(r.method, fill(d, r.url), headers, body),
          `${r.method} ${r.url} ${JSON.stringify(headers)}`,
        ).toBeLessThan(500);
      },
      { slowMs: 5000, atLeast: 60 },
    );
  });
});
