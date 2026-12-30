/** Findings of the full review of 2026-12-26: each one stays closed. */
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, sign, type JsonWebKey } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { EventEmitter } from 'node:events';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { alertMessage } from '../../apps/api/src/services/alerts.ts';
import { httpRequest, toolCall } from '../../apps/api/src/services/agentApprovals.ts';
import { closeReview, startReview } from '../../apps/api/src/services/accessReviews.ts';
import { resolveFederatedUser } from '../../apps/api/src/services/federation.ts';
import { openSignedIn } from '../../apps/api/src/services/signIn/gateway.ts';
import { understand, userInCluster } from '../../apps/api/src/services/signIn/kubernetesGateway.ts';
import { markInterrupted } from '../../apps/api/src/services/signIn/recorder.ts';
import { forgetKeys, trustedClaims } from '../../apps/api/src/services/workloadIdentity.ts';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
});
afterAll(async () => h?.close());
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};

it("a partner's provider without domains can't claim the guest of another company", async () => {
  const ada = await as('admin');
  const email = 'eve@other-company.test';
  const g = await ada.post('/api/guests', { email, displayName: 'Eve', company: 'Other', applications: ['app_wiki'] });
  expect(g.status).toBe(201);
  const idp = (id: string, domains: string[]) =>
    h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, claim_mappings, group_mappings, allowed_domains, for_guests) VALUES ($1,$2,$1,'oidc',true,$3,'x','{}','[]',$4,true)`,
      [id, T, `https://${id}.test`, domains],
    );
  await idp('idp_nodomain', []);
  await idp('idp_partner', ['partner.test']);
  await idp('idp_other', ['other-company.test']);
  const sso = (id: string) =>
    resolveFederatedUser(h.app.deps, {
      idp: { id, tenant_id: T, name: id },
      subject: 's',
      email,
      name: 'X',
      emailVerified: true,
      mappedGroups: [],
    });
  await expect(sso('idp_nodomain')).rejects.toThrow(/allowed email domains/);
  await expect(sso('idp_partner')).rejects.toThrow(/other-company.test/);
  expect((await sso('idp_other')).id).toBe(g.body.id);
});

it("an app owner can't look around the network with the sign-in buttons", async () => {
  const carol = await as('carol');
  const draft = await carol.post('/api/apps', {
    name: 'Scan',
    appType: 'ssh',
    internalHost: '10.9.8.7',
    internalPort: 22,
    publicAlias: 'scan-ssh',
    connectorGroupId: 'cg_hq',
  });
  expect(draft.status, draft.text).toBe(201);
  expect(
    (
      await carol.put(`/api/apps/${draft.body.id}/sign-in`, {
        kind: 'ssh',
        logins: ['deploy'],
        hostKey: `SHA256:${'A'.repeat(43)}`,
      })
    ).status,
  ).toBe(200);
  for (const what of ['host-key', 'test']) {
    const r = await carol.post(`/api/apps/${draft.body.id}/sign-in/${what}`);
    expect([r.status, r.body.error?.details?.reason], what).toEqual([403, 'ADDRESS_NOT_APPROVED']);
  }
});

it("guests and people who left can't become owners", async () => {
  const ada = await as('admin');
  const made = await ada.post('/api/guests', {
    email: 'owner@partner.test',
    displayName: 'G',
    company: 'P',
    applications: ['app_wiki'],
  });
  expect(made.status).toBe(201);
  const id = made.body.id as string;
  for (const who of [id, 'usr_bob']) {
    if (who === 'usr_bob') await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_bob'`);
    try {
      expect((await ada.patch('/api/apps/app_wiki', { ownerUserId: who })).status, who).toBe(400);
      expect(
        (
          await ada.post('/api/apps', {
            name: 'G',
            appType: 'web',
            internalHost: 'x.corp',
            publicAlias: 'nobodys',
            ownerUserId: who,
          })
        ).status,
        who,
      ).toBe(400);
    } finally {
      await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_bob'`);
    }
  }
  expect(
    (
      await ada.post('/api/apps', {
        name: 'G',
        appType: 'web',
        internalHost: 'x.corp',
        publicAlias: 'guest-owned',
        ownerUserId: id,
      })
    ).status,
  ).toBe(400);
  expect((await ada.post('/api/agents', { name: 'G', ownerUserId: id })).status).toBe(404);
});

it('the person who approves sees that the agent signs in with something else, and nothing is invisible', () => {
  const ask = (headers: Record<string, string>, body = 'x') =>
    httpRequest({ method: 'POST', path: '/pay', headers, body: Buffer.from(body), tooLarge: false });
  const plain = ask({});
  const other = ask({ cookie: 'sid=admin', authorization: 'Basic abc' });
  if (!plain.ok || !other.ok) throw new Error('refused');
  expect(other.hash).not.toBe(plain.hash);
  expect(other.asked.headers).toEqual({ cookie: '[REDACTED]', authorization: '[REDACTED]' });
  for (const c of ['\u00ad', '\u3164', '\u{e0041}', '\ufe00', '\u115f', '\u061c']) {
    expect(ask({}, `a${c}b`).ok, c.codePointAt(0)!.toString(16)).toBe(false);
    expect(toolCall('t', { arguments: { q: `a${c}b` } }).ok).toBe(false);
    expect(toolCall('t', { arguments: { [`a${c}b`]: 1 } }).ok).toBe(false);
  }
  expect(ask({}, 'Grüße ⚠️ 日本語 привет').ok).toBe(true);
  expect(toolCall('t', { arguments: { q: '⚠️' } }).ok).toBe(true);
});

it('two people are never one user in a cluster; old addresses of the proxy are refused', () => {
  expect(userInCluster('é@x.test')).not.toBe(userInCluster('è@x.test'));
  expect(userInCluster('é@x.test')).toBe('dnb:%C3%A9@x.test');
  expect(typeof understand('GET', '/api/v1/proxy/namespaces/web/pods/a')).toBe('string');
});

it("jobs that start together wait for the issuer's keys instead of being refused", async () => {
  const k = generateKeyPairSync('rsa', { modulusLength: 2048 });
  let asked = 0;
  let issuer = '';
  const s: Server = createServer((q, r) => {
    asked++;
    setTimeout(
      () =>
        r.end(
          JSON.stringify(
            q.url === '/keys'
              ? { keys: [{ ...k.publicKey.export({ format: 'jwk' }), kid: 'a' }] as JsonWebKey[] }
              : { issuer, jwks_uri: `${issuer}/keys` },
          ),
        ),
      50,
    );
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  issuer = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const head = `${b({ alg: 'RS256', kid: 'a' })}.${b({ iss: issuer, aud: 'me', sub: 'job', iat: now, exp: now + 60 })}`;
  const token = `${head}.${sign('sha256', Buffer.from(head), k.privateKey).toString('base64url')}`;
  try {
    forgetKeys();
    const all = await Promise.all(
      Array.from({ length: 8 }, () =>
        trustedClaims({ issuer, subject: 'job', claims: {} }, token, { audiences: ['me'], allowPrivate: true }),
      ),
    );
    expect(all.every((c) => c.sub === 'job')).toBe(true);
    expect(asked).toBe(2);
  } finally {
    s.close();
  }
});

it('a recording that starts when the connection has just ended is closed, not left running', async () => {
  const appRow = (await h.db.one<{ id: string; name: string; internal_host: string }>(
    `SELECT id, name, internal_host FROM applications WHERE id = 'app_wiki'`,
  ))!;
  const { deps } = h.app;
  const stream = Object.assign(new EventEmitter(), {
    sid: 1,
    connectorId: 'c',
    bytesIn: 0,
    bytesOut: 0,
    write: () => true,
    end: () => undefined,
    pause: () => undefined,
    resume: () => undefined,
  }) as never;
  const slow = Object.create(deps.db) as typeof deps.db;
  slow.query = (async (sql: string, p: unknown[]) => {
    if (sql.includes('INSERT INTO session_recordings')) {
      gate.end();
      await new Promise((r) => setTimeout(r, 50));
    }
    return deps.db.query(sql, p);
  }) as never;
  const settings = { groups: ['dnb:dev'], namespaces: [] };
  const secret_enc = await deps.keys.encrypt(T, 'app.sign_in', 'x'.repeat(24));
  const gate = openSignedIn(
    { db: slow, keys: deps.keys, audit: deps.audit, live: deps.live, log: { warn: () => undefined } },
    {
      tenantId: T,
      requestId: 'r',
      actor: { type: 'user', id: 'usr_alice', label: 'alice@x.test' },
      app: appRow,
      stream,
      open: async () => stream,
      signIn: {
        application_id: appRow.id,
        tenant_id: T,
        kind: 'kubernetes',
        target: '',
        settings,
        secret_enc,
        record: true,
        watch: false,
        version: 1,
        updated_at: new Date(),
      },
    },
  );
  await new Promise((r) => setTimeout(r, 100));
  gate.write(
    Buffer.from(
      'GET /api/v1/namespaces/web/pods/a/exec?command=ls HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n',
    ),
  );
  await expect
    .poll(
      async () =>
        await h.db.one<{ n: number; open: number }>(
          `SELECT count(*)::int AS n, count(*) FILTER (WHERE ended_at IS NULL)::int AS open FROM session_recordings WHERE kind = 'kubernetes'`,
        ),
      { timeout: 5000 },
    )
    .toEqual({ n: 1, open: 0 });
});

it('an interrupted recording is marked within a minute, not an hour', async () => {
  await h.db.query(
    `INSERT INTO session_recordings (id, tenant_id, application_id, actor_type, actor_id, actor_label, kind, key_enc, last_at) VALUES ('rec_old', $1, 'app_wiki', 'user', 'usr_alice', 'a', 'ssh', 'x', now() - interval '6 minutes')`,
    [T],
  );
  await markInterrupted(h.db);
  expect(
    (await h.db.one<{ end_reason: string }>(`SELECT end_reason FROM session_recordings WHERE id = 'rec_old'`))!
      .end_reason,
  ).toBe('interrupted');
  expect(readFileSync('apps/api/src/services/jobs.ts', 'utf8')).toMatch(
    /every\(60_000, \(\) => markInterrupted\(d\.db\)/,
  );
});

it('ending a large access review removes everything, keeps the log whole, and holds it only for a moment', async () => {
  const people = 3000;
  const { deps } = h.app;
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status) SELECT 'usr_many' || i, $1, 'many' || i || '@${DEMO_DOMAIN}', 'Many ' || i, 'active' FROM generate_series(1, $2::int) i`,
    [T, people],
  );
  await h.db.query(
    `INSERT INTO group_memberships (tenant_id, group_id, user_id) SELECT $1, 'grp_engineering', 'usr_many' || i FROM generate_series(1, $2::int) i`,
    [T, people],
  );
  const who = { tenantId: T, actor: { type: 'system' as const, label: 'test' } };
  const r = await startReview(deps, who, {
    name: 'Big',
    days: 1,
    unanswered: 'remove',
    scope: { applications: ['app_gitlab'] },
    createdBy: null,
  });
  expect(r.items).toBeGreaterThanOrEqual(people);
  const out = await closeReview(deps, who, r.id, null, null);
  expect(out!.removed_unanswered).toBeGreaterThanOrEqual(people);
  expect(
    (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM access_removals WHERE review_id = $1`, [r.id]))!.n,
  ).toBe(out!.removed_unanswered);
  expect(
    (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE action = 'access.removed' AND details->>'reviewId' = $1`,
      [r.id],
    ))!.n,
  ).toBe(out!.removed_unanswered);
  expect(await deps.audit.verify(T)).toMatchObject({ ok: true });
}, 60_000);

const chatText = (action: string) =>
  JSON.stringify(
    alertMessage({
      to: ['a@x.test'],
      organization: 'Acme',
      consoleUrl: 'https://dnb.test',
      category: 'requests',
      events: [
        { action, actor_label: 'Alice', target_label: 'Wiki', details: {}, occurred_at: new Date(), result: 'info' },
      ],
    } as never),
  );
it('alerts lead to the page where something can be done; CI pulls images by their names', () => {
  expect(chatText('session.waiting_for_watcher')).toContain('/admin/recordings');
  expect(chatText('access_review.started')).toContain('/admin/access-reviews');
  expect(readFileSync('.github/workflows/ci.yml', 'utf8')).toMatch(/grep -ohE "\(mysql/);
});
