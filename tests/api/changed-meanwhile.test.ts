/** Two administrators have the same settings open: the later save must not undo the earlier one without a word. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FakeSmtp } from '../helpers/smtp.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
let ada: Client;
let ben: Client;
const smtp = new FakeSmtp();
beforeAll(async () => {
  await smtp.start();
  h = await createHarness({ smtpAllowedHosts: [`localhost:${smtp.port}`], allowPrivateIdpUrls: true });
  ada = new Client(h.app);
  await ada.login('admin');
  ben = new Client(h.app);
  await ben.login('admin');
});
afterAll(async () => {
  await h?.close();
  await smtp.stop();
});

const mail = (o: object = {}) => ({
  host: 'localhost',
  port: smtp.port,
  security: 'none',
  fromAddress: 'it@corp.test',
  fromName: 'IT',
  ...o,
});
type Doc = Record<string, any>;
interface Case {
  name: string;
  read: (c: Client) => Promise<Doc>;
  save: (c: Client, seen: string | undefined, n: 1 | 2) => ReturnType<Client['put']>;
  saved: (d: Doc) => unknown;
  first: unknown;
  second: unknown;
}
let idp = '';
let ssh = '';
let guest = '';
let channel = '';
const cases: Case[] = [
  {
    name: 'the mail server',
    read: async (c) => (await c.get('/api/settings/email')).body,
    save: (c, seen, n) => c.put('/api/settings/email', mail({ fromName: `IT ${n}`, seen })),
    saved: (d) => d.fromName,
    first: 'IT 1',
    second: 'IT 2',
  },
  {
    name: 'alerts by email',
    read: async (c) => (await c.get('/api/settings/alerts')).body,
    save: (c, seen, n) =>
      c.put('/api/settings/alerts', {
        enabled: true,
        toAdmins: true,
        extraRecipients: [`p${n}@corp.test`],
        categories: ['lockouts'],
        seen,
      }),
    saved: (d) => d.extraRecipients,
    first: ['p1@corp.test'],
    second: ['p2@corp.test'],
  },
  {
    name: 'a chat channel',
    read: async (c) => (await c.get('/api/settings/alert-channels')).body.items.find((x: Doc) => x.id === channel),
    save: (c, seen, n) =>
      c.patch(`/api/settings/alert-channels/${channel}`, { categories: n === 1 ? ['backups'] : ['updates'], seen }),
    saved: (d) => d.categories,
    first: ['backups'],
    second: ['updates'],
  },
  {
    name: 'an identity provider',
    read: async (c) => (await c.get(`/api/identity-providers/${idp}`)).body,
    save: (c, seen, n) => c.patch(`/api/identity-providers/${idp}`, { allowedDomains: [`d${n}.test`], seen }),
    saved: (d) => d.allowed_domains,
    first: ['d1.test'],
    second: ['d2.test'],
  },
  {
    name: 'how DNB signs in to an app',
    read: async (c) => (await c.get(`/api/apps/${ssh}/sign-in`)).body,
    save: (c, seen, n) =>
      c.put(`/api/apps/${ssh}/sign-in`, {
        kind: 'ssh',
        logins: [`login${n}`],
        hostKey: `SHA256:${'A'.repeat(43)}`,
        seen,
      }),
    saved: (d) => d.settings.logins,
    first: ['login1'],
    second: ['login2'],
  },
  {
    name: 'the apps of a guest',
    read: async (c) => (await c.get('/api/guests')).body.items.find((x: Doc) => x.id === guest),
    save: (c, seen, n) =>
      c.patch(`/api/guests/${guest}`, { applications: [n === 1 ? 'app_wiki' : 'app_grafana'], seen }),
    saved: (d) => d.applications.map((x: Doc) => x.id),
    first: ['app_wiki'],
    second: ['app_grafana'],
  },
];
beforeAll(async () => {
  const made = async (r: ReturnType<Client['post']>) => {
    const x = await r;
    expect(x.status, x.text).toBeLessThan(300);
    return x.body.id as string;
  };
  await ada.put('/api/settings/email', mail());
  channel = await made(
    ada.post('/api/settings/alert-channels', { kind: 'slack', name: 'Ops', url: 'http://127.0.0.1:9/hook' }),
  );
  idp = await made(
    ada.post('/api/identity-providers', {
      name: 'Okta',
      kind: 'oidc',
      issuerUrl: 'https://corp.okta.test',
      clientId: 'abc',
    }),
  );
  ssh = await made(
    ada.post('/api/apps', {
      name: 'Bastion 2',
      appType: 'ssh',
      internalHost: 'bastion.corp.test',
      internalPort: 22,
      publicAlias: 'bastion2',
      sensitivity: 'low',
      connectorGroupId: 'cg_hq',
    }),
  );
  guest = await made(
    ada.post('/api/guests', { email: 'g@partner.test', displayName: 'G', company: 'Partner', applications: [] }),
  );
});

describe('saving settings somebody else changed meanwhile', () => {
  it.each(cases)('$name: refused and said, the first change stays; after looking again it works', async (k) => {
    const a = await k.read(ada);
    const b = await k.read(ben);
    expect(a.seen).toMatch(/^[0-9a-f]{32}$/);
    expect(b.seen).toBe(a.seen);
    const first = await k.save(ada, a.seen, 1);
    expect(first.status, first.text).toBe(200);
    const late = await k.save(ben, b.seen, 2);
    expect(late.status, late.text).toBe(409);
    expect(late.body.error).toMatchObject({
      message: expect.stringMatching(/Someone else changed this meanwhile. Nothing was saved/),
      details: { reason: 'CHANGED_MEANWHILE' },
    });
    const now = await k.read(ben);
    expect(k.saved(now)).toEqual(k.first);
    expect(now.seen).not.toBe(a.seen);
    const again = await k.save(ben, now.seen, 2);
    expect(again.status, again.text).toBe(200);
    expect(k.saved(await k.read(ada))).toEqual(k.second);
  });
  it.each(cases)("$name: a script that doesn't say what it saw saves as before", async (k) => {
    const r = await k.save(ada, undefined, 1);
    expect(r.status, r.text).toBe(200);
    expect(k.saved(await k.read(ada))).toEqual(k.first);
  });
  it('both at the same moment: one wins, the other hears of it', async () => {
    for (const k of cases.filter((c) => /sign|mail server|alerts by/.test(c.name))) {
      const s = (await k.read(ada)).seen;
      const r = await Promise.all([k.save(ada, s, 2), k.save(ben, s, 2)]);
      expect(
        r.map((x) => x.status).sort((x, y) => x - y),
        k.name,
      ).toEqual([200, 409]);
    }
  });
  it('only a test login or a sent email is no change', async () => {
    const before = (await cases[0]!.read(ada)).seen;
    expect((await ada.post('/api/settings/email/test')).body.ok).toBe(true);
    expect((await cases[0]!.read(ada)).seen).toBe(before);
    const p = (await cases[3]!.read(ada)).seen;
    await h.db.query(
      `UPDATE identity_providers SET last_test_at = now(), last_test_result = '{"ok":true}' WHERE id = $1`,
      [idp],
    );
    expect((await cases[3]!.read(ada)).seen).toBe(p);
  });
});
