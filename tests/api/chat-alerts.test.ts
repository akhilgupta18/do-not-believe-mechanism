/** Alerts in Slack and Teams: webhook handling, message formats, delivery, permissions. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { alertSweep } from '../../apps/api/src/services/alerts.ts';
import { slackBody, teamsBody } from '../../apps/api/src/services/chat.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { FakeWebhook } from '../helpers/webhook.ts';

const tenant = 'tnt_demo0000000000000000000000000';
const API = '/api/settings/alert-channels';
let h: Harness;
let admin: Client;
const hook = new FakeWebhook();
let slack = '';
let teams = '';
const event = (action: string, label: string, over: object = {}) =>
  h.app.deps.audit.record({
    tenantId: tenant,
    actor: { type: 'system', label: 'test' },
    action,
    result: 'failure',
    target: { type: 'user', id: 'x', label },
    ...over,
  });
const sweep = async () => {
  await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
  return alertSweep(h.app.deps);
};
const row = async (id: string) =>
  (await h.db.one<Record<string, any>>(`SELECT * FROM alert_channels WHERE id = $1`, [id]))!;
const of = (path: string) => hook.posts.filter((p) => p.path === path);

beforeAll(async () => {
  await hook.start();
  h = await createHarness({ allowPrivateIdpUrls: true });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
  await hook.stop();
});
beforeEach(() => {
  hook.posts = [];
  hook.reply = { status: 200, text: 'ok' };
});

describe('channels', () => {
  it('adds channels; the webhook is encrypted and never returned or logged', async () => {
    const a = await admin.post(API, { kind: 'slack', name: '#security', url: hook.url('/slack/secret-part') });
    expect(a.status).toBe(201);
    slack = a.body.id;
    const b = await admin.post(API, {
      kind: 'teams',
      name: 'IT team',
      url: hook.url('/teams/secret-part'),
      categories: ['emergency', 'requests'],
    });
    expect(b.status).toBe(201);
    teams = b.body.id;
    const list = await admin.get(API);
    expect(list.body.items).toMatchObject([
      {
        kind: 'slack',
        name: '#security',
        host: '127.0.0.1',
        enabled: true,
        categories: ['emergency', 'lockouts', 'recovery', 'connectors', 'backups', 'requests', 'updates', 'monitoring'],
      },
      { kind: 'teams', categories: ['emergency', 'requests'] },
    ]);
    const audit = JSON.stringify(await h.db.query(`SELECT * FROM audit_events WHERE action LIKE 'alerts.%'`));
    for (const s of [
      list.text,
      audit,
      (await row(slack)).webhook_url_enc,
      (await admin.get('/api/settings/alerts')).text,
    ])
      expect(s).not.toContain('secret-part');
  });

  it('refuses mixed-up, malformed and internal addresses', async () => {
    for (const [kind, url] of [
      ['slack', 'https://acme.webhook.office.com/x'],
      ['slack', 'https://abc.environment.api.powerplatform.com/x'],
      ['teams', 'https://hooks.slack.com/services/x'],
      ['slack', 'nonsense'],
      ['slack', 'https://u:p@hooks.slack.com/x'],
      ['slack', 'ftp://hooks.slack.com'],
    ]) {
      const r = await admin.post(API, { kind, name: 'x', url });
      expect(r.status, url).toBe(400);
      expect(r.body.error.details.fields[0].path, url).toBe('url');
    }
    h.config.allowPrivateIdpUrls = false; // as in production
    try {
      for (const url of [
        hook.url(),
        'https://127.0.0.1/x',
        'https://169.254.169.254/x',
        'https://10.0.0.1/x',
        'http://hooks.slack.com/x',
      ])
        expect((await admin.post(API, { kind: 'slack', name: 'x', url })).status, url).toBe(400);
    } finally {
      h.config.allowPrivateIdpUrls = true;
    }
  });

  it('sends a test message and explains failures without showing the webhook', async () => {
    expect((await admin.post(`${API}/${slack}/test`)).body.ok).toBe(true);
    expect(hook.posts[0]!.body.blocks[0].text.text).toBe('Test message');
    hook.reply = { status: 404, text: 'no_service' };
    const gone = await admin.post(`${API}/${slack}/test`);
    expect(gone.body).toMatchObject({ ok: false });
    expect(gone.body.message).toContain('no longer accepts');
    expect(gone.body.message).toContain('no_service');
    hook.reply = {
      status: 200,
      text: 'Webhook message delivery failed with error: Microsoft Teams endpoint returned HTTP error 429',
    };
    expect((await admin.post(`${API}/${teams}/test`)).body.ok).toBe(false);
    expect((await admin.patch(`${API}/${teams}`, { url: 'http://127.0.0.1:9/secret-part' })).status).toBe(200);
    const down = await admin.post(`${API}/${teams}/test`);
    expect(down.body.ok).toBe(false);
    expect(down.body.message).not.toContain('secret-part');
    expect((await admin.patch(`${API}/${teams}`, { url: hook.url('/teams/secret-part') })).status).toBe(200);
  });

  it('only settings admins, never an emergency session; at most 10', async () => {
    const auditor = new Client(h.app);
    await auditor.login('dave');
    expect((await auditor.get(API)).status).toBe(200);
    const bg = (await admin.post('/api/emergency-access', {})).body;
    const e = new Client(h.app);
    await e.get('/api/auth/session');
    expect(
      (
        await e.post('/api/auth/emergency', {
          organization: bg.organization,
          account: bg.account,
          password: bg.password,
          code: totp(bg.totpSecret),
        })
      ).status,
    ).toBe(200);
    for (const c of [auditor, e])
      for (const r of [
        await c.post(API, { kind: 'slack', name: 'x', url: hook.url() }),
        await c.patch(`${API}/${slack}`, { enabled: false }),
        await c.del(`${API}/${slack}`),
        await c.post(`${API}/${slack}/test`),
      ])
        expect(r.status).toBe(403);
    const made = await Promise.all(
      Array.from({ length: 12 }, (_, i) => admin.post(API, { kind: 'slack', name: `n${i}`, url: hook.url() })),
    );
    expect(made.filter((r) => r.status === 201)).toHaveLength(8);
    expect(made.filter((r) => r.status === 409)).toHaveLength(4);
    for (const r of made) if (r.status === 201) expect((await admin.del(`${API}/${r.body.id}`)).status).toBe(200);
    expect((await admin.patch(`${API}/alc_missing`, { enabled: false })).status).toBe(404);
  });
});

describe('delivery', () => {
  it('works without a mail server; each channel gets what it chose, once', async () => {
    expect((await admin.get('/api/settings/email')).body.configured).toBe(false);
    await sweep();
    hook.posts = [];
    await event('user.locked', 'bob@corp.test');
    await event('app.emergency_mode_started', 'Payroll', { result: 'success', reason: 'EDR outage' });
    await sweep();
    await sweep();
    expect(of('/slack/secret-part')).toHaveLength(1);
    expect(of('/teams/secret-part')).toHaveLength(1);
    const s = JSON.stringify(of('/slack/secret-part')[0]!.body);
    expect(s).toContain('bob@corp.test');
    expect(s).toContain('EDR outage');
    expect(s).toContain('Emergency mode turned on and 1 more');
    const t = JSON.stringify(of('/teams/secret-part')[0]!.body);
    expect(t).not.toContain('bob@corp.test');
    expect(t).toContain('EDR outage');
  });

  it('a policy request waiting for approval is an alert', async () => {
    const owner = new Client(h.app);
    await owner.login('carol');
    const app = (await h.db.one<{ id: string }>(
      `SELECT id FROM applications WHERE owner_user_id = (SELECT id FROM users WHERE email LIKE 'carol@%') LIMIT 1`,
    ))!.id;
    expect(
      (
        await owner.post('/api/policies/requests', {
          name: 'Contractors to the wiki',
          effect: 'allow',
          subjects: { everyone: true },
          targets: { applications: [app] },
        })
      ).status,
    ).toBe(201);
    await sweep();
    const t = JSON.stringify(of('/teams/secret-part')[0]!.body);
    expect(t).toContain('Policy request waiting for approval');
    expect(t).toContain('Contractors to the wiki');
    expect(t).toContain('/admin/policies');
    expect(t.split('Policy request waiting for approval')).toHaveLength(2); // one alert: its title is not repeated
  });

  it('one broken channel does not hold up the other, and catches up later', async () => {
    const real = (await row(slack)).webhook_url_enc;
    await h.db.query(`UPDATE alert_channels SET webhook_url_enc = 'v1.dk_gone.x.y.z' WHERE id = $1`, [slack]);
    await event('app.emergency_mode_ended', 'Wiki', { result: 'success' });
    await sweep();
    expect(of('/teams/secret-part')).toHaveLength(1);
    expect((await row(slack)).last_error).toContain('Enter it again');
    expect((await row(slack)).failures).toBe(1);
    expect((await admin.post(`${API}/${slack}/test`)).body).toMatchObject({ ok: false });
    expect(
      (await h.db.one<{ target_label: string }>(
        `SELECT target_label FROM audit_events WHERE action = 'alerts.delivery_failing' ORDER BY seq DESC LIMIT 1`,
      ))!.target_label,
    ).toBe('#security');
    await h.db.query(`UPDATE alert_channels SET webhook_url_enc = $2 WHERE id = $1`, [slack, real]);
    await sweep();
    expect(JSON.stringify(of('/slack/secret-part')[0]!.body)).toContain('Wiki');
    expect(await row(slack)).toMatchObject({ failures: 0, last_error: null });
  });

  it('paused channels get nothing, also not afterwards; key rotation keeps webhooks working', async () => {
    await admin.patch(`${API}/${slack}`, { enabled: false });
    await event('user.locked', 'while-paused');
    await sweep();
    await admin.patch(`${API}/${slack}`, { enabled: true, name: '#alerts' });
    await sweep();
    // It hears that it was paused, and resumed; nothing of the time between.
    const heard = JSON.stringify(of('/slack/secret-part').map((p) => p.body));
    expect(heard).toContain('Paused.');
    expect(heard).toContain('Resumed.');
    expect(heard).not.toContain('while-paused');
    expect((await admin.post('/api/settings/encryption/rotate')).status).toBe(200);
    expect((await admin.post(`${API}/${slack}/test`)).body.ok).toBe(true);
    expect((await row(slack)).name).toBe('#alerts');
  });
});

describe('message formats', () => {
  const m = {
    title: 'Account locked',
    intro: 'From Acme',
    items: [
      {
        title: 'Account locked',
        detail: '<!channel> [click](https://evil.test) <https://evil.test|x> @here *b* ' + 'y'.repeat(5000),
      },
    ],
    button: { label: 'Open', url: 'https://c.test/admin/audit' },
  };
  it("Slack: values are plain text, so no mentions or disguised links; within Slack's limits", () => {
    const b = slackBody(m) as any;
    expect(b.text).not.toContain('<!channel>');
    expect(b.unfurl_links).toBe(false);
    for (const x of b.blocks)
      if (x.type === 'section' || x.type === 'header') {
        expect(x.text.type).toBe('plain_text');
        expect(x.text.text.length).toBeLessThanOrEqual(3000);
      }
    expect((slackBody({ ...m, items: Array(21).fill(m.items[0]) }) as any).blocks.length).toBeLessThanOrEqual(50);
  });
  it('Teams: an Adaptive Card whose values are not read as Markdown; under 28 KB', () => {
    const card = (teamsBody(m) as any).attachments[0];
    expect(card.contentType).toBe('application/vnd.microsoft.card.adaptive');
    expect(JSON.stringify(card)).not.toContain('"TextBlock"');
    expect(Buffer.byteLength(JSON.stringify(teamsBody({ ...m, items: Array(21).fill(m.items[0]) })))).toBeLessThan(
      28_000,
    );
  });
});
