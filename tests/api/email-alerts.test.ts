/**
 * Outgoing email (the organization's own mail server), emailed invitations, and security alerts that follow
 * the audit log. A fake SMTP server catches the messages.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import {
  alertSweep,
  backupStateSweep,
  deliverAlerts,
  LOCKOUT_PAUSE_SECONDS,
  MAX_LISTED,
  PAUSE_SECONDS,
} from '../../apps/api/src/services/alerts.ts';
import { layout, resolveMailServer } from '../../apps/api/src/services/email.ts';
import { connectorHealthSweep } from '../../apps/api/src/services/jobs.ts';
import { Client, createHarness, DEMO_DOMAIN, FakeConnector, inviteToken, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';

let h: Harness;
let admin: Client;
const tenant = 'tnt_demo0000000000000000000000000';
const smtp = new FakeSmtp();
const other = new FakeSmtp();
const server = () => ({
  host: 'localhost',
  port: smtp.port,
  security: 'none',
  fromAddress: 'it@corp.test',
  fromName: 'Corp IT',
});
const channel = async () =>
  (await h.db.one<{
    id: string;
    cursor_seq: string;
    failures: number;
    last_error: string | null;
    enabled: boolean;
    next_attempt_at: Date;
  }>(`SELECT * FROM alert_channels WHERE tenant_id = $1`, [tenant]))!;
const due = () => h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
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
  await due();
  return alertSweep(h.app.deps);
};

beforeAll(async () => {
  await smtp.start();
  await other.start();
  h = await createHarness({
    smtpAllowedHosts: [`localhost:${smtp.port}`, `localhost:${other.port}`],
    backupMaxAgeHours: 26,
  });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
  await smtp.stop();
  await other.stop();
});
beforeEach(() => {
  smtp.mails = [];
  smtp.down = false;
  smtp.refuse.clear();
});

describe('mail server settings', () => {
  it('without a mail server nothing is sent and invitations work as before', async () => {
    expect((await admin.get('/api/settings/email')).body).toEqual({ configured: false, seen: expect.any(String) });
    const r = await admin.post('/api/users/invite', { email: 'nomail@corp.test', displayName: 'No Mail' });
    expect(r.status).toBe(201);
    expect(r.body).toMatchObject({ emailed: false });
    expect(inviteToken(r.body.inviteUrl)).toBeTruthy();
    expect((await admin.post('/api/settings/email/test')).status).toBe(409);
    expect(
      (
        await admin.put('/api/settings/alerts', {
          enabled: true,
          toAdmins: true,
          extraRecipients: [],
          categories: ['lockouts'],
        })
      ).status,
    ).toBe(409);
  });

  it('refuses internal servers, odd ports and unencrypted connections unless the operator allowed the relay', async () => {
    const put = (o: object) => admin.put('/api/settings/email', { ...server(), security: 'starttls', ...o });
    for (const [o, path] of [
      [{ host: '127.0.0.1', port: 587 }, 'host'],
      [{ host: '10.1.2.3', port: 25 }, 'host'],
      [{ host: '169.254.169.254', port: 25 }, 'host'],
      [{ host: 'localhost', port: 587 }, 'host'],
      [{ host: '::1', port: 25 }, 'host'],
      [{ host: '8.8.8.8', port: 6379 }, 'port'],
      [{ host: '8.8.8.8', port: 25, security: 'none' }, 'security'],
      [{ host: 'http://x/' }, 'host'],
      [{ fromAddress: 'a@break-glass.invalid' }, 'fromAddress'],
      [{ fromName: 'x\r\nBcc: a@b.c' }, 'fromName'],
    ] as const) {
      const r = await put(o);
      expect(r.status, JSON.stringify(o)).toBe(400);
      expect(r.body.error.details.fields[0].path, JSON.stringify(o)).toBe(path);
    }
    await expect(
      resolveMailServer({ smtpAllowedHosts: ['relay.corp'] }, { host: '10.0.0.5', port: 25, security: 'none' }),
    ).rejects.toThrow();
    expect(
      await resolveMailServer({ smtpAllowedHosts: ['10.0.0.5'] }, { host: '10.0.0.5', port: 25, security: 'none' }),
    ).toBe('10.0.0.5');
    await expect(
      resolveMailServer({ smtpAllowedHosts: ['10.0.0.5'] }, { host: '10.0.0.5', port: 6379, security: 'none' }),
    ).rejects.toThrow(); // an entry without a port means mail ports
  });

  it('never sends credentials unencrypted, and a stored password stays with its server and username', async () => {
    expect((await admin.put('/api/settings/email', { ...server(), username: 'u', password: 'p' })).status).toBe(400);
    const tls = { ...server(), security: 'tls', username: 'mailer', password: 'mail-secret-1' };
    expect((await admin.put('/api/settings/email', { ...tls, password: undefined })).status).toBe(400);
    expect((await admin.put('/api/settings/email', tls)).status).toBe(200);
    const got = (await admin.get('/api/settings/email')).body;
    expect(got).toMatchObject({ configured: true, username: 'mailer', hasPassword: true });
    expect(JSON.stringify(got)).not.toContain('mail-secret-1');
    const enc = (await h.db.one<{ password_enc: string }>(`SELECT password_enc FROM email_settings`))!.password_enc;
    expect(enc).not.toContain('mail-secret-1');
    const again = { ...tls, password: undefined };
    expect((await admin.put('/api/settings/email', { ...again, fromName: 'New name' })).status).toBe(200); // same server: kept
    expect((await admin.put('/api/settings/email', { ...again, port: other.port })).status).toBe(400); // another server
    expect((await admin.put('/api/settings/email', { ...again, username: 'someone-else' })).status).toBe(400);
    const audit = JSON.stringify(
      await h.db.query(
        `SELECT details FROM audit_events WHERE action IN ('email.settings_added', 'email.settings_changed')`,
      ),
    );
    expect(audit).toContain('"newSignIn":true');
    expect(audit).not.toContain('mail-secret-1');
  });

  it('refuses a server whose certificate is not trusted, before sending the password', async () => {
    x509.cryptoProvider.set(webcrypto as unknown as Crypto);
    const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
    const keys = (await webcrypto.subtle.generateKey(alg, true, ['sign', 'verify'])) as CryptoKeyPair;
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      name: 'CN=localhost',
      keys,
      signingAlgorithm: alg,
      notBefore: new Date(Date.now() - 1000),
      notAfter: new Date(Date.now() + 3600_000),
      extensions: [new x509.SubjectAlternativeNameExtension([{ type: 'dns', value: 'localhost' }])],
    });
    const key = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----\n`;
    const fake = await new FakeSmtp().start({ key, cert: cert.toString('pem') });
    h.config.smtpAllowedHosts.push(`localhost:${fake.port}`);
    expect(
      (
        await admin.put('/api/settings/email', {
          ...server(),
          port: fake.port,
          security: 'tls',
          username: 'u',
          password: 'p-secret',
        })
      ).status,
    ).toBe(200);
    const r = await admin.post('/api/settings/email/test');
    expect(r.body).toMatchObject({ ok: false });
    expect(r.body.message).toMatch(/certificate/i);
    expect(fake.commands).toEqual([]);
    await fake.stop();
    // STARTTLS is required, not optional: a server (or someone in between) that doesn't offer it gets nothing.
    expect(
      (
        await admin.put('/api/settings/email', {
          ...server(),
          security: 'starttls',
          username: 'u',
          password: 'p-secret',
        })
      ).status,
    ).toBe(200);
    smtp.commands = [];
    expect((await admin.post('/api/settings/email/test')).body.ok).toBe(false);
    expect(smtp.commands.join()).not.toMatch(/AUTH|MAIL FROM/i);
    expect(smtp.mails).toEqual([]);
  });

  it('sends a test email to the admin who asked, and shows failures in plain words', async () => {
    expect((await admin.put('/api/settings/email', server())).status).toBe(200);
    expect((await admin.get('/api/settings/email')).body).toMatchObject({
      username: '',
      hasPassword: false,
      lastSuccessAt: null,
      lastError: null,
    });
    expect((await admin.post('/api/settings/email/test')).body).toMatchObject({ ok: true });
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.mails[0]).toMatchObject({ from: 'it@corp.test', to: [`admin@${DEMO_DOMAIN}`] });
    expect(smtp.mails[0]!.raw).toMatch(/^From: "?Corp IT"? <it@corp\.test>/m);
    expect(smtp.mails[0]!.raw).toMatch(/^Auto-Submitted: auto-generated/m);
    expect((await admin.get('/api/settings/email')).body.lastSuccessAt).toBeTruthy();
    smtp.refuse.add(`admin@${DEMO_DOMAIN}`);
    const r = await admin.post('/api/settings/email/test');
    expect(r.body.ok).toBe(false);
    expect(r.body.message).toContain('550 no such user');
    expect((await admin.get('/api/settings/email')).body.lastError).toContain('550');
  });

  it('only settings admins can change it, and never from an emergency session', async () => {
    const auditor = new Client(h.app);
    await auditor.login('dave');
    expect((await auditor.get('/api/settings/email')).status).toBe(200);
    expect((await auditor.get('/api/settings/alerts')).status).toBe(200);
    for (const r of [
      await auditor.put('/api/settings/email', server()),
      await auditor.del('/api/settings/email'),
      await auditor.post('/api/settings/email/test'),
    ])
      expect(r.status).toBe(403);
    const alice = new Client(h.app);
    await alice.login('alice');
    for (const r of [
      await alice.get('/api/settings/email'),
      await alice.put('/api/settings/email', server()),
      await alice.post('/api/settings/email/test'),
      await alice.get('/api/settings/alerts'),
    ])
      expect(r.status).toBe(403);
    // A real emergency session has every permission, but must not redirect the alarms about itself.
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
    for (const r of [
      await e.put('/api/settings/email', server()),
      await e.del('/api/settings/email'),
      await e.post('/api/settings/email/test'),
      await e.put('/api/settings/alerts', {
        enabled: false,
        toAdmins: true,
        extraRecipients: [],
        categories: ['emergency'],
      }),
    ]) {
      expect(r.status).toBe(403);
      expect(r.body.error.message).toContain('Emergency sessions');
    }
  });
});

describe('emailed invitations', () => {
  it('emails the link; it works once; the invited name never reaches the email', async () => {
    const r = await admin.post('/api/users/invite', {
      email: 'New.Person@corp.test',
      displayName: 'Click http://evil.test now',
    });
    expect(r.body).toMatchObject({ emailed: true });
    const m = smtp.mails[0]!;
    expect(m.to).toEqual(['new.person@corp.test']);
    expect(m.text).toContain(r.body.inviteUrl);
    expect(m.raw).not.toContain('evil.test');
    expect(m.text).toContain(`admin@${DEMO_DOMAIN}`);
    const url = /https?:\S+accept-invite#token=\S+/.exec(m.text)![0];
    expect(url).toBe(r.body.inviteUrl);
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect(
      (await c.post('/api/auth/accept-invite', { token: inviteToken(url), password: 'A-long-Passw0rd-1' })).status,
    ).toBe(200);
    expect((await admin.post(`/api/users/${r.body.id}/resend-invite`)).status).toBe(409);
  });

  it('a failed email still creates the user and returns the link; sending again replaces the link', async () => {
    smtp.down = true;
    const r = await admin.post('/api/users/invite', { email: 'later@corp.test', displayName: 'Later' });
    expect(r.status).toBe(201);
    expect(r.body.emailed).toBe(false);
    expect(r.body.emailError).toContain('421');
    expect(r.body.inviteUrl).toBeTruthy();
    smtp.down = false;
    const again = await admin.post(`/api/users/${r.body.id}/resend-invite`);
    expect(again.body).toMatchObject({ emailed: true });
    expect(again.body.inviteUrl).not.toBe(r.body.inviteUrl);
    expect(smtp.mails).toHaveLength(1);
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect(
      (await c.post('/api/auth/accept-invite', { token: inviteToken(r.body.inviteUrl), password: 'A-long-Passw0rd-1' }))
        .status,
    ).toBe(404);
    expect(
      (
        await c.post('/api/auth/accept-invite', {
          token: inviteToken(again.body.inviteUrl),
          password: 'A-long-Passw0rd-1',
        })
      ).status,
    ).toBe(200);
    smtp.refuse.add('typo@corp.test');
    const typo = await admin.post('/api/users/invite', { email: 'typo@corp.test', displayName: 'Typo' });
    expect(typo.body.emailError).toContain('550');
    expect((await admin.get('/api/settings/email')).body.lastError).toBeNull(); // the server itself works
    const quiet = await admin.post('/api/users/invite', {
      email: 'quiet@corp.test',
      displayName: 'Quiet',
      sendEmail: false,
    });
    expect(quiet.body.emailed).toBe(false);
    expect(smtp.mails).toHaveLength(1);
    expect(
      (await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'user.invite_emailed' AND result = 'failure'`))
        .length,
    ).toBe(2);
  });
});

describe('alerts', () => {
  it('start with email, go to active admins only, and skip what happened before', async () => {
    const a = (await admin.get('/api/settings/alerts')).body;
    expect(a).toMatchObject({
      emailConfigured: true,
      enabled: true,
      toAdmins: true,
      extraRecipients: [],
      categories: ['emergency', 'lockouts', 'recovery', 'connectors', 'backups', 'requests', 'updates', 'monitoring'],
      backupsMonitored: true,
    });
    expect(a.admins).toContain(`admin@${DEMO_DOMAIN}`);
    expect(a.admins).not.toContain(`alice@${DEMO_DOMAIN}`);
    await sweep();
    smtp.mails = [];
    expect(await sweep()).toBe(0);
    expect(smtp.mails).toEqual([]);
  });

  it('a locked account is an audit event and an alert', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    for (let i = 0; i < 5; i++) await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: 'wrong' });
    expect((await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'user.locked'`)).length).toBe(1);
    await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: 'wrong' });
    expect((await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'user.locked'`)).length).toBe(1); // once per lock
    expect(await sweep()).toBe(1);
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.mails[0]!.subject).toContain('Account locked');
    expect(smtp.mails[0]!.text).toContain(`bob@${DEMO_DOMAIN}`);
    expect(await sweep()).toBe(0);
    expect(smtp.mails).toHaveLength(1); // never twice
  });

  it('waits between emails and then sends everything together, emergencies first', async () => {
    await event('user.locked', 'first@corp.test');
    await sweep();
    expect(smtp.mails).toHaveLength(1);
    const wait = async () => (new Date((await channel()).next_attempt_at).getTime() - Date.now()) / 1000;
    expect(await wait()).toBeGreaterThan(LOCKOUT_PAUSE_SECONDS - 30); // anyone can cause lockouts
    for (let i = 0; i < MAX_LISTED + 5; i++) await event('user.locked', `flood${i}@corp.test`);
    await event('auth.break_glass', 'anyone');
    await event('connector.heartbeat_failed', 'hq');
    expect(await alertSweep(h.app.deps)).toBe(0);
    expect(smtp.mails).toHaveLength(1); // still pausing
    await event('auth.break_glass', 'bg-1', { result: 'success', sourceIp: '203.0.113.9' });
    expect(await alertSweep(h.app.deps)).toBe(MAX_LISTED + 7); // an emergency does not wait
    expect(await wait()).toBeLessThan(PAUSE_SECONDS + 1);
    expect(smtp.mails).toHaveLength(2);
    const m = smtp.mails[1]!;
    expect(m.subject).toContain(`Emergency account used and ${MAX_LISTED + 6} more`);
    expect(m.text).toContain('203.0.113.9');
    expect(m.text).toContain('And 7 more');
  });

  it('leaves out noise: failed emergency sign-ins, a connector starting for the first time', async () => {
    await event('auth.break_glass', 'nobody');
    await event('connector.healthy', 'new', { result: 'success', details: { from: 'pending' } });
    await event('auth.login', 'x');
    const before = BigInt((await channel()).cursor_seq);
    expect(await sweep()).toBe(0);
    expect(smtp.mails).toEqual([]);
    expect(BigInt((await channel()).cursor_seq)).toBeGreaterThan(before);
  });

  it('reports a connector going offline and coming back', async () => {
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    await sweep();
    smtp.mails = [];
    await h.db.query(
      `UPDATE connectors SET last_heartbeat_at = now() - interval '10 minutes' WHERE status = 'healthy'`,
    );
    await connectorHealthSweep(h.app.deps);
    await sweep();
    expect(smtp.mails[0]!.subject).toContain('Connector offline');
    await fc.heartbeat();
    await sweep();
    expect(smtp.mails[1]!.subject).toContain('Connector back online');
  });

  it('loses nothing while the mail server is down: backs off, records it once, then sends', async () => {
    const failing = async () =>
      (await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'alerts.delivery_failing'`)).length;
    const before = await failing();
    const recovered = async () =>
      (await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'alerts.delivery_recovered'`)).length;
    const wasRecovered = await recovered();
    smtp.down = true;
    await event('user.locked', 'during-outage@corp.test');
    expect(await sweep()).toBe(0);
    expect(await sweep()).toBe(0);
    const c = await channel();
    expect(c.failures).toBe(2);
    expect(c.last_error).toContain('421');
    expect(new Date(c.next_attempt_at).getTime()).toBeGreaterThan(Date.now() + 30_000);
    expect((await failing()) - before).toBe(1);
    expect((await admin.get('/api/settings/alerts')).body.lastError).toContain('421');
    smtp.down = false;
    expect(await sweep()).toBe(1);
    expect(smtp.mails[0]!.text).toContain('during-outage@corp.test');
    expect((await recovered()) - wasRecovered).toBe(1);
  });

  it('two replicas never send the same alert twice', async () => {
    await event('user.locked', 'race@corp.test');
    await due();
    const { id } = await channel();
    const r = await Promise.all([
      deliverAlerts(h.app.deps, id),
      deliverAlerts(h.app.deps, id),
      deliverAlerts(h.app.deps, id),
    ]);
    expect(r.filter((x) => x === 1)).toHaveLength(1);
    expect(smtp.mails).toHaveLength(1);
  });

  it('extra addresses, chosen categories, a refused recipient, and turning alerts off and on', async () => {
    const set = (o: object) =>
      admin.put('/api/settings/alerts', {
        enabled: true,
        toAdmins: false,
        extraRecipients: ['SOC@corp.test', 'soc@corp.test', 'gone@corp.test'],
        categories: ['emergency'],
        ...o,
      });
    expect((await set({ extraRecipients: [] })).status).toBe(400);
    expect((await set({ categories: [] })).status).toBe(400);
    expect((await set({})).status).toBe(200);
    expect((await admin.get('/api/settings/alerts')).body.extraRecipients).toEqual(['soc@corp.test', 'gone@corp.test']);
    await expect.poll(() => smtp.mails.map((m) => m.subject).join()).toMatch(/Email alerts changed/);
    smtp.mails = []; // the administrators hear that they get none any more
    smtp.refuse.add('gone@corp.test');
    await event('user.locked', 'not-chosen@corp.test');
    await event('app.emergency_mode_started', 'Payroll', { result: 'success', reason: 'EDR outage' });
    expect(await sweep()).toBe(1);
    expect(smtp.mails[0]!.to).toEqual(['soc@corp.test']);
    expect(smtp.mails[0]!.text).toContain('EDR outage');
    expect((await channel()).last_error).toContain('gone@corp.test');
    await set({ enabled: false });
    await event('app.emergency_mode_ended', 'While off');
    expect(await sweep()).toBe(0);
    await set({});
    expect(await sweep()).toBe(0);
    await event('app.emergency_mode_ended', 'After');
    expect(await sweep()).toBe(1);
    expect(smtp.mails).toHaveLength(2);
    expect(smtp.mails[1]!.text).not.toContain('While off');
    await set({ toAdmins: true, extraRecipients: [], categories: ['emergency', 'lockouts', 'connectors', 'backups'] });
  });

  it('failed, overdue and recovered backups are each reported once', async () => {
    const run = (ok: boolean, ago: string) =>
      asOwner(h.db, (t) =>
        t.query(
          `INSERT INTO backup_runs (started_at, finished_at, ok, error) VALUES (now() - $2::interval, now() - $2::interval, $1, 'bucket secret-name unreachable')`,
          [ok, ago],
        ),
      );
    expect(await backupStateSweep(h.app.deps)).toBeNull(); // new installation: not overdue yet
    expect(await backupStateSweep(h.app.deps, new Date(Date.now() + 365 * 24 * 3600_000))).toBe('overdue');
    await run(true, '2 hours');
    expect(await backupStateSweep(h.app.deps)).toBe('ok');
    await run(false, '1 hour');
    const both = await Promise.all([backupStateSweep(h.app.deps), backupStateSweep(h.app.deps)]);
    expect(both.filter(Boolean)).toEqual(['failed']);
    expect(await backupStateSweep(h.app.deps)).toBeNull();
    expect(await backupStateSweep(h.app.deps, new Date(Date.now() + 30 * 3600_000))).toBe('overdue');
    await run(true, '1 minute');
    expect(await backupStateSweep(h.app.deps)).toBe('ok');
    expect(await sweep()).toBe(5);
    expect(smtp.mails[0]!.text).toContain('Database backup failed');
    expect(smtp.mails[0]!.text).not.toContain('secret-name');
  });

  it('removing the mail server stops alerts; adding it again does not send the backlog', async () => {
    expect((await admin.del('/api/settings/email')).status).toBe(200);
    expect((await admin.del('/api/settings/email')).status).toBe(404);
    await event('user.locked', 'backlog@corp.test');
    expect(await sweep()).toBe(0);
    expect((await admin.put('/api/settings/email', server())).status).toBe(200);
    expect(await sweep()).toBe(0);
    expect(smtp.mails).toEqual([]);
  });
});

it('email text is escaped in HTML', () => {
  const m = layout({
    title: '<b>x</b>',
    intro: ['a & "b"'],
    items: [{ title: '<img src=x>', detail: '</div>' }],
    footer: [],
  });
  expect(m.html).not.toContain('<b>x</b>');
  expect(m.html).not.toContain('<img');
  expect(m.text).toContain('a & "b"');
});
