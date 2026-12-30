/** Mail through Microsoft 365 and Google Workspace without a mailbox password. */
import { createPublicKey, createVerify, generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { forgetMailTokens, MAIL_PROVIDERS, mailToken, readGoogleKey } from '../../apps/api/src/services/mailToken.ts';
import { makeCert } from '../helpers/selfSigned.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

const was = structuredClone(MAIL_PROVIDERS);
const trusted = tls.getCACertificates();
const smtp = new FakeSmtp();
let web: Server;
let h: Harness;
let admin: Client;
const asked: { path: string; form: URLSearchParams }[] = [];
let answer: (f: URLSearchParams) => { status: number; body: unknown } = () => ({
  status: 200,
  body: { access_token: 'good', expires_in: 3599 },
});
const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});
const keyFile = (o: object = {}) =>
  JSON.stringify({
    type: 'service_account',
    project_id: 'p',
    private_key_id: 'k1',
    private_key: privateKey,
    client_email: 'dnb@corp-1.iam.gserviceaccount.com',
    token_uri: 'https://evil.test/token',
    ...o,
  });
const MS = {
  auth: 'microsoft',
  tenant: '11111111-2222-4333-8444-555555555555',
  clientId: '99999999-2222-4333-8444-555555555555',
  username: 'access@corp.test',
  password: 'client-secret-value',
  fromAddress: 'access@corp.test',
  fromName: 'IT',
};
const GO = {
  auth: 'google',
  username: 'access@corp.test',
  password: keyFile(),
  fromAddress: 'access@corp.test',
  fromName: 'IT',
};
const save = (b: object) => admin.put('/api/settings/email', b);
const test = async () => (await admin.post('/api/settings/email/test')).body as { ok: boolean; message: string };
beforeAll(async () => {
  const c = await makeCert('localhost');
  tls.setDefaultCACertificates([...trusted, c.certPem]);
  await smtp.start({ key: c.keyPem, cert: c.certPem });
  web = createServer((q, r) => {
    let b = '';
    q.on('data', (d) => {
      b += d;
    });
    q.on('end', () => {
      const form = new URLSearchParams(b);
      asked.push({ path: q.url!, form });
      const a = answer(form);
      r.statusCode = a.status;
      r.setHeader('content-type', 'application/json');
      r.end(typeof a.body === 'string' ? a.body : JSON.stringify(a.body));
    });
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
  for (const p of ['microsoft', 'google'] as const)
    Object.assign(MAIL_PROVIDERS[p], {
      host: 'localhost',
      port: smtp.port,
      security: 'tls',
      token: p === 'google' ? `${base}/google` : base,
    });
  h = await createHarness({ allowPrivateIdpUrls: true, smtpAllowedHosts: [`localhost:${smtp.port}`] });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  Object.assign(MAIL_PROVIDERS.microsoft, was.microsoft);
  Object.assign(MAIL_PROVIDERS.google, was.google);
  tls.setDefaultCACertificates(trusted);
  web.close();
  await h?.close();
  await smtp.stop();
});
beforeEach(() => {
  forgetMailTokens();
  asked.length = 0;
  smtp.mails = [];
  smtp.signedIn = [];
  smtp.token = 'good';
  answer = () => ({ status: 200, body: { access_token: 'good', expires_in: 3599 } });
});

it("the real addresses are the providers' own", () => {
  expect(was).toMatchObject({
    microsoft: {
      host: 'smtp.office365.com',
      port: 587,
      security: 'starttls',
      token: 'https://login.microsoftonline.com',
    },
    google: { host: 'smtp.gmail.com', port: 587, security: 'starttls', token: 'https://oauth2.googleapis.com/token' },
  });
});

describe('Microsoft 365', () => {
  it('saved without the secret coming back, and mail goes out with a token instead of a password', async () => {
    expect((await save({ ...MS, host: 'evil.test', port: 25, security: 'none' })).status).toBe(200);
    const v = (await admin.get('/api/settings/email')).body;
    expect(v).toMatchObject({
      auth: 'microsoft',
      tenant: MS.tenant,
      clientId: MS.clientId,
      host: 'localhost',
      security: 'tls',
      hasPassword: true,
    });
    expect(JSON.stringify(v)).not.toContain('client-secret-value');
    expect(await test()).toMatchObject({ ok: true });
    expect(asked[0]!.path).toBe(`/${MS.tenant}/oauth2/v2.0/token`);
    expect(Object.fromEntries(asked[0]!.form)).toEqual({
      grant_type: 'client_credentials',
      client_id: MS.clientId,
      client_secret: 'client-secret-value',
      scope: 'https://outlook.office365.com/.default',
    });
    expect(smtp.signedIn).toEqual(['access@corp.test']);
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.commands.join('\n')).not.toContain('client-secret-value');
    expect((await h.db.one<{ e: string }>(`SELECT password_enc AS e FROM email_settings`))!.e).not.toContain(
      'client-secret',
    );
    await test();
    expect(asked).toHaveLength(1); // the token is good for an hour
  });
  it('another mailbox needs no secret again, another app or tenant does', async () => {
    expect((await save({ ...MS, password: undefined, username: 'noreply@corp.test' })).status).toBe(200);
    expect(
      (await save({ ...MS, password: undefined, clientId: '88888888-2222-4333-8444-555555555555' })).body.error.message,
    ).toMatch(/client secret/);
    expect((await save({ ...MS, password: undefined, tenant: '22222222-2222-4333-8444-555555555555' })).status).toBe(
      400,
    );
    expect(
      (
        await save({
          host: 'localhost',
          port: smtp.port,
          security: 'tls',
          username: 'noreply@corp.test',
          fromAddress: 'a@corp.test',
          fromName: 'x',
        })
      ).status,
    ).toBe(400); // the secret never becomes a password for a server
  });
  it("a refused secret and a mailbox that isn't open yet are said in words; then it works without saving again", async () => {
    await save(MS);
    answer = () => ({
      status: 401,
      body: {
        error: 'invalid_client',
        error_description: 'AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 1',
      },
    });
    expect((await test()).message).toBe(
      'Microsoft gave DNB no permission to send: AADSTS7000215: Invalid client secret provided.',
    );
    expect((await admin.get('/api/settings/email')).body.lastError).toMatch(/AADSTS7000215/);
    answer = () => ({ status: 502, body: '<html>' });
    expect((await test()).message).toMatch(/HTTP 502/);
    answer = () => ({ status: 200, body: { access_token: 'old', expires_in: 3599 } });
    expect((await test()).message).toMatch(/doesn't let DNB send from this mailbox yet.*5\.7\.3/);
    answer = () => ({ status: 200, body: { access_token: 'good', expires_in: 3599 } });
    expect((await test()).ok).toBe(true);
  });
  it.each([
    ['no mailbox', { username: '' }, 'username'],
    ['no tenant', { tenant: undefined }, 'tenant'],
    ['a tenant that is a name', { tenant: 'corp.test' }, 'tenant'],
    ['no app', { clientId: undefined }, 'clientId'],
  ])('%s is refused', async (_n, o, path) => {
    const r = await save({ ...MS, ...o });
    expect(r.status).toBe(400);
    expect(r.body.error.details.fields[0].path).toBe(path);
  });
});

describe('Google Workspace', () => {
  it("signs with the service account's key, as the mailbox, at Google's address and not the one in the file", async () => {
    expect((await save(GO)).status).toBe(200);
    expect(await test()).toMatchObject({ ok: true });
    const mine = asked.filter((x) => x.path === '/google');
    expect(mine).toHaveLength(1);
    expect(asked.every((x) => x.path === '/google' || x.path.startsWith(`/${MS.tenant}/`))).toBe(true); // what waited went out through the old one
    const [head, claims, sig] = mine[0]!.form.get('assertion')!.split('.') as [string, string, string];
    const read = (x: string) => JSON.parse(Buffer.from(x, 'base64url').toString());
    expect(read(head)).toEqual({ alg: 'RS256', typ: 'JWT', kid: 'k1' });
    expect(read(claims)).toMatchObject({
      iss: 'dnb@corp-1.iam.gserviceaccount.com',
      sub: 'access@corp.test',
      scope: 'https://mail.google.com/',
      aud: 'https://oauth2.googleapis.com/token',
    });
    expect(
      createVerify('RSA-SHA256')
        .update(`${head}.${claims}`)
        .verify(createPublicKey(publicKey), Buffer.from(sig, 'base64url')),
    ).toBe(true);
    expect((await admin.get('/api/settings/email')).body).toMatchObject({
      auth: 'google',
      clientId: 'dnb@corp-1.iam.gserviceaccount.com',
      hasPassword: true,
    });
    expect((await save({ ...GO, password: undefined, fromName: 'New' })).status).toBe(200);
    expect((await test()).ok).toBe(true);
    answer = () => ({
      status: 401,
      body: {
        error: 'unauthorized_client',
        error_description: 'Client is unauthorized to retrieve access tokens using this method.',
      },
    });
    forgetMailTokens();
    expect((await test()).message).toMatch(/Google gave DNB no permission to send: Client is unauthorized/);
  });
  it.each([
    ['no JSON', 'x'],
    ['another kind of file', keyFile({ type: 'authorized_user' })],
    ["an account that isn't Google's", keyFile({ client_email: 'a@evil.test' })],
    ['a broken key', keyFile({ private_key: 'x' })],
    ['null', 'null'],
  ])('%s is refused', async (_n, password) => {
    expect(() => readGoogleKey(password)).toThrow();
    const r = await save({ ...GO, password });
    expect(r.status).toBe(400);
    expect(r.body.error.details.fields[0].path).toBe('password');
  });
});

it('a token is asked again shortly before it ends, and never shared between mailboxes', async () => {
  const s = {
    auth: 'microsoft' as const,
    username: 'a@x.test',
    directory_id: MS.tenant,
    application_id: MS.clientId,
    password_enc: 'sealed-1',
  };
  const t = Date.now();
  await mailToken(s, 'x', true, t);
  await mailToken(s, 'x', true, t + 57 * 60_000);
  expect(asked).toHaveLength(1);
  await mailToken(s, 'x', true, t + 58 * 60_000);
  expect(asked).toHaveLength(2);
  await mailToken({ ...s, username: 'b@x.test' }, 'x', true, t);
  expect(asked).toHaveLength(3);
  await mailToken({ ...s, password_enc: 'sealed-2' }, 'y', true, t); // another secret was saved: the old token isn't used for it
  expect(asked).toHaveLength(4);
});
it('back to an ordinary server with a password; a password there still works as before', async () => {
  smtp.token = '';
  const r = await save({
    host: 'localhost',
    port: smtp.port,
    security: 'tls',
    username: 'u',
    password: 'p-secret',
    fromAddress: 'a@corp.test',
    fromName: 'x',
  });
  expect(r.status, r.text).toBe(200);
  expect((await admin.get('/api/settings/email')).body).toMatchObject({
    auth: 'password',
    tenant: null,
    clientId: null,
  });
  for (const o of [{ host: undefined }, { port: undefined }, { password: 'x'.repeat(1001) }])
    expect(
      (
        await save({
          host: 'localhost',
          port: smtp.port,
          security: 'tls',
          username: 'u',
          password: 'p',
          fromAddress: 'a@corp.test',
          fromName: 'x',
          ...o,
        })
      ).status,
    ).toBe(400);
});
