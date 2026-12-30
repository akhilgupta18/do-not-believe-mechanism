/** The master key in AWS KMS: who DNB is, what it signs, and that nothing is guessed when Amazon says no. */
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { awsCredentials, AwsKmsProvider, signV4 } from '../../apps/api/src/services/awsKms.ts';
import { Keyring, LocalKeyProvider, providerFromEnv } from '../../apps/api/src/services/keys.ts';
import { testDb } from '../helpers/harness.ts';
import { migrate, type Db } from '../../apps/api/src/db/index.ts';
import { tempDir } from '../helpers/tmp.ts';

const ARN = 'arn:aws:kms:eu-central-1:123456789012:key/1111-aaaa';
const OTHER = 'arn:aws:kms:eu-central-1:123456789012:key/2222-bbbb';
const ALIAS = 'arn:aws:kms:eu-central-1:123456789012:alias/dnb';
/** Amazon's side: checks the signature itself, keeps the context, and refuses what KMS refuses. */
class FakeKms {
  target = ARN;
  keys: Record<string, { state: string; spec: string }> = {
    [ARN]: { state: 'Enabled', spec: 'SYMMETRIC_DEFAULT' },
    [OTHER]: { state: 'Enabled', spec: 'SYMMETRIC_DEFAULT' },
  };
  blobs = new Map<string, { key: string; plain: string; ctx: string }>();
  calls: { action: string; url: string; body: Record<string, any> }[] = [];
  who = { accessKeyId: 'AKID', secretAccessKey: 'secret', sessionToken: undefined as string | undefined };
  fail?: [number, object];
  fetch = (async (u: string | URL, init: RequestInit = {}) => {
    const url = new URL(u);
    const h = init.headers as Record<string, string>;
    const body = String(init.body);
    const answer = (status: number, j: unknown) => new Response(JSON.stringify(j), { status });
    const no = (type: string, message = '') => answer(400, { __type: `com.amazonaws.kms#${type}`, message });
    const { authorization, ...signed } = h;
    const good = signV4(
      {
        method: 'POST',
        path: '/',
        headers: { ...signed, host: url.host },
        body,
        region: 'eu-central-1',
        service: 'kms',
      },
      this.who,
    );
    if (authorization !== good || h['x-amz-security-token'] !== this.who.sessionToken)
      return no('UnrecognizedClientException', 'The security token included in the request is invalid.');
    if (this.fail) return answer(...this.fail);
    const j = JSON.parse(body) as Record<string, any>;
    const action = h['x-amz-target']!.replace('TrentService.', '');
    this.calls.push({ action, url: url.href, body: j });
    const key = j.KeyId === ALIAS ? this.target : j.KeyId;
    if (!this.keys[key]) return no('NotFoundException');
    if (action === 'DescribeKey')
      return answer(200, { KeyMetadata: { Arn: key, KeyState: this.keys[key]!.state, KeySpec: this.keys[key]!.spec } });
    if (this.keys[key]!.state !== 'Enabled') return no('DisabledException', `${key} is disabled.`);
    const ctx = JSON.stringify(j.EncryptionContext);
    if (action === 'Encrypt') {
      const b = randomBytes(24).toString('base64');
      this.blobs.set(b, { key, plain: j.Plaintext, ctx });
      return answer(200, { CiphertextBlob: b, KeyId: key });
    }
    const b = this.blobs.get(j.CiphertextBlob);
    if (!b || b.ctx !== ctx) return no('InvalidCiphertextException');
    return b.key === key ? answer(200, { KeyId: key, Plaintext: b.plain }) : no('IncorrectKeyException');
  }) as typeof fetch;
}
const ENV = { AWS_ACCESS_KEY_ID: 'AKID', AWS_SECRET_ACCESS_KEY: 'secret' };

describe('the signature', () => {
  const c = { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };
  const headers = { host: 'example.amazonaws.com', 'x-amz-date': '20150830T123600Z' };
  it.each([
    ['get-vanilla', 'GET', '5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31'],
    ['post-vanilla', 'POST', '5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b'],
  ])("is the one of Amazon's test suite: %s", (_n, method, want) => {
    expect(signV4({ method, path: '/', headers, body: '', region: 'us-east-1', service: 'service' }, c)).toBe(
      `AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=${want}`,
    );
  });
});

describe('one key', () => {
  it('wraps and opens, tied to its context and to exactly this key', async () => {
    const k = new FakeKms();
    const p = new AwsKmsProvider(ALIAS, { env: ENV, fetchImpl: k.fetch });
    expect(await p.currentKekId()).toBe(`aws-kms:${ARN}`);
    const dek = randomBytes(32);
    const w = await p.wrap(dek, 'tnt_a:1');
    expect(w.kekId).toBe(`aws-kms:${ARN}`);
    expect(w.wrapped).not.toContain(dek.toString('base64'));
    expect(await p.unwrap(w.wrapped, w.kekId, 'tnt_a:1')).toEqual(dek);
    await expect(p.unwrap(w.wrapped, w.kekId, 'tnt_b:1')).rejects.toThrow(/InvalidCiphertext/);
    await expect(p.unwrap(w.wrapped, `aws-kms:${OTHER}`, 'tnt_a:1')).rejects.toThrow(/IncorrectKey/);
    expect(k.calls.every((c) => c.url === 'https://kms.eu-central-1.amazonaws.com/')).toBe(true);
    expect(k.calls.find((c) => c.action === 'Decrypt')!.body.KeyId).toBe(ARN);
    await expect(p.unwrap('x', 'vault:dnb:v1', 'c')).rejects.toThrow(/not one of AWS KMS/);
    await expect(p.unwrap('x', 'local:abc', 'c')).rejects.toThrow(/not one of AWS KMS/);
  });
  it('a disabled key, one for signing, no right, no answer in the right form: said, never guessed', async () => {
    const k = new FakeKms();
    const p = new AwsKmsProvider(ARN, { env: ENV, fetchImpl: k.fetch });
    k.keys[ARN]!.state = 'PendingDeletion';
    await expect(p.currentKekId()).rejects.toThrow(/not enabled \(PendingDeletion\)/);
    await expect(p.wrap(randomBytes(32), 'c')).rejects.toThrow(/HTTP 400 DisabledException .*is disabled/);
    k.keys[ARN] = { state: 'Enabled', spec: 'RSA_2048' };
    await expect(p.currentKekId()).rejects.toThrow(/symmetric/);
    k.fail = [400, { __type: 'AccessDeniedException', Message: 'not authorized to perform: kms:Decrypt' }];
    await expect(p.unwrap('x', `aws-kms:${ARN}`, 'c')).rejects.toThrow(/AccessDeniedException not authorized/);
    k.fail = [200, {}];
    await expect(p.currentKekId()).rejects.toThrow(/no key/);
    await expect(p.wrap(randomBytes(32), 'c')).rejects.toThrow(/no ciphertext/);
    await expect(p.unwrap('x', `aws-kms:${ARN}`, 'c')).rejects.toThrow(/no key/);
  });
  it('China and private endpoints; an address that is no key is refused', async () => {
    const seen: string[] = [];
    const f = (async (u: string) => {
      seen.push(String(u));
      return new Response('{}', { status: 500 });
    }) as unknown as typeof fetch;
    await new AwsKmsProvider('arn:aws-cn:kms:cn-north-1:123456789012:key/a', { env: ENV, fetchImpl: f })
      .wrap(randomBytes(32), 'c')
      .catch(() => 0);
    await new AwsKmsProvider(ARN, { env: { ...ENV, AWS_ENDPOINT_URL_KMS: 'https://vpce-1.kms.test' }, fetchImpl: f })
      .wrap(randomBytes(32), 'c')
      .catch(() => 0);
    expect(seen).toEqual(['https://kms.cn-north-1.amazonaws.com.cn/', 'https://vpce-1.kms.test/']);
    for (const bad of ['', 'alias/dnb', 'arn:aws:s3:::bucket', 'arn:aws:kms:evil.test/x:123456789012:key/a', `${ARN} `])
      expect(() => new AwsKmsProvider(bad)).toThrow(/ARN/);
  });
});

describe('who DNB is', () => {
  const json = (key: string, o: object = {}) =>
    JSON.stringify({ AccessKeyId: key, SecretAccessKey: 's', Token: 't', Expiration: '2026-12-28T13:00:00Z', ...o });
  const web = (answers: Record<string, string>) => {
    const asked: [string, RequestInit][] = [];
    return {
      asked,
      f: (async (u: string, i: RequestInit = {}) => {
        asked.push([String(u), i]);
        const a = answers[String(u)];
        return new Response(a ?? 'no', { status: a === undefined ? 403 : 200 });
      }) as unknown as typeof fetch,
    };
  };
  const file = (text: string) => {
    const p = join(tempDir('dnb-aws-'), 't');
    writeFileSync(p, text);
    return p;
  };
  it('a role of the Kubernetes service account (EKS)', async () => {
    const w = web({
      'https://sts.eu-central-1.amazonaws.com/':
        '<R><Credentials><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>s/+=</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2026-12-28T13:00:00Z</Expiration></Credentials></R>',
    });
    expect(
      await awsCredentials(
        { AWS_WEB_IDENTITY_TOKEN_FILE: file('jwt\n'), AWS_ROLE_ARN: 'arn:aws:iam::1:role/dnb' },
        'eu-central-1',
        'amazonaws.com',
        w.f,
      ),
    ).toEqual({
      accessKeyId: 'ASIA1',
      secretAccessKey: 's/+=',
      sessionToken: 'tok',
      until: Date.parse('2026-12-28T13:00:00Z'),
    });
    expect(Object.fromEntries(new URLSearchParams(String(w.asked[0]![1].body)))).toMatchObject({
      Action: 'AssumeRoleWithWebIdentity',
      RoleArn: 'arn:aws:iam::1:role/dnb',
      WebIdentityToken: 'jwt',
    });
  });
  it('Pod Identity, ECS, and the role of a server; keys in the environment come first', async () => {
    const pod = web({ 'http://169.254.170.23/v1/credentials': json('ASIA2') });
    expect(
      (
        await awsCredentials(
          {
            AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://169.254.170.23/v1/credentials',
            AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: file('pod-token'),
          },
          'r',
          'd',
          pod.f,
        )
      ).accessKeyId,
    ).toBe('ASIA2');
    expect(pod.asked[0]![1].headers).toEqual({ authorization: 'pod-token' });
    expect(
      (
        await awsCredentials(
          { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/x' },
          'r',
          'd',
          web({ 'http://169.254.170.2/v2/x': json('ASIA3') }).f,
        )
      ).accessKeyId,
    ).toBe('ASIA3');
    const base = 'http://169.254.169.254/latest';
    const ec2 = web({
      [`${base}/api/token`]: 'imds',
      [`${base}/meta-data/iam/security-credentials/`]: 'dnb-role\n',
      [`${base}/meta-data/iam/security-credentials/dnb-role`]: json('ASIA4'),
    });
    expect((await awsCredentials({}, 'r', 'd', ec2.f)).accessKeyId).toBe('ASIA4');
    expect(ec2.asked[0]![1].method).toBe('PUT');
    expect(ec2.asked[2]![1].headers).toEqual({ 'x-aws-ec2-metadata-token': 'imds' });
    expect(
      await awsCredentials({ ...ENV, AWS_ROLE_ARN: 'x', AWS_WEB_IDENTITY_TOKEN_FILE: '/none' }, 'r', 'd', ec2.f),
    ).toMatchObject({ accessKeyId: 'AKID' });
  });
  it('none, or refused: said which way was tried', async () => {
    await expect(awsCredentials({}, 'r', 'd', web({}).f)).rejects.toThrow(
      /no credentials \(role of this server\): HTTP 403/,
    );
    await expect(
      awsCredentials({ AWS_ROLE_ARN: 'R', AWS_WEB_IDENTITY_TOKEN_FILE: '/none' }, 'r', 'd', web({}).f),
    ).rejects.toThrow(/role R.*ENOENT/);
    await expect(
      awsCredentials(
        { AWS_CONTAINER_CREDENTIALS_FULL_URI: 'https://c.test/x' },
        'r',
        'd',
        web({ 'https://c.test/x': '{}' }).f,
      ),
    ).rejects.toThrow(/has no key/);
  });
  describe('where tokens and credentials may go', () => {
    /** Nothing may be read or asked: the token file isn't there, and every request counts. */
    const go = async (env: Record<string, string>) => {
      const asked: string[] = [];
      const f = (async (u: string | URL, i: RequestInit) => {
        asked.push(String(u));
        expect(i.redirect).toBe('error');
        return new Response(json('ASIA'));
      }) as typeof fetch;
      const e = await awsCredentials(env, 'r', 'amazonaws.com', f).then(
        () => undefined,
        (x: Error) => x.message,
      );
      return { asked, e };
    };
    const TOKEN = { AWS_CONTAINER_AUTHORIZATION_TOKEN: 'secret' };
    it.each([
      'http://169.254.170.2/v2/x',
      'http://169.254.170.23/v1/credentials',
      'http://[fd00:ec2::23]/v1/credentials',
      'http://localhost:1338/x',
      'http://127.0.0.1:1338/x',
      'http://127.8.0.1/x',
      'http://[::1]:80/x',
      'https://credentials.example.com/x',
    ])('container credentials from %s: asked', async (uri) => {
      const r = await go({ AWS_CONTAINER_CREDENTIALS_FULL_URI: uri, ...TOKEN });
      expect(r).toEqual({ asked: [new URL(uri).href], e: undefined });
    });
    it.each([
      ['http://credentials.example.com/x', /must start with https/],
      ['http://169.254.170.3/x', /must start with https/],
      ['http://169.254.169.254/x', /must start with https/],
      ['http://10.0.0.5/x', /must start with https/],
      ['http://169.254.170.2.example.com/x', /must start with https/],
      ['http://127.0.0.1.example.com/x', /must start with https/],
      ['http://localhost.example.com/x', /must start with https/],
      ['http://169.254.170.2@example.com/x', /must start with https/],
      ['http://user:pw@169.254.170.2/x', /without a password/],
      ['https://user@credentials.example.com/x', /without a password/],
      ['http://169.254.170.2/x?to=y', /or parameters/],
      ['https://credentials.example.com/x#y', /or parameters/],
      ['ftp://169.254.170.2/x', /must start with https/],
      ['file:///etc/passwd', /must start with https/],
      ['169.254.170.2/x', /not an address/],
    ])('container credentials from %s: refused, and nobody is asked', async (uri, why) => {
      const env = { AWS_CONTAINER_CREDENTIALS_FULL_URI: uri, ...TOKEN };
      const r = await go(env);
      expect(r.asked).toEqual([]);
      expect(r.e).toMatch(why);
      expect(() => new AwsKmsProvider(ARN, { env }), 'at the start').toThrow(why);
    });
    it.each(['@evil.example.com/x', '.evil.example.com/x', ':80@evil.example.com/', 'v2/x', '/x?a=b'])(
      'the short form %s does not lead to another computer',
      async (uri) => {
        const r = await go({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: uri, ...TOKEN });
        expect(r.asked).toEqual([]);
        expect(r.e).toMatch(/AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must/);
      },
    );
    it('the token of a role goes to another STS by https, or inside this computer; otherwise it is not even read', async () => {
      const role = (sts: string, token: string) => ({
        AWS_ROLE_ARN: 'R',
        AWS_WEB_IDENTITY_TOKEN_FILE: token,
        AWS_ENDPOINT_URL_STS: sts,
      });
      for (const ok of ['https://vpce-1.sts.test/', 'http://localhost:4566/', 'http://127.0.0.1:4566/'])
        expect((await go(role(ok, file('jwt')))).asked, ok).toEqual([ok]);
      for (const bad of [
        'http://sts.example.com/',
        'http://169.254.170.2/',
        'https://u:p@sts.example.com/',
        'https://sts.example.com/?x=1',
        'https://sts.example.com/#x',
        'ftp://sts.example.com/',
        'sts.example.com',
      ]) {
        const r = await go(role(bad, '/none'));
        expect(r.asked, bad).toEqual([]);
        expect(r.e, bad).toMatch(/^AWS_ENDPOINT_URL_STS (must|is not)/); // not ENOENT
        expect(() => new AwsKmsProvider(ARN, { env: role(bad, '/none') }), bad).toThrow(/AWS_ENDPOINT_URL_STS/);
      }
    });
  });
  it('credentials that end are renewed before, and after Amazon refuses them', async () => {
    const k = new FakeKms();
    let n = 0;
    const uri = 'http://169.254.170.2/x';
    let until = new Date(Date.now() + 3_600_000).toISOString();
    const f = (async (u: string | URL, i: RequestInit) => {
      if (String(u) !== uri) return k.fetch(u, i);
      n++;
      k.who = { accessKeyId: `K${n}`, secretAccessKey: 's', sessionToken: 't' };
      return new Response(json(`K${n}`, { Expiration: until }));
    }) as typeof fetch;
    const p = new AwsKmsProvider(ARN, { env: { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/x' }, fetchImpl: f });
    await p.currentKekId();
    await p.currentKekId();
    expect(n).toBe(1);
    k.who.accessKeyId = 'revoked';
    await expect(p.currentKekId()).rejects.toThrow(/UnrecognizedClient/);
    until = new Date(Date.now() + 60_000).toISOString();
    await p.currentKekId();
    expect(n).toBe(2);
    await p.currentKekId();
    expect(n).toBe(3);
  });
});

describe('an installation moves to AWS KMS', () => {
  let db: Db;
  let drop: () => Promise<void>;
  beforeAll(async () => {
    ({ db, drop } = await testDb());
    await migrate(db);
    await db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_k', 'K', 'k')`);
  });
  afterAll(() => drop());
  it("the old keys open until rotate-kek; then the server's own key is not needed; another key later the same way", async () => {
    const local = new LocalKeyProvider(randomBytes(32));
    const secret = await new Keyring(db, local).encrypt('tnt_k', 'user.mfa_secret', 'hello');
    const k = new FakeKms();
    const moved = new Keyring(db, new AwsKmsProvider(ALIAS, { env: ENV, fetchImpl: k.fetch, before: local }));
    expect(await moved.decrypt('tnt_k', 'user.mfa_secret', secret)).toBe('hello');
    await moved.rotateKek();
    const alone = () => new Keyring(db, new AwsKmsProvider(ALIAS, { env: ENV, fetchImpl: k.fetch }));
    expect(await alone().decrypt('tnt_k', 'user.mfa_secret', secret)).toBe('hello');
    const keks = async () =>
      (await db.query<{ k: string }>(`SELECT DISTINCT kek_id AS k FROM data_keys`)).map((r) => r.k);
    expect(await keks()).toEqual([`aws-kms:${ARN}`]);
    k.target = OTHER;
    await alone().rotateKek();
    expect(await keks()).toEqual([`aws-kms:${OTHER}`]);
    delete k.keys[ARN];
    expect(await alone().decrypt('tnt_k', 'user.mfa_secret', secret)).toBe('hello');
  });
  it('the setting', () => {
    const env = { ...process.env };
    try {
      process.env.DNB_KMS_PROVIDER = 'aws-kms';
      expect(() => providerFromEnv(randomBytes(32))).toThrow(/DNB_AWS_KMS_KEY/);
      process.env.DNB_AWS_KMS_KEY = ARN;
      expect(providerFromEnv(randomBytes(32)).name).toBe('aws-kms');
    } finally {
      process.env = env;
    }
  });
});
