import { createHash, createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { overTls, type KeyProvider } from './keys.ts';

/**
 * AWS KMS: the key that protects all others never leaves Amazon. Three calls (Encrypt, Decrypt, DescribeKey) and their signature
 * (Signature Version 4), written out here instead of a library with a hundred packages next to the most important key.
 *
 * Who DNB is comes from the usual places, first one wins: AWS_ACCESS_KEY_ID; a role for the service account on EKS
 * (AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN); EKS Pod Identity and ECS (AWS_CONTAINER_CREDENTIALS_…); the role of the server (EC2).
 */
export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** Unset: they don't end. */ until?: number;
}

const hex = (v: string | Buffer) => createHash('sha256').update(v).digest('hex');
const mac = (k: string | Buffer, v: string) => createHmac('sha256', k).update(v).digest();
/** The Authorization header (docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html). `headers`: all that are signed, in small letters. */
export function signV4(
  r: {
    method: string;
    path: string;
    query?: string;
    headers: Record<string, string>;
    body: string;
    region: string;
    service: string;
  },
  c: AwsCredentials,
): string {
  const names = Object.keys(r.headers).sort((a, b) => (a < b ? -1 : 1));
  const at = r.headers['x-amz-date']!;
  const day = at.slice(0, 8);
  const scope = `${day}/${r.region}/${r.service}/aws4_request`;
  const canonical = [
    r.method,
    r.path,
    r.query ?? '',
    ...names.map((n) => `${n}:${r.headers[n]!.trim().replace(/\s+/g, ' ')}`),
    '',
    names.join(';'),
    hex(r.body),
  ].join('\n');
  const key = mac(mac(mac(mac(`AWS4${c.secretAccessKey}`, day), r.region), r.service), 'aws4_request');
  return `AWS4-HMAC-SHA256 Credential=${c.accessKeyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${mac(key, `AWS4-HMAC-SHA256\n${at}\n${scope}\n${hex(canonical)}`).toString('hex')}`;
}

type Env = Record<string, string | undefined>;
const get = async (f: typeof fetch, url: string, init: RequestInit = {}) => {
  const r = await f(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(5000) });
  const text = await r.text();
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return text;
};
interface FromAws {
  AccessKeyId?: string;
  SecretAccessKey?: string;
  Token?: string;
  Expiration?: string;
}
const taken = (j: FromAws): AwsCredentials => {
  if (!j.AccessKeyId || !j.SecretAccessKey) throw new Error('the answer has no key');
  return {
    accessKeyId: j.AccessKeyId,
    secretAccessKey: j.SecretAccessKey,
    sessionToken: j.Token,
    until: j.Expiration ? Date.parse(j.Expiration) : undefined,
  };
};
const METADATA = 'http://169.254.169.254';

/**
 * Where the token for a role is sent, and credentials come from. Over https; by http only inside this computer, and at the addresses
 * where Amazon itself has containers ask (ECS, EKS Pod Identity), which no network leads on to. Amazon's own programs draw the same line.
 */
// eslint-disable-next-line sonarjs/no-hardcoded-ip -- Amazon's fixed link-local addresses: the list itself is the protection
const CONTAINER_HOSTS = new Set(['169.254.170.2', '169.254.170.23', '[fd00:ec2::23]', 'localhost', '[::1]']);
function containerAddress(env: Env): string | undefined {
  const full = env.AWS_CONTAINER_CREDENTIALS_FULL_URI;
  const relative = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
  if (!full && !relative) return undefined;
  const name = full ? 'AWS_CONTAINER_CREDENTIALS_FULL_URI' : 'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI';
  // Without the "/", what follows would become part of the computer's name.
  if (!full && !relative!.startsWith('/')) throw new Error(`${name} must start with "/".`);
  let u: URL;
  try {
    u = new URL(full || `http://169.254.170.2${relative}`);
  } catch {
    throw new Error(`${name} is not an address.`);
  }
  const known = CONTAINER_HOSTS.has(u.hostname) || /^127(\.\d+){3}$/.test(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && known))
    throw new Error(
      `${name} must start with https://: credentials would travel readable for everyone. (http:// only for this computer and Amazon's own addresses for containers, 169.254.170.2 and 169.254.170.23.)`,
    );
  if (u.username || u.password || u.search || u.hash)
    throw new Error(`${name} must be an address only, without a password or parameters.`);
  return u.href;
}
/** Before anything is read or sent. */
function checkAddresses(env: Env): void {
  for (const name of ['AWS_ENDPOINT_URL_KMS', 'AWS_ENDPOINT_URL_STS']) if (env[name]) overTls(name, env[name]);
  containerAddress(env);
}

export async function awsCredentials(
  env: Env,
  region: string,
  dns: string,
  f: typeof fetch = fetch,
): Promise<AwsCredentials> {
  if (env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY)
    return {
      accessKeyId: env.AWS_ACCESS_KEY_ID,
      secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
      sessionToken: env.AWS_SESSION_TOKEN || undefined,
    };
  checkAddresses(env);
  const from = async (what: string, ask: () => Promise<AwsCredentials>) => {
    try {
      return await ask();
    } catch (e) {
      const x = e as Error & { cause?: Error };
      // The cause stays: whether nobody answered decides if DNB may go on with the keys it has open.
      throw new Error(`AWS gave DNB no credentials (${what}): ${x.cause?.message || x.message}`, { cause: x });
    }
  };
  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN)
    return from(`role ${env.AWS_ROLE_ARN}`, async () => {
      const token = (await readFile(env.AWS_WEB_IDENTITY_TOKEN_FILE!, 'utf8')).trim();
      const xml = await get(f, env.AWS_ENDPOINT_URL_STS || `https://sts.${region}.${dns}/`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          Action: 'AssumeRoleWithWebIdentity',
          Version: '2011-06-15',
          RoleArn: env.AWS_ROLE_ARN!,
          RoleSessionName: env.AWS_ROLE_SESSION_NAME || 'dnb',
          WebIdentityToken: token,
        }).toString(),
      });
      const part = (n: string) => new RegExp(`<${n}>([^<]+)</${n}>`).exec(xml)?.[1];
      return taken({
        AccessKeyId: part('AccessKeyId'),
        SecretAccessKey: part('SecretAccessKey'),
        Token: part('SessionToken'),
        Expiration: part('Expiration'),
      });
    });
  const container = containerAddress(env);
  if (container)
    return from('container', async () => {
      const token = env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
        ? (await readFile(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, 'utf8')).trim()
        : env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
      return taken(JSON.parse(await get(f, container, token ? { headers: { authorization: token } } : {})) as FromAws);
    });
  return from('role of this server', async () => {
    const headers = {
      'x-aws-ec2-metadata-token': await get(f, `${METADATA}/latest/api/token`, {
        method: 'PUT',
        headers: { 'x-aws-ec2-metadata-token-ttl-seconds': '300' },
      }),
    };
    const role = (await get(f, `${METADATA}/latest/meta-data/iam/security-credentials/`, { headers }))
      .split('\n')[0]!
      .trim();
    return taken(
      JSON.parse(
        await get(f, `${METADATA}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers }),
      ) as FromAws,
    );
  });
}

const ARN = /^arn:(aws|aws-cn|aws-us-gov):kms:([a-z0-9-]+):(\d{12}):(key\/[A-Za-z0-9-]+|alias\/[A-Za-z0-9/_-]+)$/;

/**
 * `aws-kms:<ARN of the key>` is remembered with each data key, and Decrypt is asked for exactly that key: a data key wrapped with somebody
 * else's key is refused. Amazon's own yearly rotation keeps the ARN and needs nothing here. Another key: point DNB_AWS_KMS_KEY (or its
 * alias) to it, then `npm run keys -- rotate-kek`.
 */
export class AwsKmsProvider implements KeyProvider {
  readonly name = 'aws-kms';
  private readonly key: string;
  private readonly region: string;
  private readonly dns: string;
  private readonly o: { env?: Env; fetchImpl?: typeof fetch; before?: KeyProvider };
  private who?: AwsCredentials;
  constructor(key: string, o: { env?: Env; fetchImpl?: typeof fetch; before?: KeyProvider } = {}) {
    const m = ARN.exec(key);
    if (!m)
      throw new Error(
        'DNB_AWS_KMS_KEY must be the ARN of a key or alias, like arn:aws:kms:eu-central-1:123456789012:key/…',
      );
    this.key = key;
    this.region = m[2]!;
    this.dns = m[1] === 'aws-cn' ? 'amazonaws.com.cn' : 'amazonaws.com';
    this.o = o;
    checkAddresses(o.env ?? process.env); // said at the start, not with the first key
  }

  private async call(action: 'Encrypt' | 'Decrypt' | 'DescribeKey', input: object): Promise<Record<string, unknown>> {
    const env = this.o.env ?? process.env;
    const f = this.o.fetchImpl ?? fetch;
    // Renewed five minutes before they end.
    if (!this.who || (this.who.until && this.who.until - Date.now() < 300_000))
      try {
        this.who = await awsCredentials(env, this.region, this.dns, f);
      } catch (e) {
        // The ones we have are good until they end; asked again with the next call.
        if (!this.who?.until || this.who.until <= Date.now()) throw e;
      }
    const url = new URL(env.AWS_ENDPOINT_URL_KMS || `https://kms.${this.region}.${this.dns}/`);
    const body = JSON.stringify(input);
    const headers: Record<string, string> = {
      'content-type': 'application/x-amz-json-1.1',
      host: url.host,
      'x-amz-date': new Date().toISOString().replace(/[-:]|\.\d{3}/g, ''),
      'x-amz-target': `TrentService.${action}`,
      ...(this.who.sessionToken ? { 'x-amz-security-token': this.who.sessionToken } : {}),
    };
    const authorization = signV4(
      { method: 'POST', path: '/', headers, body, region: this.region, service: 'kms' },
      this.who,
    );
    const { host: _set, ...sent } = headers;
    const r = await f(url, {
      method: 'POST',
      headers: { ...sent, authorization },
      body,
      redirect: 'error', // the plain data key goes to Amazon, nowhere else
      signal: AbortSignal.timeout(5000),
    });
    const j = (await r.json().catch(() => ({}))) as Record<string, unknown>;
    if (r.ok) return j;
    const why =
      String(j.__type ?? '')
        .split('#')
        .pop() ?? '';
    // Taken away or ended early: the next call asks for new ones.
    if (/ExpiredToken|UnrecognizedClient|InvalidClientTokenId|InvalidSignature/.test(why)) this.who = undefined;
    throw new Error(
      `AWS KMS ${action}: HTTP ${r.status} ${why} ${String(j.message ?? j.Message ?? '')}`.trim().slice(0, 400),
    );
  }

  async currentKekId() {
    const m = (await this.call('DescribeKey', { KeyId: this.key })).KeyMetadata as
      { Arn?: string; KeyState?: string; KeySpec?: string } | undefined;
    if (!m?.Arn) throw new Error('AWS KMS DescribeKey: no key in the answer');
    if (m.KeySpec && m.KeySpec !== 'SYMMETRIC_DEFAULT')
      throw new Error('The key in AWS KMS must be a symmetric one for encrypting (SYMMETRIC_DEFAULT).');
    if (m.KeyState && m.KeyState !== 'Enabled') throw new Error(`The key in AWS KMS is not enabled (${m.KeyState}).`);
    return `aws-kms:${m.Arn}`;
  }
  async wrap(dataKey: Buffer, context: string) {
    const j = await this.call('Encrypt', {
      KeyId: this.key,
      Plaintext: dataKey.toString('base64'),
      EncryptionContext: { dnb: context },
    });
    if (typeof j.CiphertextBlob !== 'string' || typeof j.KeyId !== 'string')
      throw new Error('AWS KMS Encrypt: no ciphertext in the answer');
    return { wrapped: j.CiphertextBlob, kekId: `aws-kms:${j.KeyId}` };
  }
  async unwrap(wrapped: string, kekId: string, context: string) {
    if (!kekId.startsWith('aws-kms:')) {
      if (kekId.startsWith('local:') && this.o.before) return this.o.before.unwrap(wrapped, kekId, context);
      throw new Error(`KEK ${kekId} is not one of AWS KMS`);
    }
    const j = await this.call('Decrypt', {
      KeyId: kekId.slice('aws-kms:'.length),
      CiphertextBlob: wrapped,
      EncryptionContext: { dnb: context },
    });
    if (typeof j.Plaintext !== 'string') throw new Error('AWS KMS Decrypt: no key in the answer');
    return Buffer.from(j.Plaintext, 'base64');
  }
}
