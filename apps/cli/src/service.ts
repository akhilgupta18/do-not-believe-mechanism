import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { checkUrl, plain } from './client.ts';

/**
 * A service or CI job instead of a person: it shows what its platform signed for it, and gets a short token for DNB. That one
 * is bound to a key which exists only in this process, so a copy of it is useless. Nothing is written down.
 */
export const KUBERNETES_FILE = '/var/run/secrets/dnb/token';
type Env = Record<string, string | undefined>;

/** What this platform says about this job. Read again each time: these tokens live for minutes. */
export async function platformToken(audience: string, o: { file?: string; env?: Env } = {}): Promise<string> {
  const env = o.env ?? process.env;
  const file = o.file ?? env.DNB_ID_TOKEN_FILE;
  if (file) return readFileSync(file, 'utf8').trim();
  if (env.DNB_ID_TOKEN) return env.DNB_ID_TOKEN.trim(); // GitLab: id_tokens in .gitlab-ci.yml
  if (env.ACTIONS_ID_TOKEN_REQUEST_URL && env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    // GitHub Actions
    const u = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
    u.searchParams.set('audience', audience);
    const r = await fetch(u, { headers: { authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` } });
    const { value } = (await r.json().catch(() => ({}))) as { value?: string };
    if (!r.ok || !value) throw new Error(`GitHub gave no token for this job (HTTP ${r.status}).`);
    return value;
  }
  if (existsSync(KUBERNETES_FILE)) return readFileSync(KUBERNETES_FILE, 'utf8').trim();
  throw new Error(
    env.GITHUB_ACTIONS
      ? 'This job may not ask GitHub for a token: add "permissions: id-token: write" to it.'
      : `No token of a platform found. GitLab: set DNB_ID_TOKEN with id_tokens. Kubernetes: mount one at ${KUBERNETES_FILE}. Elsewhere: --id-token-file.`,
  );
}

const b64 = (d: string | Buffer) => Buffer.from(d).toString('base64url');
export class Service {
  private readonly url: string;
  private readonly clientId: string;
  private readonly file?: string;
  private readonly env?: Env;
  private readonly ownKey: boolean;
  private readonly key = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  private token?: { value: string; until: number };
  private asking?: Promise<string>;
  constructor(o: {
    url: string;
    clientId: string;
    file?: string;
    env?: Env;
    /** false: an ordinary token, for programs that can't sign (`dnb token`). */ ownKey?: boolean;
  }) {
    this.url = checkUrl(o.url).origin;
    this.clientId = o.clientId;
    this.file = o.file;
    this.env = o.env;
    this.ownKey = o.ownKey ?? true;
  }
  private proof(method: string, path: string, token?: string) {
    const { kty, crv, x, y } = this.key.publicKey.export({ format: 'jwk' });
    const head = b64(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }));
    const body = b64(
      JSON.stringify({
        jti: randomUUID(),
        htm: method,
        htu: `${this.url}${path}`,
        iat: Math.floor(Date.now() / 1000),
        ...(token ? { ath: createHash('sha256').update(token).digest('base64url') } : {}),
      }),
    );
    return `${head}.${body}.${b64(sign('sha256', Buffer.from(`${head}.${body}`), { key: this.key.privateKey, dsaEncoding: 'ieee-p1363' }))}`;
  }
  private async ask(): Promise<string> {
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: this.clientId,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: await platformToken(this.url, { file: this.file, env: this.env }),
    });
    const r = await fetch(`${this.url}/oauth2/token`, {
      method: 'POST',
      body: form,
      headers: this.ownKey ? { dpop: this.proof('POST', '/oauth2/token') } : {},
    });
    const b = (await r.json().catch(() => ({}))) as {
      access_token?: string;
      expires_in?: number;
      error_description?: string;
    };
    if (!r.ok || !b.access_token)
      throw new Error(b.error_description ? plain(b.error_description) : `DNB gave no token (HTTP ${r.status}).`);
    this.token = { value: b.access_token, until: Date.now() + (b.expires_in ?? 60) * 1000 };
    return b.access_token;
  }
  /** A token that still lives for a while; one request for all who ask at the same time. */
  access(): Promise<string> {
    if (this.token && this.token.until - Date.now() > 30_000) return Promise.resolve(this.token.value);
    this.asking ??= this.ask().finally(() => {
      this.asking = undefined;
    });
    return this.asking;
  }
  /** DNB no longer takes the token (the service was switched off and on again, for example): the next connection asks for a new one. */
  forget(): void {
    this.token = undefined;
  }
  async headers(): Promise<Record<string, string>> {
    const t = await this.access();
    return { authorization: `DPoP ${t}`, dpop: this.proof('GET', '/api/tunnel/connect', t) };
  }
}
