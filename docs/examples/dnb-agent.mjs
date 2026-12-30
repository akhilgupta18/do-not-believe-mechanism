// Call private apps through Do Not Believe as an agent, with a key of its own (DPoP, RFC 9449).
// Needs Node.js 22 or later, nothing else. Copy this file into your agent.
//
//   import { DnbAgent } from './dnb-agent.mjs';
//   const dnb = new DnbAgent({ url: 'https://access.example.com', clientId: process.env.DNB_CLIENT_ID, clientSecret: process.env.DNB_CLIENT_SECRET });
//   const res = await dnb.fetch('https://tickets.apps.example.com/api/tickets?status=open');
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';

const b64 = (v) => Buffer.from(v).toString('base64url');

export class DnbAgent {
  // The key lives only in this process: a token copied from a log or from the network is useless without it.
  #key = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  #token;
  #until = 0;
  #asking;
  constructor({ url, clientId, clientSecret, delegationId }) {
    Object.assign(this, { url: new URL(url).origin, clientId, clientSecret, delegationId });
  }

  /** A fresh proof for one request. */
  proof(method, url, token) {
    const { kty, crv, x, y } = this.#key.publicKey.export({ format: 'jwk' });
    const u = new URL(url);
    const head = b64(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }));
    const body = b64(
      JSON.stringify({
        jti: randomUUID(),
        htm: method,
        htu: u.origin + u.pathname,
        iat: Math.floor(Date.now() / 1000),
        ...(token ? { ath: createHash('sha256').update(token).digest('base64url') } : {}),
      }),
    );
    return `${head}.${body}.${sign('sha256', Buffer.from(`${head}.${body}`), { key: this.#key.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
  }

  /** An access token, reused until shortly before it ends. Calls at the same time share one request for it. */
  async token() {
    if (Date.now() < this.#until) return this.#token;
    this.#asking ??= this.#newToken().finally(() => {
      this.#asking = undefined;
    });
    return this.#asking;
  }
  async #newToken() {
    const url = `${this.url}/oauth2/token`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        DPoP: this.proof('POST', url),
        authorization: `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64')}`,
      },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        ...(this.delegationId ? { delegation_id: this.delegationId } : {}),
      }),
    });
    const t = await res.json();
    if (!res.ok) throw new Error(`No token: ${t.error_description ?? res.status}`);
    this.#token = t.access_token;
    this.#until = Date.now() + Math.max(0, t.expires_in - 30) * 1000;
    return this.#token;
  }

  /** Headers for one request, e.g. for a WebSocket to wss://…/api/tunnel/connect?app=<alias> (method GET). */
  async headers(method, url, { proxy = false } = {}) {
    const token = await this.token();
    return {
      [proxy ? 'proxy-authorization' : 'authorization']: `DPoP ${token}`,
      DPoP: this.proof(method, url.replace(/^ws/, 'http'), token),
    };
  }

  /**
   * Like fetch(). If you pass an Authorization header of your own (the app's API key), the app gets it. Redirects are not
   * followed: the next address needs a proof of its own.
   */
  async fetch(url, init = {}) {
    const method = (init.method ?? 'GET').toUpperCase();
    const send = async () => {
      const headers = new Headers(init.headers);
      for (const [name, value] of Object.entries(
        await this.headers(method, String(url), { proxy: headers.has('authorization') }),
      ))
        headers.set(name, value);
      return fetch(url, { ...init, method, redirect: 'manual', headers });
    };
    const res = await send();
    // The token was ended early (the agent was stopped and started again, or its secret changed): once more with a new one.
    if (res.status !== 401 || !/realm="dnb-agent".*invalid_token/.test(res.headers.get('www-authenticate') ?? ''))
      return res;
    this.#until = 0;
    if (init.body instanceof ReadableStream || init.body?.[Symbol.asyncIterator]) return res; // a stream can't be sent twice; the next call works
    await res.body?.cancel();
    return send();
  }
}
