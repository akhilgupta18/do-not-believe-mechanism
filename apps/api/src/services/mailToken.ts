import { createPrivateKey, sign } from 'node:crypto';
import { safeGetJson } from '../lib/ssrf.ts';
import { AppError } from '../lib/errors.ts';

/**
 * Sending through Microsoft 365 and Google Workspace without a mailbox password. DNB shows that it is an app of the customer's own
 * and gets a token for about an hour, which the mail server takes in place of a password (SASL XOAUTH2).
 *
 *  - Microsoft: client credentials with the application permission SMTP.SendAsApp (learn.microsoft.com/exchange/client-developer/
 *    legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth).
 *  - Google: a service account with domain-wide delegation for https://mail.google.com/, acting as the sending mailbox.
 *
 * Addresses are fixed: the secret goes only to the provider's sign-in, the token only to the provider's mail server.
 */
export type MailAuth = 'password' | 'microsoft' | 'google';
/** Changed only by tests, which have no such service. */
export const MAIL_PROVIDERS = {
  microsoft: {
    host: 'smtp.office365.com',
    port: 587,
    security: 'starttls' as 'starttls' | 'tls',
    token: 'https://login.microsoftonline.com',
    scope: 'https://outlook.office365.com/.default',
  },
  google: {
    host: 'smtp.gmail.com',
    port: 587,
    security: 'starttls' as 'starttls' | 'tls',
    token: 'https://oauth2.googleapis.com/token',
    scope: 'https://mail.google.com/',
  },
};
export interface GoogleKey {
  client_email: string;
  private_key: string;
  private_key_id?: string;
}

/** The file Google gives for a service account: only what is needed is kept, and no address in it is used. */
export function readGoogleKey(file: string): GoogleKey {
  const bad = (message: string) =>
    new AppError('VALIDATION_FAILED', message, { fields: [{ path: 'password', message }] });
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(file) as Record<string, unknown>;
  } catch {
    throw bad('Paste the whole key file of the service account (JSON).');
  }
  if (
    !j ||
    typeof j !== 'object' ||
    j.type !== 'service_account' ||
    typeof j.client_email !== 'string' ||
    typeof j.private_key !== 'string'
  )
    throw bad('This is not the key file of a service account.');
  if (!/^[^\s@]{1,100}@[a-z0-9.-]{1,150}\.gserviceaccount\.com$/i.test(j.client_email))
    throw bad('The key file names no service account of Google.');
  try {
    if (createPrivateKey(j.private_key).asymmetricKeyType !== 'rsa') throw new Error('not RSA');
  } catch {
    throw bad("The private key in this file can't be read.");
  }
  return {
    client_email: j.client_email,
    private_key: j.private_key,
    ...(typeof j.private_key_id === 'string' ? { private_key_id: j.private_key_id.slice(0, 100) } : {}),
  };
}

export interface MailSignIn {
  auth: MailAuth;
  username: string | null;
  directory_id: string | null;
  application_id: string | null;
  /** The secret as it is stored, encrypted: different after every save. */
  password_enc: string | null;
}
const tokens = new Map<string, { token: string; until: number }>();
const KEPT = 1000;

/** A token for this mailbox: the one from before while it is good, else a new one. Throws with a reason an administrator can act on. */
export async function mailToken(
  s: MailSignIn,
  secret: string,
  allowPrivate: boolean,
  now = Date.now(),
): Promise<string> {
  // The encrypted secret stands for the secret: whoever saves another one gets another token.
  const key = JSON.stringify([s.auth, s.directory_id, s.application_id, s.username, s.password_enc]);
  const have = tokens.get(key);
  if (have && have.until > now) return have.token;
  const r =
    s.auth === 'microsoft' ? await microsoft(s, secret, allowPrivate) : await google(s, secret, allowPrivate, now);
  const j = (r.json ?? {}) as {
    access_token?: unknown;
    expires_in?: unknown;
    error?: unknown;
    error_description?: unknown;
  };
  if (r.status !== 200 || typeof j.access_token !== 'string') {
    const said = String(j.error_description ?? j.error ?? `HTTP ${r.status}`)
      .split(/[\r\n]/)[0]!
      .slice(0, 200);
    throw new MailTokenError(
      `${s.auth === 'microsoft' ? 'Microsoft' : 'Google'} gave DNB no permission to send: ${said}`,
    );
  }
  if (tokens.size >= KEPT) tokens.clear();
  // A little early: a token that ends on its way helps nobody.
  tokens.set(key, {
    token: j.access_token,
    until: now + Math.max(0, Math.min(3600, Number(j.expires_in) || 0) - 120) * 1000,
  });
  return j.access_token;
}
/** The mail server didn't take it: the next message asks for a new one (a right that was just given is not in the old one). */
export const forgetMailTokens = () => tokens.clear();
export class MailTokenError extends Error {}

const ask = (url: string, allowPrivate: boolean, form: Record<string, string>) =>
  safeGetJson(
    url,
    allowPrivate,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams(form).toString(),
    },
    64 * 1024,
    10_000,
  );
const microsoft = (s: MailSignIn, secret: string, allowPrivate: boolean) =>
  ask(`${MAIL_PROVIDERS.microsoft.token}/${s.directory_id}/oauth2/v2.0/token`, allowPrivate, {
    grant_type: 'client_credentials',
    client_id: s.application_id!,
    client_secret: secret,
    scope: MAIL_PROVIDERS.microsoft.scope,
  });

function google(s: MailSignIn, secret: string, allowPrivate: boolean, now: number) {
  const k = JSON.parse(secret) as GoogleKey;
  const at = Math.floor(now / 1000);
  const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const claims = `${part({ alg: 'RS256', typ: 'JWT', ...(k.private_key_id ? { kid: k.private_key_id } : {}) })}.${part({ iss: k.client_email, sub: s.username, scope: MAIL_PROVIDERS.google.scope, aud: 'https://oauth2.googleapis.com/token', iat: at, exp: at + 3600 })}`;
  const assertion = `${claims}.${sign('RSA-SHA256', Buffer.from(claims), k.private_key).toString('base64url')}`;
  return ask(MAIL_PROVIDERS.google.token, allowPrivate, {
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
  });
}
