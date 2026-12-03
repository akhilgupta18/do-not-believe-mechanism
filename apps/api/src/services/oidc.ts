import { createPublicKey, verify as cryptoVerify, randomBytes, createHash, type JsonWebKey } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { hasPermission, type AuthStrength } from '@dnb/shared';
import type { AppDeps, Req } from '../app.ts';
import { AppError } from '../lib/errors.ts';
import { safeFetchJson } from '../lib/ssrf.ts';
import { createUserSession } from '../routes/auth.ts';
import { linkResult, linkSessionUser, resolveFederatedUser, ssoErrorCode } from './federation.ts';

/**
 * OpenID Connect relying party: authorization code flow with PKCE (S256), state and nonce,
 * id_token signature verification against the IdP's JWKS (RS256/PS256/ES256), and claim mapping.
 * SAML is modelled in the data layer (kind='saml', metadata) and exposed via the same
 * `IdentityProviderAdapter` shape; the SAML assertion consumer is on the roadmap.
 */

export interface Discovery { issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string; userinfo_endpoint?: string; id_token_signing_alg_values_supported?: string[]; scopes_supported?: string[] }

const discoCache = new Map<string, { at: number; d: Discovery }>();

export async function discover(issuerUrl: string, allowPrivate: boolean): Promise<Discovery> {
  const c = discoCache.get(issuerUrl);
  if (c && Date.now() - c.at < 10 * 60_000) return c.d;
  const url = issuerUrl.replace(/\/$/, '') + '/.well-known/openid-configuration';
  const d = await safeFetchJson(url, allowPrivate) as Discovery;
  for (const k of ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const) {
    if (typeof d[k] !== 'string') throw new AppError('UPSTREAM_ERROR', `Discovery document is missing "${k}".`);
  }
  if (d.issuer.replace(/\/$/, '') !== issuerUrl.replace(/\/$/, '')) {
    throw new AppError('UPSTREAM_ERROR', `Issuer mismatch: discovery says "${d.issuer}" but you entered "${issuerUrl}".`);
  }
  discoCache.set(issuerUrl, { at: Date.now(), d });
  return d;
}

interface IdpRow { id: string; tenant_id: string; name: string; issuer_url: string; client_id: string; client_secret_enc: string | null; scopes: string; claim_mappings: Record<string, string>; group_mappings: { claim: string; groupId: string }[]; enabled: boolean }

/** `__Host-` on https, like every platform cookie: otherwise a page on a sibling origin (a published app) could plant its
 *  own state cookie and finish ITS sign-in in the victim's browser, who would then work in the attacker's account. */
const stateCookie = (publicUrl: string) => {
  const secure = publicUrl.startsWith('https://');
  return { name: `${secure ? '__Host-' : ''}dnb_oidc`, opts: { path: '/', httpOnly: true, sameSite: 'lax' as const, secure } };
};

/** The column default: what a provider gets unless an admin edits its scopes. */
const DEFAULT_SCOPES = 'openid email profile groups';
/** "groups" is not a standard scope: Google, Microsoft Entra ID and others refuse the whole sign-in over it. With the
 *  default scopes, ask for it only if the provider advertises it (or advertises nothing). Edited scopes are sent as they are. */
export function requestedScopes(scopes: string, supported: unknown): string {
  return scopes === DEFAULT_SCOPES && Array.isArray(supported) && !supported.includes('groups') ? 'openid email profile' : scopes;
}

export function redirectUri(publicUrl: string) { return `${publicUrl.replace(/\/$/, '')}/api/auth/oidc/callback`; }

/** Where to send the browser: the identity provider, or a console path when the provider can't be reached. */
export async function oidcStart(d: AppDeps, req: Req, reply: FastifyReply, idpId: string, opts: { /** "Link my account": the session that asked for it. */ linkSessionId?: string } = {}): Promise<string> {
  const idp = await d.db.one<IdpRow>(`SELECT * FROM identity_providers WHERE id = $1 AND kind = 'oidc' AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [idpId]);
  if (!idp) throw new AppError('NOT_FOUND', 'Identity provider not found.');
  const isTest = !opts.linkSessionId && (req.query as Record<string, string>)?.test === '1';
  // Test logins (from the setup wizard) are admin-only and never create a session.
  if (isTest && !(req.auth?.state === 'active' && hasPermission(req.auth.roles, 'idp:write') && req.auth.tenantId === idp.tenant_id)) {
    throw new AppError('FORBIDDEN', 'Only identity administrators can run a test login.');
  }
  if (!idp.enabled && !isTest) throw new AppError('NOT_FOUND', 'This sign-in option is not enabled.');
  let disco: Discovery;
  try { disco = await discover(idp.issuer_url, d.config.allowPrivateIdpUrls); } catch (e) {
    // A browser is waiting for a page here, and during an outage the sign-in page has the emergency link.
    const msg = e instanceof AppError ? e.message : 'Unexpected error during sign-in.';
    if (opts.linkSessionId) return linkResult(msg);
    d.metrics.failedLogins.inc({ reason: 'oidc' });
    if (!isTest) return `/login?error=${ssoErrorCode(msg)}`;
    await d.db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [idp.id, JSON.stringify({ ok: false, error: msg })]);
    return `/admin/identity-providers/${idp.id}?test=failed`;
  }
  const state = randomBytes(16).toString('base64url');
  const nonce = randomBytes(16).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const payload = await d.keys.encrypt(null, 'oidc.state', JSON.stringify({ idpId, state, nonce, verifier, test: isTest, link: opts.linkSessionId, exp: Date.now() + 10 * 60_000 }));
  const sc = stateCookie(d.config.publicUrl);
  reply.setCookie(sc.name, payload, { ...sc.opts, maxAge: 600 });
  const u = new URL(disco.authorization_endpoint);
  u.search = new URLSearchParams({
    response_type: 'code', client_id: idp.client_id, redirect_uri: redirectUri(d.config.publicUrl), scope: requestedScopes(idp.scopes, disco.scopes_supported),
    state, nonce, code_challenge: challenge, code_challenge_method: 'S256',
  }).toString();
  return u.toString();
}

function b64urlJson(s: string) { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); }

export async function verifyIdToken(idToken: string, disco: Discovery, clientId: string, nonce: string, allowPrivate: boolean, jwksOverride?: { keys: JsonWebKey[] }) {
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new AppError('UPSTREAM_ERROR', 'Malformed id_token.');
  const [h, p, sig] = parts as [string, string, string];
  const header = b64urlJson(h) as { alg: string; kid?: string };
  const algs: Record<string, { hash: string; opts?: object }> = {
    RS256: { hash: 'sha256' }, RS384: { hash: 'sha384' }, RS512: { hash: 'sha512' },
    PS256: { hash: 'sha256', opts: { padding: 6, saltLength: 32 } },
    ES256: { hash: 'sha256', opts: { dsaEncoding: 'ieee-p1363' } }, ES384: { hash: 'sha384', opts: { dsaEncoding: 'ieee-p1363' } },
  };
  const alg = algs[header.alg];
  if (!alg) throw new AppError('UPSTREAM_ERROR', `Unsupported id_token algorithm "${header.alg}".`); // rejects "none" and HS*
  const jwks = jwksOverride ?? await safeFetchJson(disco.jwks_uri, allowPrivate) as { keys: (JsonWebKey & { kid?: string })[] };
  const jwk = jwks.keys.find((k: JsonWebKey & { kid?: string }) => !header.kid || k.kid === header.kid);
  if (!jwk) throw new AppError('UPSTREAM_ERROR', 'No matching signing key in the IdP JWKS.');
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const ok = cryptoVerify(alg.hash, Buffer.from(`${h}.${p}`), { key, ...(alg.opts ?? {}) } as any, Buffer.from(sig, 'base64url'));
  if (!ok) throw new AppError('UPSTREAM_ERROR', 'id_token signature is invalid.');
  const claims = b64urlJson(p) as Record<string, unknown>;
  const now = Math.floor(Date.now() / 1000);
  if (claims.iss !== disco.issuer) throw new AppError('UPSTREAM_ERROR', 'id_token issuer mismatch.');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId)) throw new AppError('UPSTREAM_ERROR', 'id_token audience mismatch.');
  // Multi-audience tokens must name us as the authorized party (OIDC Core 3.1.3.7).
  if ((aud.length > 1 || claims.azp !== undefined) && claims.azp !== clientId) throw new AppError('UPSTREAM_ERROR', 'id_token authorized party (azp) mismatch.');
  if (typeof claims.exp !== 'number' || claims.exp < now - 60) throw new AppError('UPSTREAM_ERROR', 'id_token expired.');
  if (claims.nonce !== nonce) throw new AppError('UPSTREAM_ERROR', 'id_token nonce mismatch.');
  return claims;
}

function claim(claims: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), claims);
}

export function authStrengthFromAmr(amr: unknown): AuthStrength {
  const v = Array.isArray(amr) ? amr.map(String) : typeof amr === 'string' ? [amr] : [];
  // RFC 8176: hwk (hardware key), fido, phr/phrh (phishing-resistant) prove phishing resistance. `swk` (a
  // software-secured key) does not on its own: it counts as MFA-strength proof of possession.
  if (v.some((x) => ['hwk', 'phr', 'phrh', 'fido'].includes(x))) return 'phishing_resistant';
  if (v.some((x) => ['mfa', 'otp', 'sms', 'mca', 'swk'].includes(x))) return 'mfa';
  return 'password';
}

export async function oidcCallback(d: AppDeps, req: Req, reply: FastifyReply): Promise<{ redirect: string; token?: string }> {
  const q = req.query as Record<string, string>;
  const sc = stateCookie(d.config.publicUrl); const raw = req.cookies[sc.name];
  reply.clearCookie(sc.name, sc.opts);
  let st: { idpId: string; state: string; nonce: string; verifier: string; test: boolean; link?: string; exp: number } | undefined;
  try { if (raw) st = JSON.parse(await d.keys.decrypt(null, 'oidc.state', raw)); } catch { /* not ours */ }
  const link = st?.link;
  const fail = (msg: string) => ({ redirect: link ? linkResult(msg) : `/login?error=${ssoErrorCode(msg)}` });
  if (!st) return fail('Sign-in session expired. Please try again.');
  if (st.exp < Date.now() || st.state !== q.state || !(q.code || q.error)) return fail('Sign-in state mismatch. Please try again.');

  const idp = await d.db.one<IdpRow>(`SELECT * FROM identity_providers WHERE id = $1 AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [st.idpId]);
  if (!idp) return fail('Identity provider no longer exists.');
  // Disabled since the flow started (e.g. an admin reacting to a compromised IdP): no new sessions.
  if (!idp.enabled && !st.test) return fail('This sign-in option is not enabled.');
  const recordTest = async (ok: boolean, detail: Record<string, unknown>) => {
    if (!st.test) return;
    await d.db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [idp.id, JSON.stringify({ ok, ...detail })]);
  };
  try {
    // Refused at the provider (cancelled, not assigned to the app, wrong settings): the reason goes to the audit log and the test result.
    if (q.error) throw new AppError('UPSTREAM_ERROR', `Your identity provider returned: ${[q.error, q.error_description].filter(Boolean).join(': ').slice(0, 500)}`);
    const disco = await discover(idp.issuer_url, d.config.allowPrivateIdpUrls);
    const tok = await safeFetchJson(disco.token_endpoint, d.config.allowPrivateIdpUrls, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', code: q.code!, redirect_uri: redirectUri(d.config.publicUrl), client_id: idp.client_id,
        client_secret: idp.client_secret_enc ? await d.keys.decrypt(idp.tenant_id, 'idp.client_secret', idp.client_secret_enc) : '', code_verifier: st.verifier,
      }),
    });
    const claims = await verifyIdToken(String(tok.id_token ?? ''), disco, idp.client_id, st.nonce, d.config.allowPrivateIdpUrls);
    const m = idp.claim_mappings;
    const email = String(claim(claims, m.email ?? 'email') ?? '').toLowerCase();
    const name = String(claim(claims, m.name ?? 'name') ?? email);
    const groupsClaim = claim(claims, m.groups ?? 'groups');
    const extGroups = Array.isArray(groupsClaim) ? groupsClaim.map(String) : [];
    const strength = authStrengthFromAmr(claim(claims, m.mfa ?? 'amr'));
    if (!email || !email.includes('@')) throw new AppError('UPSTREAM_ERROR', `The "${m.email ?? 'email'}" claim is missing — check claim mappings.`);
    const mapped = idp.group_mappings.filter((g) => extGroups.includes(g.claim)).map((g) => g.groupId);
    await recordTest(true, { email, name, groups: extGroups, mappedGroups: mapped, authStrength: strength, sub: claims.sub });
    if (st.test) {
      await d.audit.record({ tenantId: idp.tenant_id, actor: { type: 'system', label: 'idp-test' }, action: 'idp.test_login', result: 'success', target: { type: 'identity_provider', id: idp.id, label: idp.name }, sourceIp: req.clientIp, requestId: req.id, details: { email, groups: extGroups, mappedGroups: mapped, authStrength: strength } });
      return { redirect: `/admin/identity-providers/${idp.id}?test=success` };
    }
    const sub = String(claims.sub ?? '');
    if (!sub) throw new AppError('UPSTREAM_ERROR', 'The id_token has no subject (sub) claim.');
    if (link) {
      await linkSessionUser(d, { idp, subject: sub, email, sessionId: link, ip: req.clientIp, requestId: req.id });
      return { redirect: linkResult() };
    }
    const user = await resolveFederatedUser(d, { idp, subject: sub, email, name, // email_verified vouches for the `email` claim only; if another claim is mapped to email it is not verified.
      emailVerified: (m.email ?? 'email') === 'email' && (claims.email_verified === true || claims.email_verified === 'true'), mappedGroups: mapped });
    if (user.status !== 'active') return fail('Your account is disabled.');
    const s = await createUserSession(d.db, { tenantId: idp.tenant_id, userId: user.id, authStrength: strength, state: 'active', ip: req.clientIp, ua: req.headers['user-agent'], ttlMinutes: d.config.sessionTtlMinutes });
    await d.db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [user.id]);
    d.metrics.logins.inc({ method: 'oidc' });
    await d.audit.record({ tenantId: idp.tenant_id, actor: { type: 'user', id: user.id, label: email }, action: 'auth.login', result: 'success', target: { type: 'user', id: user.id, label: email }, sourceIp: req.clientIp, requestId: req.id, details: { method: 'oidc', idp: idp.name, authStrength: strength, groups: mapped } });
    return { redirect: '/', token: s.token };
  } catch (e) {
    const msg = e instanceof AppError ? e.message : 'Unexpected error during sign-in.';
    await recordTest(false, { error: msg });
    if (!link) d.metrics.failedLogins.inc({ reason: 'oidc' });
    const kind = link ? 'user.idp_linked' : 'auth.login';
    await d.audit.record({ tenantId: idp.tenant_id, actor: { type: 'system', label: 'oidc' }, action: st.test ? 'idp.test_login' : kind, result: 'failure', reason: msg, target: { type: 'identity_provider', id: idp.id, label: idp.name }, sourceIp: req.clientIp, requestId: req.id });
    return st.test ? { redirect: `/admin/identity-providers/${idp.id}?test=failed` } : fail(msg);
  }
}
