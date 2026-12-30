import { signInEvidence, strengthOf } from './signInEvidence.ts';
import { createPublicKey, verify as cryptoVerify, randomBytes, createHash, type JsonWebKey } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { hasPermission, type AuthStrength } from '@dnb/shared';
import type { AppDeps, Req } from '../app.ts';
import { AppError } from '../lib/errors.ts';
import { safeFetchJson } from '../lib/ssrf.ts';
import { createUserSession } from '../routes/auth.ts';
import { noteSignIn } from './unusual.ts';
import { linkResult, linkSessionUser, mfaVouched, resolveFederatedUser, ssoErrorCode } from './federation.ts';

/**
 * OpenID Connect relying party: authorization code flow with PKCE (S256), state and nonce,
 * id_token signature verification against the IdP's JWKS (RS256/PS256/ES256), and claim mapping. SAML: services/saml.ts.
 */

export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  id_token_signing_alg_values_supported?: string[];
  scopes_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
}

const discoCache = new Map<string, { at: number; d: Discovery }>();

export async function discover(issuerUrl: string, allowPrivate: boolean): Promise<Discovery> {
  const c = discoCache.get(issuerUrl);
  if (c && Date.now() - c.at < 10 * 60_000) return c.d;
  const url = issuerUrl.replace(/\/$/, '') + '/.well-known/openid-configuration';
  const d = (await safeFetchJson(url, allowPrivate)) as Discovery;
  for (const k of ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const) {
    if (typeof d[k] !== 'string') throw new AppError('UPSTREAM_ERROR', `Discovery document is missing "${k}".`);
  }
  // The browser is sent to this address (also from the console, "link my account"): never a javascript: or data: URL.
  const scheme = (() => {
    try {
      return new URL(d.authorization_endpoint).protocol;
    } catch {
      return '';
    }
  })();
  if (scheme !== 'https:' && !(allowPrivate && scheme === 'http:')) {
    throw new AppError(
      'UPSTREAM_ERROR',
      "The provider's sign-in address (authorization_endpoint) must be an https address.",
    );
  }
  if (d.issuer.replace(/\/$/, '') !== issuerUrl.replace(/\/$/, '')) {
    throw new AppError(
      'UPSTREAM_ERROR',
      `Issuer mismatch: discovery says "${d.issuer}" but you entered "${issuerUrl}".`,
    );
  }
  discoCache.set(issuerUrl, { at: Date.now(), d });
  return d;
}

interface IdpRow {
  id: string;
  tenant_id: string;
  name: string;
  issuer_url: string;
  client_id: string;
  client_secret_enc: string | null;
  scopes: string;
  claim_mappings: Record<string, string>;
  group_mappings: { claim: string; groupId: string }[];
  enabled: boolean;
  trust_email_for_linking: boolean;
}

/** `__Host-` on https, like every platform cookie: otherwise a page on a sibling origin (a published app) could plant its
 *  own state cookie and finish ITS sign-in in the victim's browser, who would then work in the attacker's account. */
const stateCookie = (publicUrl: string) => {
  const secure = publicUrl.startsWith('https://');
  return {
    name: `${secure ? '__Host-' : ''}dnb_oidc`,
    opts: { path: '/', httpOnly: true, sameSite: 'lax' as const, secure },
  };
};

/** The column default: what a provider gets unless an admin edits its scopes. */
const DEFAULT_SCOPES = 'openid email profile groups';
/** "groups" is not a standard scope: Google, Microsoft Entra ID and others refuse the whole sign-in over it. With the
 *  default scopes, ask for it only if the provider advertises it (or advertises nothing). Edited scopes are sent as they are. */
export function requestedScopes(scopes: string, supported: unknown): string {
  return scopes === DEFAULT_SCOPES && Array.isArray(supported) && !supported.includes('groups')
    ? 'openid email profile'
    : scopes;
}

/** Short name of a provider in its callback address: the same for one issuer, known before the provider is saved. */
export function issuerKey(issuerUrl: string): string {
  let u = new URL(issuerUrl.trim()).href;
  while (u.endsWith('/')) u = u.slice(0, -1);
  return createHash('sha256').update(u).digest('hex').slice(0, 16);
}
/**
 * Where the provider sends people back: one address per organization and issuer. A provider only answers at the addresses
 * registered there, so the address says who really answered. With a shared one, a hostile provider (of another organization,
 * or a second one of the same) could send people on to the real one and be handed its code (an OIDC "mix-up").
 */
export function redirectUri(publicUrl: string, tenantId: string, issuerUrl: string) {
  return `${publicUrl.replace(/\/$/, '')}/api/auth/oidc/callback/${tenantId}/${issuerKey(issuerUrl)}`;
}

/** Where to send the browser: the identity provider, or a console path when the provider can't be reached. */
export async function oidcStart(
  d: AppDeps,
  req: Req,
  reply: FastifyReply,
  idpId: string,
  opts: {
    /** "Link my account": the session that asked for it. */ linkSessionId?: string;
    /** Sign in again at the provider, not from its session (sensitive changes need a recent sign-in). */ fresh?: boolean;
  } = {},
): Promise<string> {
  const idp = await d.db.one<IdpRow>(
    `SELECT * FROM identity_providers WHERE id = $1 AND kind = 'oidc' AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
    [idpId],
  );
  if (!idp) throw new AppError('NOT_FOUND', 'Identity provider not found.');
  const isTest = !opts.linkSessionId && (req.query as Record<string, string>)?.test === '1';
  // Test logins (from the setup wizard) are admin-only and never create a session.
  if (
    isTest &&
    !(req.auth?.state === 'active' && hasPermission(req.auth.roles, 'idp:write') && req.auth.tenantId === idp.tenant_id)
  ) {
    throw new AppError('FORBIDDEN', 'Only identity administrators can run a test login.');
  }
  if (!idp.enabled && !isTest) throw new AppError('NOT_FOUND', 'This sign-in option is not enabled.');
  let disco: Discovery;
  try {
    disco = await discover(idp.issuer_url, d.config.allowPrivateIdpUrls);
  } catch (e) {
    // A browser is waiting for a page here, and during an outage the sign-in page has the emergency link.
    const msg = e instanceof AppError ? e.message : 'Unexpected error during sign-in.';
    if (opts.linkSessionId) return linkResult(msg);
    d.metrics.failedLogins.inc({ reason: 'oidc' });
    if (!isTest) return `/login?error=${ssoErrorCode(msg)}`;
    await d.db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [
      idp.id,
      JSON.stringify({ ok: false, error: msg }),
    ]);
    return `/admin/identity-providers/${idp.id}?test=failed`;
  }
  const state = randomBytes(16).toString('base64url');
  const nonce = randomBytes(16).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const fresh = !!opts.fresh || !!opts.linkSessionId || (req.query as Record<string, string>)?.fresh === '1';
  const payload = await d.keys.encrypt(
    null,
    'oidc.state',
    JSON.stringify({
      idpId,
      state,
      nonce,
      verifier,
      test: isTest,
      fresh,
      link: opts.linkSessionId,
      exp: Date.now() + 10 * 60_000,
    }),
  );
  const sc = stateCookie(d.config.publicUrl);
  reply.setCookie(sc.name, payload, { ...sc.opts, maxAge: 600 });
  // Added to the provider's own parameters (some addresses carry a realm or tenant), never replacing them (RFC 6749 3.1).
  const u = new URL(disco.authorization_endpoint);
  for (const [k, v] of Object.entries({
    response_type: 'code',
    client_id: idp.client_id,
    redirect_uri: redirectUri(d.config.publicUrl, idp.tenant_id, idp.issuer_url),
    scope: requestedScopes(idp.scopes, disco.scopes_supported),
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    // max_age makes the provider say when the person signed in (auth_time); 0 with prompt=login asks them to sign in now.
    ...(fresh ? { prompt: 'login', max_age: '0' } : { max_age: String(365 * 24 * 3600) }),
  }))
    u.searchParams.set(k, v);
  return u.toString();
}

function b64urlJson(s: string) {
  return JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
}

/** The content of a signed token, if one of these keys signed it. Nothing in it is checked yet. */
export function verifySignature(
  token: string,
  keys: (JsonWebKey & { kid?: string; use?: string; alg?: string })[],
): Record<string, unknown> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new AppError('UPSTREAM_ERROR', 'Malformed id_token.');
  const [h, p, sig] = parts as [string, string, string];
  const header = b64urlJson(h) as { alg: string; kid?: string };
  const algs: Record<string, { hash: string; opts?: object }> = {
    RS256: { hash: 'sha256' },
    RS384: { hash: 'sha384' },
    RS512: { hash: 'sha512' },
    PS256: { hash: 'sha256', opts: { padding: 6, saltLength: 32 } },
    ES256: { hash: 'sha256', opts: { dsaEncoding: 'ieee-p1363' } },
    ES384: { hash: 'sha384', opts: { dsaEncoding: 'ieee-p1363' } },
  };
  const alg = Object.hasOwn(algs, header.alg) ? algs[header.alg] : undefined;
  if (!alg) throw new AppError('UPSTREAM_ERROR', `Unsupported id_token algorithm "${header.alg}".`); // rejects "none" and HS*
  // A signing key of the algorithm's kind: never an encryption key, nor one meant for another algorithm.
  const kty = header.alg.startsWith('ES') ? 'EC' : 'RSA';
  const jwk = keys.find(
    (k) =>
      (!header.kid || k.kid === header.kid) &&
      k.kty === kty &&
      (k.use === undefined || k.use === 'sig') &&
      (k.alg === undefined || k.alg === header.alg),
  );
  if (!jwk) throw new AppError('UPSTREAM_ERROR', 'No matching signing key in the IdP JWKS.');
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const ok = cryptoVerify(
    alg.hash,
    Buffer.from(`${h}.${p}`),
    { key, ...(alg.opts ?? {}) } as any,
    Buffer.from(sig, 'base64url'),
  );
  if (!ok) throw new AppError('UPSTREAM_ERROR', 'id_token signature is invalid.');
  return b64urlJson(p) as Record<string, unknown>;
}

const MAX_TOKEN_AGE_S = 10 * 60;
const MAX_TOKEN_LIFETIME_S = 24 * 3600;

export async function verifyIdToken(
  idToken: string,
  disco: Discovery,
  clientId: string,
  nonce: string,
  allowPrivate: boolean,
  jwksOverride?: { keys: JsonWebKey[] },
) {
  if (idToken.split('.').length !== 3) throw new AppError('UPSTREAM_ERROR', 'Malformed id_token.');
  const jwks = jwksOverride ?? ((await safeFetchJson(disco.jwks_uri, allowPrivate)) as { keys: JsonWebKey[] });
  const claims = verifySignature(idToken, jwks.keys);
  const now = Math.floor(Date.now() / 1000);
  if (claims.iss !== disco.issuer) throw new AppError('UPSTREAM_ERROR', 'id_token issuer mismatch.');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId)) throw new AppError('UPSTREAM_ERROR', 'id_token audience mismatch.');
  // Multi-audience tokens must name us as the authorized party (OIDC Core 3.1.3.7).
  if ((aud.length > 1 || claims.azp !== undefined) && claims.azp !== clientId)
    throw new AppError('UPSTREAM_ERROR', 'id_token authorized party (azp) mismatch.');
  if (typeof claims.exp !== 'number' || claims.exp < now - 60)
    throw new AppError('UPSTREAM_ERROR', 'id_token expired.');
  if (typeof claims.nbf === 'number' && claims.nbf > now + 60)
    throw new AppError('UPSTREAM_ERROR', 'id_token is not valid yet.');
  // Made just now, for the code we redeemed a moment ago: an old or a long-lived token isn't the answer to this sign-in.
  if (typeof claims.iat !== 'number') throw new AppError('UPSTREAM_ERROR', 'The id_token has no time of issue (iat).');
  if (claims.iat > now + 60)
    throw new AppError(
      'UPSTREAM_ERROR',
      'id_token was issued in the future: check the clocks of the provider and of DNB.',
    );
  if (claims.iat < now - MAX_TOKEN_AGE_S)
    throw new AppError(
      'UPSTREAM_ERROR',
      'id_token was issued too long ago: check the clocks of the provider and of DNB.',
    );
  if (claims.exp - claims.iat > MAX_TOKEN_LIFETIME_S)
    throw new AppError(
      'UPSTREAM_ERROR',
      'id_token is valid for more than a day: set a shorter lifetime at the provider.',
    );
  // Missing: the sign-in counts as not recent (oidcCallback). Some providers (Google) never send it, although we ask.
  if (claims.auth_time !== undefined && (typeof claims.auth_time !== 'number' || claims.auth_time > now + 60))
    throw new AppError(
      'UPSTREAM_ERROR',
      'The id_token says something impossible about the time of sign-in (auth_time).',
    );
  if (claims.nonce !== nonce) throw new AppError('UPSTREAM_ERROR', 'id_token nonce mismatch.');
  return claims;
}

/** A claim by its exact name first (names may contain dots: `https://acme.example/groups`), else as a dotted path. */
export function claim(claims: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(claims, path)) return claims[path];
  return path
    .split('.')
    .reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), claims);
}

/**
 * How the client secret goes to the token endpoint: in the Authorization header (client_secret_basic, what OIDC assumes
 * when the provider doesn't say) unless the provider lists only client_secret_post. Without a secret, none is sent.
 */
export function tokenAuth(
  disco: Pick<Discovery, 'token_endpoint_auth_methods_supported'>,
  clientId: string,
  secret: string,
): { headers: Record<string, string>; body: Record<string, string> } {
  if (!secret) return { headers: {}, body: { client_id: clientId } };
  const methods = disco.token_endpoint_auth_methods_supported ?? ['client_secret_basic'];
  if (!methods.includes('client_secret_basic') && methods.includes('client_secret_post'))
    return { headers: {}, body: { client_id: clientId, client_secret: secret } };
  const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, '+'); // RFC 6749 2.3.1: form-encoded, then Base64
  return {
    headers: { authorization: `Basic ${Buffer.from(`${enc(clientId)}:${enc(secret)}`).toString('base64')}` },
    body: { client_id: clientId },
  };
}

export async function oidcCallback(
  d: AppDeps,
  req: Req,
  reply: FastifyReply,
  at: { tenantId: string; issuer: string },
): Promise<{ redirect: string; token?: string }> {
  const q = req.query as Record<string, string>;
  const sc = stateCookie(d.config.publicUrl);
  const raw = req.cookies[sc.name];
  reply.clearCookie(sc.name, sc.opts);
  let st:
    | {
        idpId: string;
        state: string;
        nonce: string;
        verifier: string;
        test: boolean;
        fresh?: boolean;
        link?: string;
        exp: number;
      }
    | undefined;
  try {
    if (raw) st = JSON.parse(await d.keys.decrypt(null, 'oidc.state', raw));
  } catch {
    /* not ours */
  }
  const link = st?.link;
  const fail = (msg: string) => ({ redirect: link ? linkResult(msg) : `/login?error=${ssoErrorCode(msg)}` });
  if (!st) return fail('Sign-in session expired. Please try again.');
  if (st.exp < Date.now() || st.state !== q.state || !(q.code || q.error))
    return fail('Sign-in state mismatch. Please try again.');

  const idp = await d.db.one<IdpRow>(
    `SELECT * FROM identity_providers WHERE id = $1 AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
    [st.idpId],
  );
  if (!idp) return fail('Identity provider no longer exists.');
  // The answer came to the address of another organization or another provider: it is not this provider's answer.
  if (idp.tenant_id !== at.tenantId || issuerKey(idp.issuer_url) !== at.issuer) {
    await d.audit.record({
      tenantId: idp.tenant_id,
      actor: { type: 'system', label: 'oidc' },
      action: st.test ? 'idp.test_login' : 'auth.login',
      result: 'failure',
      target: { type: 'identity_provider', id: idp.id, label: idp.name },
      sourceIp: req.clientIp,
      requestId: req.id,
      reason: 'The answer came to the address of another provider (possible mix-up attack).',
    });
    return fail('Sign-in state mismatch. Please try again.');
  }
  // Disabled since the flow started (e.g. an admin reacting to a compromised IdP): no new sessions.
  if (!idp.enabled && !st.test) return fail('This sign-in option is not enabled.');
  const recordTest = async (ok: boolean, detail: Record<string, unknown>) => {
    if (!st.test) return;
    await d.db.query('UPDATE identity_providers SET last_test_at = now(), last_test_result = $2 WHERE id = $1', [
      idp.id,
      JSON.stringify({ ok, ...detail }),
    ]);
  };
  try {
    // Refused at the provider (cancelled, not assigned to the app, wrong settings): the reason goes to the audit log and the test result.
    if (q.error)
      throw new AppError(
        'UPSTREAM_ERROR',
        `Your identity provider returned: ${[q.error, q.error_description].filter(Boolean).join(': ').slice(0, 500)}`,
      );
    const disco = await discover(idp.issuer_url, d.config.allowPrivateIdpUrls);
    // RFC 9207: a provider that says who it is must be this one.
    if (q.iss !== undefined && q.iss !== disco.issuer)
      throw new AppError('UPSTREAM_ERROR', 'The answer came from another identity provider (iss mismatch).');
    const auth = tokenAuth(
      disco,
      idp.client_id,
      idp.client_secret_enc ? await d.keys.decrypt(idp.tenant_id, 'idp.client_secret', idp.client_secret_enc) : '',
    );
    const tok = await safeFetchJson(disco.token_endpoint, d.config.allowPrivateIdpUrls, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...auth.headers },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: q.code!,
        redirect_uri: redirectUri(d.config.publicUrl, idp.tenant_id, idp.issuer_url),
        code_verifier: st.verifier,
        ...auth.body,
      }),
    });
    const claims = await verifyIdToken(
      String(tok.id_token ?? ''),
      disco,
      idp.client_id,
      st.nonce,
      d.config.allowPrivateIdpUrls,
    );
    const m = idp.claim_mappings;
    const email = String(claim(claims, m.email ?? 'email') ?? '').toLowerCase();
    const name = String(claim(claims, m.name ?? 'name') ?? email);
    const groupsClaim = claim(claims, m.groups ?? 'groups');
    // One group may come as text instead of a list (several providers do): it is still a group, not "no groups".
    const extGroups = Array.isArray(groupsClaim)
      ? groupsClaim.map(String)
      : typeof groupsClaim === 'string' && groupsClaim
        ? [groupsClaim]
        : [];
    const how = claim(claims, m.mfa ?? 'amr');
    const evidence = signInEvidence(how);
    // Only where the provider says nothing about how the person signed in: one that says "password" is believed.
    const vouched = (how === undefined || how === null) && (await mfaVouched(d.db, idp.id, claims.hd));
    const strength: AuthStrength = vouched ? 'mfa' : strengthOf(evidence);
    if (!email || !email.includes('@'))
      throw new AppError('UPSTREAM_ERROR', `The "${m.email ?? 'email'}" claim is missing — check claim mappings.`);
    const mapped = idp.group_mappings.filter((g) => extGroups.includes(g.claim)).map((g) => g.groupId);
    // Some providers never say whether an address is confirmed (Entra ID). A super admin can vouch for the provider's addresses
    // instead, as for SAML; a provider that says "not confirmed" is believed.
    // `email_verified` is about the claim `email`: it says nothing about another one that is mapped here.
    const says = (m.email ?? 'email') === 'email' ? claims.email_verified : undefined;
    const emailVerified =
      says === true || says === 'true' || (idp.trust_email_for_linking && (says === undefined || says === null));
    await recordTest(true, {
      email,
      name,
      groups: extGroups,
      mappedGroups: mapped,
      authStrength: strength,
      mfaVouched: vouched,
      mfaReported: how !== undefined && how !== null,
      methods: evidence.methods,
      sub: claims.sub,
      emailVerified,
      ...(emailVerified
        ? {}
        : {
            note: "The provider did not confirm this email address (email_verified). New people can't get an account, and existing accounts aren't linked by email, until it does: turn on \"email verified\" at the provider, trust this provider's email addresses in its settings, or link accounts under Security.",
          }),
    });
    if (st.test) {
      await d.audit.record({
        tenantId: idp.tenant_id,
        actor: { type: 'system', label: 'idp-test' },
        action: 'idp.test_login',
        result: 'success',
        target: { type: 'identity_provider', id: idp.id, label: idp.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: { email, groups: extGroups, mappedGroups: mapped, authStrength: strength },
      });
      return { redirect: `/admin/identity-providers/${idp.id}?test=success` };
    }
    const sub = String(claims.sub ?? '');
    if (!sub) throw new AppError('UPSTREAM_ERROR', 'The id_token has no subject (sub) claim.');
    if (link) {
      await linkSessionUser(d, { idp, subject: sub, email, sessionId: link, ip: req.clientIp, requestId: req.id });
      return { redirect: linkResult() };
    }
    const user = await resolveFederatedUser(d, {
      idp,
      subject: sub,
      email,
      name, // email_verified vouches for the `email` claim only
      emailVerified,
      emailRefused: (m.email ?? 'email') === 'email' && says !== undefined && says !== null && !emailVerified,
      mappedGroups: mapped,
      ...(typeof claims.hd === 'string' ? { hostedDomain: claims.hd } : {}),
    });
    if (user.status !== 'active') {
      await d.audit.record({
        tenantId: idp.tenant_id,
        actor: { type: 'user', id: user.id, label: email },
        action: 'auth.login',
        result: 'failure',
        reason: 'the account is disabled',
        target: { type: 'user', id: user.id, label: email },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: { method: 'oidc', idp: idp.name },
      });
      return fail('Your account is disabled.');
    }
    const s = await createUserSession(d.db, {
      tenantId: idp.tenant_id,
      userId: user.id,
      authStrength: strength,
      mfaVouched: vouched,
      state: 'active',
      ip: req.clientIp,
      ua: req.headers['user-agent'],
      ttlMinutes: d.config.sessionTtlMinutes,
      // Without the time (which `max_age` obliges it to send) the sign-in may be hours old: not recent. Having asked for a new one
      // proves nothing: whoever sits at the browser can take that out of the provider's address, and then it answers silently.
      ...(typeof claims.auth_time === 'number'
        ? { authenticatedAt: new Date(claims.auth_time * 1000) }
        : strength === 'password'
          ? {}
          : { authenticatedAt: new Date(Date.now() - 31 * 60_000) }),
    });
    await d.db.query('UPDATE users SET last_login_at = now() WHERE id = $1', [user.id]);
    d.metrics.logins.inc({ method: 'oidc' });
    await d.audit.record({
      tenantId: idp.tenant_id,
      actor: { type: 'user', id: user.id, label: email },
      action: 'auth.login',
      result: 'success',
      target: { type: 'user', id: user.id, label: email },
      sourceIp: req.clientIp,
      requestId: req.id,
      details: {
        method: 'oidc',
        idp: idp.name,
        authStrength: strength,
        methods: evidence.methods,
        ...(vouched ? { mfaVouched: true } : {}),
        groups: mapped,
      },
    });
    await noteSignIn(d, req, reply, { tenantId: idp.tenant_id, userId: user.id, email });
    return { redirect: '/', token: s.token };
  } catch (e) {
    const msg = e instanceof AppError ? e.message : 'Unexpected error during sign-in.';
    await recordTest(false, { error: msg });
    if (!link) d.metrics.failedLogins.inc({ reason: 'oidc' });
    const kind = link ? 'user.idp_linked' : 'auth.login';
    await d.audit.record({
      tenantId: idp.tenant_id,
      actor: { type: 'system', label: 'oidc' },
      action: st.test ? 'idp.test_login' : kind,
      result: 'failure',
      reason: msg,
      target: { type: 'identity_provider', id: idp.id, label: idp.name },
      sourceIp: req.clientIp,
      requestId: req.id,
    });
    return st.test ? { redirect: `/admin/identity-providers/${idp.id}?test=failed` } : fail(msg);
  }
}
