import { SAML, type CacheItem, type CacheProvider, type Profile } from '@node-saml/node-saml';
import { XMLParser } from 'fast-xml-parser';
import type { AuthStrength } from '@dnb/shared';
import type { Config } from '../config.ts';
import { systemDb, type Db } from '../db/index.ts';
import { AppError } from '../lib/errors.ts';

/**
 * SAML 2.0 service provider built on @node-saml/node-saml, configured strictly:
 *  - assertions MUST be signed by the configured IdP certificate (wrapping attacks are handled
 *    by the library's signed-reference checks); unsigned or foreign-signed responses are refused
 *  - audience = our SP entity ID; IdP issuer checked; NotBefore/NotOnOrAfter with 60 s skew
 *  - InResponseTo validated ALWAYS against AuthnRequest IDs we issued (no unsolicited/IdP-initiated
 *    responses), stored in Postgres (shared by replicas) and consumed once → no replay
 */

export interface SamlIdpRow {
  id: string; tenant_id: string; name: string; enabled: boolean; saml_sso_url: string | null; saml_idp_entity_id: string | null; saml_idp_cert: string | null;
  claim_mappings: Record<string, string>; group_mappings: { claim: string; groupId: string }[]; trust_email_for_linking: boolean;
}

const REQUEST_TTL_MS = 10 * 60_000;

/**
 * Postgres-backed request-ID cache for InResponseTo validation. It also carries server-side
 * metadata for each AuthnRequest (which IdP, admin test login or not), so nothing security-relevant
 * has to travel in the (≤80 byte, attacker-visible) RelayState.
 */
export class DbCacheProvider implements CacheProvider {
  /** Set before generating an AuthnRequest; stored with its ID. */
  pendingMeta: Record<string, unknown> = {};
  /** Filled when a response's InResponseTo is looked up during validation. */
  consumedMeta: Record<string, unknown> | null = null;
  /** True only if THIS validation removed the request id (wins the race against a concurrent replay). */
  consumed = false;
  private db: Db;
  constructor(db: Db) { this.db = systemDb(db); } // saml_requests: installation-wide (row-level security: system only)
  async saveAsync(key: string, value: string): Promise<CacheItem | null> {
    await this.db.query(`DELETE FROM saml_requests WHERE created_at < now() - interval '10 minutes' AND id NOT LIKE 'assertion:%'`);
    const r = await this.db.query(`INSERT INTO saml_requests (id, value) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING RETURNING id`, [key, JSON.stringify({ v: value, meta: this.pendingMeta })]);
    return r.length ? { value, createdAt: Date.now() } : null;
  }
  /** node-saml looks the request up more than once per validation; the atomic DELETE in removeAsync is the gate. */
  async getAsync(key: string): Promise<string | null> {
    const r = await this.db.one<{ value: string }>(`SELECT value FROM saml_requests WHERE id = $1 AND created_at > now() - interval '10 minutes'`, [key]);
    if (!r) return null;
    const parsed = JSON.parse(r.value) as { v: string; meta: Record<string, unknown> };
    this.consumedMeta = parsed.meta;
    return parsed.v;
  }
  /** Atomic consume (preferred by node-saml when present): only one concurrent validation gets the value. */
  async consumeAsync(key: string): Promise<string | null> {
    const r = await this.db.one<{ value: string }>(`DELETE FROM saml_requests WHERE id = $1 AND created_at > now() - interval '10 minutes' RETURNING value`, [key]);
    if (!r) return null;
    const parsed = JSON.parse(r.value) as { v: string; meta: Record<string, unknown> };
    this.consumedMeta = parsed.meta;
    this.consumed = true;
    return parsed.v;
  }
  /** Remembers assertion IDs so a replayed assertion is rejected (rejectReplayedAssertions), cluster-wide. */
  async saveIfAbsentAsync(key: string, value: string, _expiresAtMs: number): Promise<boolean> {
    await this.db.query(`DELETE FROM saml_requests WHERE id LIKE 'assertion:%' AND created_at < now() - interval '1 day'`);
    const r = await this.db.query(`INSERT INTO saml_requests (id, value) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING RETURNING id`, [`assertion:${key}`, JSON.stringify({ v: value, meta: {} })]);
    return r.length > 0;
  }
  async removeAsync(key: string | null): Promise<string | null> {
    if (!key) return null;
    const r = await this.db.one<{ value: string }>(`DELETE FROM saml_requests WHERE id = $1 RETURNING value`, [key]);
    if (r) this.consumed = true; // only ONE concurrent validation can delete the row → only one may sign in
    return r ? (JSON.parse(r.value) as { v: string }).v : null;
  }
}

export const spEntityId = (config: Pick<Config, 'publicUrl'>, idpId: string) => `${config.publicUrl.replace(/\/$/, '')}/api/auth/saml/${idpId}`;
export const acsUrl = (config: Pick<Config, 'publicUrl'>) => `${config.publicUrl.replace(/\/$/, '')}/api/auth/saml/acs`;

/** Split a PEM bundle / bare base64 into individual certificate bodies (rotation: several allowed). */
export function certList(raw: string): string[] {
  const pem = [...raw.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map((m) => m[1]!.replace(/\s+/g, ''));
  const list = pem.length ? pem : raw.split(/\n\s*\n|,/).map((x) => x.replace(/\s+/g, '')).filter(Boolean);
  for (const c of list) if (!/^[A-Za-z0-9+/=]{200,}$/.test(c)) throw new AppError('VALIDATION_FAILED', 'The IdP signing certificate is not a valid PEM/base64 X.509 certificate.', { fields: [{ path: 'samlCert', message: 'Invalid certificate' }] });
  return list;
}

export function samlFor(db: Db, config: Config, idp: SamlIdpRow, cache = new DbCacheProvider(db), opts: { /** ForceAuthn: sign in at the provider now. */ fresh?: boolean } = {}): SAML {
  if (!idp.saml_sso_url || !idp.saml_idp_cert) throw new AppError('VALIDATION_FAILED', 'This SAML identity provider is missing its SSO URL or signing certificate.');
  return new SAML({
    callbackUrl: acsUrl(config),
    entryPoint: idp.saml_sso_url,
    issuer: spEntityId(config, idp.id),
    audience: spEntityId(config, idp.id),
    idpIssuer: idp.saml_idp_entity_id ?? undefined,
    idpCert: certList(idp.saml_idp_cert),
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: false,
    signatureAlgorithm: 'sha256',
    identifierFormat: null,
    disableRequestedAuthnContext: true,
    validateInResponseTo: 'always' as never,
    rejectReplayedAssertions: true,
    requestIdExpirationPeriodMs: REQUEST_TTL_MS,
    acceptedClockSkewMs: 60_000,
    cacheProvider: cache,
    forceAuthn: !!opts.fresh,
  });
}

/** Read an attribute from a node-saml profile (attributes are exposed on the profile object). */
export function attr(profile: Profile, name: string | undefined): unknown {
  if (!name) return undefined;
  if (name === 'nameID') return profile.nameID;
  const p = profile as unknown as Record<string, unknown>;
  return p[name] ?? (p.attributes as Record<string, unknown> | undefined)?.[name];
}

// Long names match anywhere ("MultifactorUnregistered"); short codes only as a whole word, or "passphrase"
// would count as "phr" (phishing-resistant).
const MFA_MARKERS = { anywhere: ['multifactor', 'multipleauthn', 'timesynctoken', 'mobiletwofactor'], word: ['mfa', 'otp', 'totp', 'hotp'] };
const PHR_MARKERS = { anywhere: ['x509', 'smartcard', 'webauthn', 'passkey'], word: ['phr', 'phrh', 'hwk', 'fido', 'fido2'] };
const marks = (v: string, m: typeof MFA_MARKERS) => m.anywhere.some((x) => v.includes(x)) || v.split(/[^a-z0-9]+/).some((w) => m.word.includes(w));

/**
 * Only Assertion/AuthnStatement/AuthnContext/AuthnContextClassRef counts (parsed, not a regex over the
 * whole assertion, where attribute values such as a display name could contain look-alike text).
 */
export function authnClassRefs(xml: string): string[] {
  if (!xml) return [];
  try {
    const doc = new XMLParser({ removeNSPrefix: true, ignoreAttributes: true, processEntities: false, isArray: (name) => ['AuthnStatement', 'AuthnContextClassRef'].includes(name) }).parse(xml) as Record<string, unknown>;
    const assertion = (doc.Assertion ?? doc) as { AuthnStatement?: { AuthnContext?: { AuthnContextClassRef?: unknown[] } }[] };
    return (assertion.AuthnStatement ?? []).flatMap((st) => (st.AuthnContext?.AuthnContextClassRef ?? []).map((v) => String(v).trim())).filter(Boolean);
  } catch { return []; }
}

/** AuthnContextClassRef (last URI segment) and/or a configured "methods" attribute → authentication strength. */
export function samlAuthStrength(profile: Profile, mfaAttr?: string): AuthStrength {
  const xml = typeof profile.getAssertionXml === 'function' ? profile.getAssertionXml() : '';
  const classRefs = authnClassRefs(xml).map((v) => v.toLowerCase().split(/[:/#]/).filter(Boolean).at(-1) ?? '');
  const extra = attr(profile, mfaAttr);
  const values = [...classRefs, ...(Array.isArray(extra) ? extra : extra ? [extra] : []).map((v) => String(v).toLowerCase())];
  if (values.some((v) => marks(v, PHR_MARKERS))) return 'phishing_resistant';
  if (values.some((v) => marks(v, MFA_MARKERS))) return 'mfa';
  return 'password';
}

const XML_ENTITIES: Record<string, string> = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' };
/** `&amp;`, `&lt;`… as the characters they stand for (in one pass, so `&amp;lt;` stays `&lt;`); anything else unchanged. */
export const xmlText = (s: string) => s.replace(/&(lt|gt|quot|apos|amp);/g, (_m, e: string) => XML_ENTITIES[e]!);

/** When the person signed in at the provider (AuthnStatement/@AuthnInstant), if the assertion says. */
export function authnInstant(xml: string): Date | undefined {
  if (!xml) return undefined;
  try {
    const doc = new XMLParser({ removeNSPrefix: true, ignoreAttributes: false, attributeNamePrefix: '@', processEntities: false, isArray: (name) => name === 'AuthnStatement' }).parse(xml) as Record<string, unknown>;
    const assertion = (doc.Assertion ?? doc) as { AuthnStatement?: { '@AuthnInstant'?: string }[] };
    const t = Date.parse(String(assertion.AuthnStatement?.[0]?.['@AuthnInstant'] ?? ''));
    return Number.isNaN(t) ? undefined : new Date(t);
  } catch { return undefined; }
}

/** Extract SSO URL, entity ID and signing certificate(s) from IdP metadata XML. */
export function parseIdpMetadata(xml: string): { entityId: string; ssoUrl: string; certs: string[] } {
  const parser = new XMLParser({ ignoreAttributes: false, removeNSPrefix: true, attributeNamePrefix: '@', isArray: (n) => ['EntityDescriptor', 'IDPSSODescriptor', 'SingleSignOnService', 'KeyDescriptor', 'KeyInfo', 'X509Data', 'X509Certificate'].includes(n), processEntities: false });
  let doc: any;
  try { doc = parser.parse(xml); } catch { throw new AppError('VALIDATION_FAILED', 'That metadata is not valid XML.'); }
  const ed = doc.EntityDescriptor?.[0] ?? doc.EntitiesDescriptor?.EntityDescriptor?.[0];
  const idp = ed?.IDPSSODescriptor?.[0];
  if (!ed || !idp) throw new AppError('VALIDATION_FAILED', 'No IdP SSO descriptor found in the metadata.');
  const sso = (idp.SingleSignOnService ?? []) as { '@Binding': string; '@Location': string }[];
  // DNB sends the sign-in request as a link (HTTP-Redirect). A provider offering only HTTP-POST would answer
  // "method not allowed" at the test login, so it is refused here with the reason.
  const redirect = sso.find((s) => s['@Binding']?.endsWith('HTTP-Redirect'));
  if (!redirect && sso.some((s) => s['@Binding']?.endsWith('HTTP-POST'))) {
    throw new AppError('VALIDATION_FAILED', 'The provider offers sign-in only with HTTP-POST. Turn on the HTTP-Redirect binding for this application at the provider, then import the metadata again.');
  }
  // Certificates being replaced are often listed in separate X509Data (or KeyInfo) blocks: every one counts.
  const keys = (idp.KeyDescriptor ?? []) as { '@use'?: string; KeyInfo?: { X509Data?: { X509Certificate?: (string | { '#text': string })[] }[] }[] }[];
  const certs = keys.filter((k) => !k['@use'] || k['@use'] === 'signing')
    .flatMap((k) => (k.KeyInfo ?? []).flatMap((ki) => (ki.X509Data ?? []).flatMap((x) => x.X509Certificate ?? []))).map((c) => (typeof c === 'string' ? c : c['#text']).replace(/\s+/g, ''));
  if (!redirect?.['@Location'] || !certs.length || !ed['@entityID']) throw new AppError('VALIDATION_FAILED', 'The metadata must contain the entity ID, an SSO URL and a signing certificate.');
  // The parser leaves entities alone (no entity expansion attacks): decode the five standard ones XML needs in addresses.
  return { entityId: xmlText(ed['@entityID']), ssoUrl: xmlText(redirect['@Location']), certs };
}
