/** What a provider's answer proves about a sign-in (OpenID Connect `amr`, SAML authentication context). */
import type { AuthStrength } from '@dnb/shared';

export interface SignInEvidence {
  /** Two different kinds of factor were used: the provider says so, or names both. */
  multiFactor: boolean;
  /** One of the methods works only at the right address, so a false sign-in page gets nothing. */
  phishingResistant: boolean;
  /** What the provider said, for the audit log and the test sign-in. */
  methods: string[];
}

// Long names match anywhere ("MultifactorUnregistered"); short codes only as a whole word, or "passphrase" would count as "phr".
type Names = { anywhere: string[]; word: string[] };
const named = (v: string, n: Names) =>
  n.anywhere.some((x) => v.includes(x)) || v.split(/[^a-z0-9]+/).some((w) => n.word.includes(w));

/** Statements that two factors were used. SmartcardPKI is a card with a PIN; `mca` (two channels) says nothing about factors. */
const MULTI: Names = {
  anywhere: ['multifactor', 'multipleauthn', 'twofactor', 'smartcardpki'],
  word: ['mfa', 'ngcmfa'],
};
/** One factor each, by kind (RFC 8176 and the SAML classes). `kba` (questions) is no factor, nor are `user`, `geo`, `rba`, `wia`. */
const KINDS: Names[] = [
  { anywhere: ['passwordprotectedtransport'], word: ['pwd', 'password', 'pin'] },
  {
    anywhere: ['timesynctoken', 'smartcard', 'webauthn', 'passkey', 'x509'],
    word: ['otp', 'totp', 'hotp', 'sms', 'tel', 'swk', 'hwk', 'pop', 'sc', 'fido', 'fido2', 'phr', 'phrh'],
  },
  { anywhere: [], word: ['face', 'fpt', 'iris', 'retina', 'vbm'] },
];
/** Not `hwk`: it says where a key is kept. Providers also send it for codes and confirmations, which can be phished. */
const PHISHING_RESISTANT: Names = {
  anywhere: ['webauthn', 'passkey', 'smartcard', 'x509'],
  word: ['fido', 'fido2', 'phr', 'phrh', 'sc'],
};

export function signInEvidence(said: unknown): SignInEvidence {
  const methods = (Array.isArray(said) ? said : [said])
    .filter((v) => typeof v === 'string' || typeof v === 'number')
    .map((v) => String(v).trim().toLowerCase())
    .filter(Boolean);
  const some = (n: Names) => methods.some((v) => named(v, n));
  return {
    multiFactor: some(MULTI) || KINDS.filter(some).length >= 2,
    phishingResistant: some(PHISHING_RESISTANT),
    methods: methods.slice(0, 20).map((m) => m.slice(0, 100)),
  };
}

/** `phishing_resistant` means both: two factors, one of them phishing-resistant. A key alone is one factor, as a password is. */
export function strengthOf(e: Pick<SignInEvidence, 'multiFactor' | 'phishingResistant'>): AuthStrength {
  if (!e.multiFactor) return 'password';
  return e.phishingResistant ? 'phishing_resistant' : 'mfa';
}
