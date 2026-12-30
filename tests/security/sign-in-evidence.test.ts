/** What a provider's words prove: one factor never counts as two, and phishing-resistant means two factors as well. */
import { expect, it } from 'vitest';
import { signInEvidence, strengthOf } from '../../apps/api/src/services/signInEvidence.ts';
import { samlEvidence } from '../../apps/api/src/services/saml.ts';

const strength = (said: unknown) => strengthOf(signInEvidence(said));

it('one factor alone is no MFA, whichever it is', () => {
  for (const one of [
    'pwd',
    'otp',
    'sms',
    'tel',
    'swk',
    'hwk',
    'mca',
    'fido',
    'phr',
    'phrh',
    'pop',
    'sc',
    'fpt',
    'x509',
  ])
    expect(strength([one]), one).toBe('password');
  // Two names of the same kind are still one kind.
  for (const same of [
    ['otp', 'sms'],
    ['pwd', 'pin'],
    ['hwk', 'swk'],
    ['hwk', 'otp'],
    ['face', 'fpt'],
  ])
    expect(strength(same), same.join()).toBe('password');
});

it('MFA: the provider says so, or names two kinds of factor', () => {
  for (const two of [
    ['mfa'],
    ['pwd', 'mfa'],
    ['pwd', 'otp'],
    ['pwd', 'sms'],
    ['pwd', 'swk'],
    ['swk', 'fpt'],
    ['pin', 'hwk'],
    ['pwd', 'hwk', 'mfa'],
  ])
    expect(strength(two), two.join()).toBe('mfa');
});

it('phishing-resistant: two factors, and a method that proves it', () => {
  for (const all of [
    ['fido', 'mfa'],
    ['pwd', 'fido'],
    ['phr', 'mfa'],
    ['phrh', 'pin'],
    ['x509', 'mfa'],
    ['sc', 'pin'],
  ])
    expect(strength(all), all.join()).toBe('phishing_resistant');
});

it('words that say nothing about factors, and no words at all', () => {
  for (const none of [
    undefined,
    null,
    [],
    '',
    ['user'],
    ['pwd', 'user'],
    ['pwd', 'mca'],
    ['pwd', 'kba'],
    ['pwd', 'geo'],
    ['wiaormfa'],
    [{ mfa: true }],
    true,
  ])
    expect(strength(none), JSON.stringify(none)).toBe('password');
});

it('SAML: the class and the methods count together, by the same rules', () => {
  const saml = (cls: string, methods?: string | string[]) =>
    strengthOf(
      samlEvidence(
        {
          methods,
          getAssertionXml: () =>
            `<Assertion><AuthnStatement><AuthnContext><AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:${cls}</AuthnContextClassRef></AuthnContext></AuthnStatement></Assertion>`,
        } as never,
        'methods',
      ),
    );
  for (const one of ['PasswordProtectedTransport', 'Password', 'TimeSyncToken', 'X509', 'Smartcard', 'unspecified'])
    expect(saml(one), one).toBe('password');
  expect(saml('MobileTwoFactorContract')).toBe('mfa');
  expect(saml('SmartcardPKI')).toBe('phishing_resistant'); // a card and its PIN
  expect(saml('PasswordProtectedTransport', 'otp')).toBe('mfa');
  expect(saml('PasswordProtectedTransport', ['http://schemas.microsoft.com/claims/multipleauthn'])).toBe('mfa');
});

it('keeps what was said, for the audit log, within bounds', () => {
  expect(signInEvidence([' PWD ', 'Otp', 7]).methods).toEqual(['pwd', 'otp', '7']);
  expect(signInEvidence(Array(50).fill('x'.repeat(500))).methods).toHaveLength(20);
  expect(signInEvidence('x'.repeat(500)).methods[0]).toHaveLength(100);
});
