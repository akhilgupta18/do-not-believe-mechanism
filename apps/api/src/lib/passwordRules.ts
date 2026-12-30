import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { AppError } from './errors.ts';

/**
 * What a password may not be. No rules about capitals or signs: they make passwords worse. Refused is what others try first.
 *
 * `common-passwords.txt.gz`: the 10,000 most common ones that are long enough for us, in small letters, from the lists of leaked
 * passwords that SecLists collects (github.com/danielmiessler/SecLists, MIT).
 */
let common: Set<string> | undefined;
export function isCommon(password: string): boolean {
  common ??= new Set(
    gunzipSync(readFileSync(new URL('./common-passwords.txt.gz', import.meta.url)))
      .toString()
      .split('\n'),
  );
  return common.has(password.toLowerCase());
}
/** Letters and digits only, as people write a name into a password: "Acme Corp." is acmecorp. */
const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

export function assertPasswordRules(
  who: { email: string; organization?: string },
  password: string,
  field = 'password',
): void {
  const no = (text: string, short: string) => {
    throw new AppError('VALIDATION_FAILED', text, { fields: [{ path: field, message: short }] });
  };
  const localPart = who.email.split('@')[0]!.toLowerCase();
  // "j@…" must not rule out every j
  if (localPart.length >= 3 && password.toLowerCase().includes(localPart))
    no('Your password must not contain your email name.', 'Must not contain your email name');
  if (new Set(password.toLowerCase()).size < 5)
    no('Use more different characters in your password.', 'Too few different characters');
  if (isCommon(password))
    no('Many people use this password, so it is among the first that are tried. Choose another one.', 'Too common');
  // The name of the company or of DNB with a year or a few signs is the next guess.
  const p = plain(password);
  for (const word of ['donotbelieve', plain(who.organization ?? '')])
    if (word.length >= 4 && p.includes(word) && p.length - word.length < 8)
      no('Your password is little more than a name everybody here knows. Choose another one.', 'Too easy to guess');
}
