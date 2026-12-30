import { describe, expect, it } from 'vitest';
import { webAddress } from './popup';
import { CLAIM_TOKEN } from './mfaSetup';

describe('links from the server', () => {
  it('only web addresses are followed', () => {
    expect(webAddress('https://wiki.apps.example.com/__dnb/start?code=x')).toBe(
      'https://wiki.apps.example.com/__dnb/start?code=x',
    );
    expect(webAddress('/api/auth/oidc/start/idp_a')).toMatch(
      /^http:\/\/localhost(:\d+)?\/api\/auth\/oidc\/start\/idp_a$/,
    );
    for (const bad of ['javascript:alert(1)', 'data:text/html,<script>x</script>', 'vbscript:x'])
      expect(() => webAddress(bad), bad).toThrow(/not a web address/);
  });
  it('a device claim code must look like one', () => {
    expect(CLAIM_TOKEN.exec('#dnbcl_abcdefghijkl')?.[1]).toBe('dnbcl_abcdefghijkl');
    expect(CLAIM_TOKEN.exec('#<img src=x>')).toBeNull();
    expect(CLAIM_TOKEN.exec('#dnbcl_short')).toBeNull();
  });
});
