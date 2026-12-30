import { describe, expect, it } from 'vitest';
import { safeNext } from './session';

describe('safeNext (open-redirect protection)', () => {
  it('keeps same-origin relative paths', () => {
    expect(safeNext('/portal?launch=wiki&next=%2Fx')).toBe('/portal?launch=wiki&next=%2Fx');
    expect(safeNext('/admin/apps#top')).toBe('/admin/apps#top');
  });
  it('rejects protocol-relative, backslash, control-character and absolute targets', () => {
    for (const bad of [
      '//evil.com',
      '/\t/evil.com',
      '/\n/evil.com',
      '/\r/evil.com',
      '/\\evil.com',
      '/\\/evil.com',
      'https://evil.com',
      'javascript:alert(1)',
      ' /x',
      null,
      undefined,
      '',
    ]) {
      expect(safeNext(bad as string), JSON.stringify(bad)).toBeNull();
    }
  });
});
