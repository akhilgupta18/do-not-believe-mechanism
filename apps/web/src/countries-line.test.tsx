import { afterEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { renderWithProviders } from './test/utils';
import { CountriesLine } from './pages/admin/Settings';

afterEach(() => vi.unstubAllGlobals());
const base = {
  source: 'file' as const,
  name: 'DBIP-Country-Lite',
  builtAt: '2026-12-01T00:00:00Z',
  old: false,
  error: null,
};
it.each([
  [{ ...base, source: null, name: null, builtAt: null }, /not known, so rules about countries/, null],
  [{ ...base, source: 'proxy' as const }, /from your proxy/, null],
  [base, /made on/, null],
  [{ ...base, old: true }, /No newer one came/, 'The file with the countries is not up to date'],
  [{ ...base, error: 'HTTP 503' }, /could not be read: HTTP 503/, 'The file with the countries is not up to date'],
  [{ ...base, name: null, builtAt: null, error: 'HTTP 404' }, /HTTP 404/, 'Countries of visitors are not known yet'],
])('says where countries come from: %#', (c, text, title) => {
  renderWithProviders(<CountriesLine c={c} />);
  expect(screen.getByText(text)).toBeInTheDocument();
  if (title) expect(screen.getByText(title)).toBeInTheDocument();
  else expect(screen.queryByText(/not up to date|not known yet/)).toBeNull();
  if (c.source === 'file' && c.name)
    expect(screen.getByRole('link', { name: /DB-IP/ })).toHaveAttribute('href', 'https://db-ip.com');
});
