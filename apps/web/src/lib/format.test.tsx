import { afterEach, describe, expect, it } from 'vitest';
import { localizeUtcTimes, looksLikeEmail } from './format';

const tz = process.env.TZ;
afterEach(() => {
  if (tz === undefined) delete process.env.TZ;
  else process.env.TZ = tz;
});

describe("server times are shown in the viewer's time zone", () => {
  it('converts "YYYY-MM-DD HH:MM UTC" to local time, naming the zone', () => {
    process.env.TZ = 'Asia/Kolkata';
    const out = localizeUtcTimes('Payroll stays closed until 2026-12-10 15:00 UTC.');
    expect(out).not.toContain('UTC');
    expect(out).toMatch(/8:30|20:30/); // 15:00 UTC = 20:30 in India
    expect(out).toMatch(/GMT\+5:30|IST/);
    expect(out.startsWith('Payroll stays closed until ')).toBe(true);
  });
  it('leaves text without a UTC time alone', () => {
    expect(localizeUtcTimes('Your device is not registered.')).toBe('Your device is not registered.');
    expect(localizeUtcTimes('Weekdays 08:00–18:00 (Europe/Berlin)')).toBe('Weekdays 08:00–18:00 (Europe/Berlin)');
    expect(localizeUtcTimes('Not a date: 2026-13-45 10:00 UTC')).toBe('Not a date: 2026-13-45 10:00 UTC'); // left as written
  });
});

it('an email address is checked for slips, however long the text is', () => {
  for (const s of ['a@b.co', 'first.last@sub.example.com']) expect(looksLikeEmail(s), s).toBe(true);
  for (const s of ['', 'a', 'a@b', '@b.co', 'a@.co', 'a@b.', 'a@b@c.co', 'a b@c.co', `${'x'.repeat(200_000)}@`])
    expect(looksLikeEmail(s), s.slice(0, 20)).toBe(false);
});
