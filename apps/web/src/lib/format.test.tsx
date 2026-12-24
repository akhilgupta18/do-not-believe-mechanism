import { afterEach, describe, expect, it } from 'vitest';
import { localizeUtcTimes } from './format';

const tz = process.env.TZ;
afterEach(() => { if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz; });

describe('server times are shown in the viewer\'s time zone', () => {
  it('converts "YYYY-MM-DD HH:MM UTC" to local time, naming the zone', () => {
    process.env.TZ = 'Asia/Kolkata';
    const out = localizeUtcTimes('Payroll stays closed until 2026-12-10 15:00 UTC.');
    expect(out).not.toContain('UTC');
    expect(out).toMatch(/8:30|20:30/);                 // 15:00 UTC = 20:30 in India
    expect(out).toMatch(/GMT\+5:30|IST/);
    expect(out.startsWith('Payroll stays closed until ')).toBe(true);
  });
  it('leaves text without a UTC time alone', () => {
    expect(localizeUtcTimes('Your device is not registered.')).toBe('Your device is not registered.');
    expect(localizeUtcTimes('Weekdays 08:00–18:00 (Europe/Berlin)')).toBe('Weekdays 08:00–18:00 (Europe/Berlin)');
    expect(localizeUtcTimes('Not a date: 2026-13-45 10:00 UTC')).toBe('Not a date: 2026-13-45 10:00 UTC');   // left as written
  });
});
