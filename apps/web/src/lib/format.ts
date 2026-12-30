const toDate = (d: string | number | Date | null | undefined): Date | null => {
  if (d === null || d === undefined || d === '') return null;
  const x = d instanceof Date ? d : new Date(d);
  return Number.isNaN(x.getTime()) ? null : x;
};

/** "12s ago", "5m ago", "3h ago", "2d ago", or "in 4m" for future times. */
export function timeAgo(d: string | number | Date | null | undefined, now: number = Date.now()): string {
  const x = toDate(d);
  if (!x) return 'never';
  const diff = Math.round((now - x.getTime()) / 1000);
  const abs = Math.abs(diff);
  const fmt = (n: number, u: string) => (diff >= 0 ? `${n}${u} ago` : `in ${n}${u}`);
  if (abs < 5) return diff >= 0 ? 'just now' : 'in a moment';
  if (abs < 60) return fmt(abs, 's');
  if (abs < 3600) return fmt(Math.floor(abs / 60), 'm');
  if (abs < 86400) return fmt(Math.floor(abs / 3600), 'h');
  if (abs < 86400 * 30) return fmt(Math.floor(abs / 86400), 'd');
  return formatDate(x);
}

export function formatDate(d: string | number | Date | null | undefined): string {
  const x = toDate(d);
  return x ? x.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—';
}

export function formatDateTime(d: string | number | Date | null | undefined): string {
  const x = toDate(d);
  return x
    ? x.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
    : '—';
}

export function formatHour(d: string | number | Date): string {
  const x = toDate(d);
  return x ? x.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : '';
}

/**
 * Server messages name times in UTC ("… until 2026-12-10 15:00 UTC"): everything is stored and computed in UTC.
 * Shown to a person, they read in the viewer's own time zone (with its name, so nobody is misled).
 */
export function localizeUtcTimes(text: string): string {
  return text.replace(
    /\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})(?::\d{2})?(?:Z| UTC)\b/g,
    (whole, day: string, hm: string) => {
      const x = new Date(`${day}T${hm}:00Z`);
      return Number.isNaN(x.getTime())
        ? whole
        : x.toLocaleString(undefined, {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            timeZoneName: 'short',
          });
    },
  );
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export const pct = (n: number, total: number) => (total ? Math.round((n / total) * 100) : 0);

export function initials(name: string | null | undefined): string {
  const parts = (name ?? '').trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '?') + (parts[1]?.[0] ?? '')).toUpperCase();
}

/** Slugify a name into a URL alias candidate. */
export function slugify(s: string): string {
  return (
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      // eslint-disable-next-line sonarjs/super-linear-regex -- runs after non-alphanumerics are collapsed to a single "-": nothing to backtrack over
      .replace(/^-+|-+$/g, '')
      .slice(0, 42)
      // eslint-disable-next-line sonarjs/super-linear-regex -- runs after non-alphanumerics are collapsed to a single "-": nothing to backtrack over
      .replace(/-+$/, '')
  );
}

export function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

/** Only to catch slips while typing; the server decides. */
export function looksLikeEmail(s: string): boolean {
  const [name, domain, more] = s.split('@');
  const dot = domain?.lastIndexOf('.') ?? -1;
  return !!name && more === undefined && dot > 0 && dot < domain!.length - 1 && !/\s/.test(s);
}
