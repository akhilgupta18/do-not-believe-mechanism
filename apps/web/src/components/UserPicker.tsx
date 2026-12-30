import { useEffect, useState } from 'react';
import { useApiQuery, useDebounced } from '../lib/hooks';
import type { UserRow } from '../lib/types';
import { MultiSelect } from './MultiSelect';
import { Input, Select } from './ui';

type Person = Pick<UserRow, 'id' | 'display_name' | 'email'> & { guest?: boolean };
/** People loaded at once. Larger organizations search on the server instead of scrolling. */
const PAGE = 100;

/**
 * People to choose from, searched on the server, so nobody is out of reach in a large organization.
 * People already chosen are looked up by id: they keep their name even when they are not among the matches.
 */
export function useUserPicker(enabled: boolean, selected: string[], status?: UserRow['status']) {
  const [q, setQ] = useState('');
  const dq = useDebounced(q.trim(), 250);
  const page = useApiQuery<{ items: Person[]; total?: number }>(enabled ? '/api/users' : null, {
    q: dq || undefined,
    status,
    limit: PAGE,
  });
  const [known, setKnown] = useState<ReadonlyMap<string, Person>>(new Map());
  const missing = page.data
    ? selected.filter((id) => !known.has(id) && !page.data!.items.some((u) => u.id === id))
    : [];
  const named = useApiQuery<{ items: Person[] }>(enabled && missing.length ? '/api/users' : null, {
    ids: missing.join(','),
    limit: 200,
  });
  useEffect(() => {
    const found = [...(page.data?.items ?? []), ...(named.data?.items ?? [])];
    if (found.length)
      setKnown((k) => (found.every((u) => k.has(u.id)) ? k : new Map([...k, ...found.map((u) => [u.id, u] as const)])));
  }, [page.data, named.data]);
  /** Who an id is. "Unknown" only when the server answered without that person: never while asking, or after an error. */
  const nameOf = (id: string): Person =>
    known.get(id) ?? {
      id,
      email: id,
      display_name: named.error
        ? 'Name could not be loaded'
        : named.loading || !named.data
          ? 'Loading…'
          : 'Unknown or deleted user',
    };
  const matches = page.data?.items ?? [];
  const total = page.data?.total ?? matches.length;
  return {
    q,
    setQ,
    known,
    nameOf,
    matches,
    total,
    error: page.error ?? named.error,
    reload: () => Promise.all([page.reload(), named.reload()]),
    ready: !!page.data,
    searching: page.loading || dq !== q.trim(),
    /** More people than one page: offer the search box. It stays while a search is typed. */
    large: !!q || total > matches.length,
  };
}
export type UserPicker = ReturnType<typeof useUserPicker>;

const more = (p: UserPicker) =>
  p.total > p.matches.length
    ? `Showing ${p.matches.length} of ${p.total} people. Type a name or email to find others.`
    : null;

/** Choose one person. Field passes id, aria-describedby, invalid and required through to the list. */
export function UserSelect({
  value,
  onChange,
  placeholder,
  status,
  meId,
  guests = false,
  ...field
}: {
  value: string;
  onChange: (id: string) => void;
  placeholder?: string;
  status?: UserRow['status'];
  meId?: string;
  /** Also guests: only where the choice is about somebody, not where they have to answer for something. */
  guests?: boolean;
  id?: string;
  'aria-describedby'?: string;
  invalid?: boolean;
  required?: boolean;
}) {
  const p = useUserPicker(true, value ? [value] : [], status);
  const label = (u: Person) =>
    `${u.display_name}${u.id === meId ? ' (you)' : ''}${u.guest ? ' (guest)' : ''} — ${u.email}`;
  // One person who answers for something (an app, an agent, a guest): never a guest.
  const options = p.matches.filter((u) => guests || !u.guest).map((u) => ({ value: u.id, label: label(u) }));
  if (value && !p.matches.some((u) => u.id === value)) options.unshift({ value, label: label(p.nameOf(value)) });
  return (
    <div className="space-y-1.5">
      {p.large && (
        <Input
          type="search"
          value={p.q}
          onChange={(e) => p.setQ(e.target.value)}
          placeholder="Search by name or email"
          aria-label="Search people"
          onKeyDown={(e) => {
            if (e.key === 'Enter') e.preventDefault();
          }}
        />
      )}
      <Select
        {...field}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        options={options}
      />
      {p.error ? (
        <p role="alert" className="text-xs text-rose-600">
          People could not be loaded.{' '}
          <button type="button" className="link" onClick={() => void p.reload()}>
            Try again
          </button>
        </p>
      ) : (
        p.large && (
          <p className="text-xs text-slate-500" role="status">
            {p.searching ? 'Searching…' : p.matches.length === 0 ? 'Nobody matches.' : more(p)}
          </p>
        )
      )}
    </div>
  );
}

/** Choose several people, with a picker from useUserPicker (the page may need the names too). */
export function UserMultiSelect({
  picker: p,
  value,
  onChange,
  label,
  maxHeight,
  exclude,
  emptyText,
}: {
  picker: UserPicker;
  value: string[];
  onChange: (ids: string[]) => void;
  label: string;
  maxHeight?: string;
  exclude?: ReadonlySet<string>;
  emptyText?: string;
}) {
  const on = new Set(p.matches.map((u) => u.id));
  // Chosen people first when they are not among the matches: they can always be seen and unticked.
  const chosen = value.filter((id) => !on.has(id)).map(p.nameOf);
  const options = [...chosen, ...p.matches]
    .filter((u) => !exclude?.has(u.id))
    .map((u) => ({ value: u.id, label: u.display_name, hint: u.email }));
  return (
    <div className="space-y-1.5">
      <MultiSelect
        label={label}
        maxHeight={maxHeight}
        value={value}
        onChange={onChange}
        options={options}
        search={p.large ? { q: p.q, setQ: p.setQ, busy: p.searching } : undefined}
        emptyText={p.total > p.matches.length ? 'Type a name or email to find people.' : emptyText}
      />
      {p.error ? (
        <p role="alert" className="text-xs text-rose-600">
          People could not be loaded.{' '}
          <button type="button" className="link" onClick={() => void p.reload()}>
            Try again
          </button>
        </p>
      ) : (
        more(p) && (
          <p className="text-xs text-slate-500" role="status">
            {more(p)}
          </p>
        )
      )}
    </div>
  );
}
