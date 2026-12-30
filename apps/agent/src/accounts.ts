import type { Probe } from './collectors.ts';

/** People with an account on a Linux computer, and where their files are. */
export interface Person {
  name: string;
  uid: number;
  gid: number;
  home: string;
}
export const parsePeople = (t: string): Person[] =>
  t
    .split('\n')
    .map((l) => l.split(':'))
    .filter((f) => f.length >= 7)
    .map((f) => ({ name: f[0]!, uid: Number(f[2]), gid: Number(f[3]), home: f[5]! }));
export const people = (p: Probe): Person[] => parsePeople(p.read('/etc/passwd') ?? '');

const NOBODY = 65_534;
const MAX_LOOKUPS = 200;
const RETRY_MS = 3_600_000;
/** Accounts from a directory, by number. Unknown numbers (users inside containers) are asked for again after an hour. */
const looked = new WeakMap<Probe, Map<number, { home: string | null; at: number }>>();

/**
 * Every home folder: of the accounts in /etc/passwd, and of people who are only in a directory (LDAP, SSSD, Active
 * Directory). A directory can't always be listed, so those are found by what they left here: folders below /home (also
 * /home/COMPANY/alice) and running programs. Asynchronous throughout: a home can be on a network drive that is down.
 * Longest first, so that "~" replaces the whole of a nested home.
 */
export async function homes(p: Probe): Promise<string[]> {
  const local = people(p);
  const names = async (d: string) =>
    p.names ? (await p.names(d)).filter((n) => !n.raw).map((n) => n.name) : p.list(d);
  const out = new Set(local.filter((u) => u.uid === 0 || (u.uid >= 1000 && u.uid < 60_000)).map((u) => u.home));
  const uids = new Set<number>();
  const seen = (uid: number | null | undefined) => {
    if (uid && uid >= 1000 && uid !== NOBODY && !local.some((u) => u.uid === uid)) uids.add(uid);
  };
  for (const n of await names('/home')) {
    out.add(`/home/${n}`);
    const uid = await p.owner?.(`/home/${n}`);
    seen(uid);
    // A folder that belongs to root holds the homes of a company or domain.
    if (uid === 0)
      for (const m of (await names(`/home/${n}`)).slice(0, 2000)) {
        const u = await p.owner?.(`/home/${n}/${m}`);
        if (u) {
          out.add(`/home/${n}/${m}`);
          seen(u);
        }
      }
  }
  for (const d of p.list('/proc'))
    if (/^\d+$/.test(d)) seen(Number(/^Uid:\s+(\d+)/m.exec(p.read(`/proc/${d}/status`) ?? '')?.[1]));
  const known = looked.get(p) ?? new Map<number, { home: string | null; at: number }>();
  looked.set(p, known);
  for (const uid of [...uids].slice(0, MAX_LOOKUPS)) {
    let k = known.get(uid);
    if (!k || (!k.home && Date.now() - k.at > RETRY_MS)) {
      const r = await p.run('getent', ['passwd', String(uid)]);
      k = { home: (r.ok && parsePeople(r.out)[0]?.home) || null, at: Date.now() };
      known.set(uid, k);
    }
    if (k.home) out.add(k.home);
  }
  return [...out]
    .filter((h) => h.startsWith('/') && h !== '/')
    .sort((a, b) => b.length - a.length || a.localeCompare(b));
}

/** "~" for someone's own folder: whose it is, is not needed. */
export const short = (path: string, all: string[]) => {
  const h = all.find((x) => path.startsWith(`${x}/`));
  return h ? `~${path.slice(h.length)}` : path;
};
