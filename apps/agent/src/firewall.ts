import type { Probe } from './collectors.ts';

/**
 * Linux: does the firewall keep others out? Not whether one is installed or says "running", but what the rules in the kernel do with
 * a new TCP connection from outside, from an address and to a port that no rule names. They are followed as the kernel does: in order,
 * through the chains they jump to, down to the chain's policy; for IPv4 and for IPv6, each on every network card to the outside.
 *
 * Only what is understood counts as protection. Where a rule that could let the connection in isn't, the answer is "unknown", and so "no".
 */
type Verdict = 'accept' | 'deny' | 'unknown';
interface Packet {
  card: string;
  v6: boolean;
}
type Test = (p: Packet) => boolean;
interface Rule {
  /** Is it about our connection? */ matches: Test;
  act: Verdict | 'return' | 'jump' | 'goto';
  to?: string;
}
interface Chain {
  /** What becomes of whatever no rule decides; only where the kernel hands incoming traffic to the chain. */ policy?: Verdict;
  rules: Rule[];
}
/** The rules one program shows: chains that call each other by name. */
interface Table {
  v4: boolean;
  v6: boolean;
  chains: Map<string, Chain>;
}

const cardIs = (pattern: string, card: string) =>
  /[*+]$/.test(pattern) ? card.startsWith(pattern.slice(0, -1)) : card === pattern;
const words = (set: string) =>
  set
    .replaceAll(/[{}"]/g, ' ')
    .split(/[\s,]+/)
    .filter(Boolean);

// ---- nftables ---------------------------------------------------------------------------------------
/** Decides nothing about our connection: counting, writing to the log, a remark. */
const NEUTRAL =
  /^(?:counter(?: packets \d+ bytes \d+)?|log(?: (?:prefix "[^"]*"|(?:level|flags|group|snaplen|queue-threshold) [\w,]+))*|comment "[^"]*")\s*/;
const VALUE = String.raw`(\{[^}]*\}|"[^"]*"|\S+)`;
/** One condition, and whether it holds for our connection. m[1]: "!= ", m[2]: with what it is compared. */
const CONDITIONS: [RegExp, (value: string, p: Packet) => boolean][] = [
  [new RegExp(`^(?:meta )?iif(?:name)? (!= )?${VALUE}\\s*`), (v, p) => words(v).some((x) => cardIs(x, p.card))],
  [new RegExp(`^ct state (!= )?${VALUE}\\s*`), (v) => words(v).includes('new')],
  [new RegExp(`^meta l4proto (!= )?${VALUE}\\s*`), (v) => words(v).some((x) => x === 'tcp' || x === '6')],
  [new RegExp(`^ip protocol (!= )?${VALUE}\\s*`), (v, p) => !p.v6 && words(v).some((x) => x === 'tcp' || x === '6')],
  [new RegExp(`^ip6 nexthdr (!= )?${VALUE}\\s*`), (v, p) => p.v6 && words(v).some((x) => x === 'tcp' || x === '6')],
  [
    new RegExp(`^meta (?:nfproto|protocol) (!= )?${VALUE}\\s*`),
    (v, p) => words(v).some((x) => (p.v6 ? /^(ipv6|ip6)$/ : /^(ipv4|ip)$/).test(x)),
  ],
  [new RegExp(`^fib daddr type (!= )?${VALUE}\\s*`), (v) => words(v).includes('local')], // to this computer itself (ufw asks)
  // An address or a port: ours is one that nobody names, unless all of them are meant.
  [new RegExp(`^ip [sd]addr (!= )?${VALUE}\\s*`), (v, p) => !p.v6 && words(v).includes('0.0.0.0/0')],
  [new RegExp(`^ip6 [sd]addr (!= )?${VALUE}\\s*`), (v, p) => p.v6 && words(v).includes('::/0')],
  [new RegExp(`^(?:tcp|th) [sd]port (!= )?${VALUE}\\s*`), (v) => words(v).some((x) => /^[01]-65535$/.test(x))],
  // Something that our connection doesn't have.
  [
    new RegExp(
      `^(?:ct (?:status|mark|helper|direction)|(?:meta )?mark|ether [sd]addr|meta (?:pkttype|iifgroup|skuid|cgroup)) (!= )?${VALUE}\\s*`,
    ),
    () => false,
  ],
];
/** About other traffic than the first packet of a TCP connection, whatever is compared; or only about a few of them. */
const NOT_OURS = new RegExp(
  `^(?:(?:udp|udplite|sctp|dccp|icmp|icmpv6|igmp|esp|ah) \\w+ (?:!= )?(?:\\{[^}]*\\}|\\S+)|(?:limit rate|ct count) (?:over |until )?\\S+(?: burst \\d+ \\w+)?)\\s*`,
);
const VERDICTS: Record<string, Rule['act']> = {
  accept: 'accept',
  drop: 'deny',
  reject: 'deny',
  return: 'return',
  continue: 'return',
};
/** The conditions before the verdict. Where one isn't understood, those before it can still say that the rule isn't about us. */
function nftTests(text: string): { matches: Test; understood: boolean } {
  const tests: Test[] = [];
  let rest = text;
  while (rest) {
    const neutral = NEUTRAL.exec(rest);
    if (neutral) {
      rest = rest.slice(neutral[0].length);
      continue;
    }
    const others = NOT_OURS.exec(rest);
    if (others) {
      tests.push(() => false);
      rest = rest.slice(others[0].length);
      continue;
    }
    const known = CONDITIONS.map(([re, holds]) => ({ m: re.exec(rest), holds })).find((x) => x.m);
    if (!known) return { matches: (p) => tests.every((t) => t(p)), understood: false };
    const [all, not, value] = known.m!;
    if (value === '.') return { matches: () => true, understood: false }; // several things compared at once
    // "ip saddr != …" says nothing about IPv6, and the other way round.
    const kind = /^ip(6?) /.exec(all)?.[1];
    tests.push((p) => (kind === undefined || p.v6 === (kind === '6')) && known.holds(value!, p) !== !!not);
    rest = rest.slice(all.length);
  }
  return { matches: (p) => tests.every((t) => t(p)), understood: true };
}
/** Where the verdict of a rule begins, in its words. */
function verdictAt(w: string[]): number {
  if (Object.hasOwn(VERDICTS, w.at(-1) ?? '')) return w.length - 1;
  if (/^(jump|goto)$/.test(w.at(-2) ?? '')) return w.length - 2;
  const reject = w.lastIndexOf('reject');
  return reject >= 0 && w[reject + 1] === 'with' ? reject : w.indexOf('queue');
}
function nftRules(line: string): Rule[] {
  // key vmap { a : accept, b : jump x }: several rules in one.
  const [key, map] = line.split(' vmap {');
  if (map !== undefined)
    return map
      .slice(0, map.indexOf('}'))
      .split(',')
      .flatMap((pair) => {
        const cut = pair.lastIndexOf(' : ');
        return cut < 0
          ? [{ matches: () => true, act: 'unknown' as const }] // a list with a name of its own, or a key of several parts
          : nftRules(`${key} ${pair.slice(0, cut).trim()} ${pair.slice(cut + 3).trim()}`);
      });
  if (line.includes(' vmap ')) return [{ matches: () => true, act: 'unknown' }]; // vmap @name: what is in it isn't shown here
  const w = line.replace(/ comment "[^"]*"$/, '').split(' ');
  const at = verdictAt(w);
  if (at < 0) return []; // it counts, marks, or fills a list
  const [verdict, to] = [w[at]!, w[at + 1]];
  const act = Object.hasOwn(VERDICTS, verdict)
    ? VERDICTS[verdict]!
    : verdict === 'queue'
      ? 'unknown'
      : (verdict as 'jump' | 'goto');
  const { matches, understood } = nftTests(w.slice(0, at).join(' '));
  if (understood) return [{ matches, act, to }];
  return act === 'deny' ? [] : [{ matches, act: 'unknown' }]; // it might let us in; that it might refuse us is no protection
}
function nftTables(out: string): Table[] {
  const tables: Table[] = [];
  let chain: Chain | undefined;
  for (const line of out.split('\n').map((l) => l.trim())) {
    const table = /^table (\w+) /.exec(line);
    const name = /^chain (\S+) \{$/.exec(line)?.[1];
    if (table)
      tables.push({ v4: /^(inet|ip)$/.test(table[1]!), v6: /^(inet|ip6)$/.test(table[1]!), chains: new Map() });
    else if (name) tables.at(-1)?.chains.set(name, (chain = { rules: [] }));
    else if (line === '}') chain = undefined;
    else if (chain && /^type /.test(line)) {
      if (/^type filter hook input /.test(line)) chain.policy = /policy drop/.test(line) ? 'deny' : 'accept';
    } else if (chain && line) chain.rules.push(...nftRules(line));
  }
  return tables;
}

// ---- iptables, ip6tables ------------------------------------------------------------------------------
/** They do something, and the packet goes on. */
const PASSING =
  /^(LOG|NFLOG|ULOG|AUDIT|MARK|CONNMARK|TCPMSS|SECMARK|CONNSECMARK|TRACE|SET|CLASSIFY|DSCP|TOS|TTL|HL|CHECKSUM)$/;
/** Modules whose conditions name something particular: an address, a port, a rate, a mark. */
const NARROW =
  /^(udp|multiport|icmp|icmp6|ipv6-icmp|set|limit|hashlimit|connlimit|mac|mark|connmark|recent|physdev|pkttype|iprange|owner|policy|length|string|time|helper|esp|ah|sctp|dccp|dscp|geoip|hl|ttl|eui64|rt|frag|hbh|dst|ipv6header)$/;
/** The words of a rule; what stands in quotes (a remark, a log prefix) is one word, whatever is in it. */
function inWords(text: string): string[] {
  const out: string[] = [];
  let word = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\\') word += c + (text[++i] ?? '');
    else if (c === ' ' && !quoted) {
      if (word) out.push(word);
      word = '';
    } else {
      if (c === '"') quoted = !quoted;
      word += c;
    }
  }
  return word ? [...out, word] : out;
}
function iptablesRule(text: string): Rule | undefined {
  const parts = inWords(text);
  const tests: Test[] = [];
  let act: Rule['act'] | undefined;
  let to: string | undefined;
  let strange = false;
  for (let i = 0; i < parts.length; i++) {
    const not = parts[i] === '!';
    if (not) i++;
    const [what, value = ''] = [parts[i]!, parts[i + 1]];
    if (what === '-j' || what === '-g') {
      if (PASSING.test(value)) return undefined;
      const known: Record<string, Rule['act']> = { ACCEPT: 'accept', DROP: 'deny', REJECT: 'deny', RETURN: 'return' };
      act = known[value] ?? (what === '-g' ? 'goto' : 'jump');
      to = value;
      break; // what follows says how it is refused
    }
    if (what === '-i') tests.push((p) => cardIs(value, p.card) !== not);
    else if (what === '-p') tests.push(() => (value === 'tcp') !== not);
    else if (what === '--state' || what === '--ctstate') tests.push(() => value.split(',').includes('NEW') !== not);
    else if (what === '--dst-type') tests.push(() => (value === 'LOCAL') !== not);
    else if (/^(-s|-d|--[sd]ports?)$/.test(what))
      tests.push(() => /^(0\.0\.0\.0\/0|::\/0|[01]:65535)$/.test(value) !== not);
    else if (what === '-m') {
      // Several ports are judged below, by the ports.
      if (NARROW.test(value) && value !== 'multiport') tests.push(() => false);
      else if (!/^(tcp|state|conntrack|addrtype|comment|multiport)$/.test(value)) strange = true;
    } else if (!what.startsWith('-'))
      continue; // one more value of the option before
    else if (!/^--(comment|tcp-flags|syn)$/.test(what) && !tests.length) strange = true;
    if (value && !/^(-|!$)/.test(value)) i++; // some options have no value
  }
  if (!act) return undefined;
  if (strange) return act === 'deny' ? undefined : { matches: (p) => tests.every((t) => t(p)), act: 'unknown' };
  return { matches: (p) => tests.every((t) => t(p)), act, to };
}
function iptablesTable(out: string, v6: boolean): Table {
  const chains = new Map<string, Chain>();
  const at = (name: string) => {
    if (!chains.has(name)) chains.set(name, { rules: [] });
    return chains.get(name)!;
  };
  for (const line of out.split('\n')) {
    const [what, name, ...rest] = line.trim().split(' ');
    if (!name || !/^-[PNA]$/.test(what!)) continue;
    const chain = at(name);
    if (what === '-P' && name === 'INPUT') chain.policy = rest[0] === 'ACCEPT' ? 'accept' : 'deny';
    const rule = what === '-A' ? iptablesRule(rest.join(' ')) : undefined;
    if (rule) chain.rules.push(rule);
  }
  return { v4: !v6, v6, chains };
}

// ---- what becomes of the connection -------------------------------------------------------------------
/** undefined: the chain says nothing about it, and whoever called it goes on. */
function follow(t: Table, chain: Chain, p: Packet, depth = 0): Verdict | undefined {
  if (depth > 32) return 'unknown'; // the kernel allows 16
  for (const r of chain.rules) {
    if (!r.matches(p)) continue;
    if (r.act === 'return') return undefined;
    if (r.act !== 'jump' && r.act !== 'goto') return r.act;
    const next = t.chains.get(r.to!);
    if (!next) return 'unknown';
    const v = follow(t, next, p, depth + 1);
    if (v || r.act === 'goto') return v;
  }
  return undefined;
}
/** Every chain that gets incoming traffic has to let a connection through; one that surely doesn't is enough. */
const keptOut = (tables: Table[], p: Packet) =>
  tables.some(
    (t) =>
      (p.v6 ? t.v6 : t.v4) &&
      [...t.chains.values()].some((c) => c.policy !== undefined && (follow(t, c, p) ?? c.policy) === 'deny'),
  );

/** Network cards to the outside, not the ones made for containers and the like. */
function cards(p: Probe): string[] {
  const NET = '/sys/class/net';
  const outside = (name: string, depth = 0): boolean =>
    p.exists(`${NET}/${name}/device`) ||
    (depth < 4 &&
      p.list(`${NET}/${name}`).some((x) => x.startsWith('lower_') && outside(x.slice('lower_'.length), depth + 1)));
  const found = p.list(NET).filter((x) => x !== 'lo' && outside(x));
  return found.length ? found : ['?']; // none known: a card that no rule names
}
/** IPv6 is switched off, for the whole computer or for this card. Where that can't be told, it counts as on. */
const withoutV6 = (p: Probe, card: string) => {
  if (!p.exists('/proc/net')) return false;
  const off = (what: string) => p.read(`/proc/sys/net/ipv6/conf/${what}/disable_ipv6`)?.trim() === '1';
  return !p.exists('/proc/net/if_inet6') || (card === '?' ? off('all') : off(card));
};

export async function linuxFirewall(p: Probe): Promise<{ on: boolean; why: string }> {
  // -t leaves out the contents of long address lists, which decide nothing here. Older versions don't know it.
  let nft = await p.run('nft', ['-t', 'list', 'ruleset']);
  if (!nft.ok) nft = await p.run('nft', ['list', 'ruleset']);
  const all = cards(p);
  const all6 = all.filter((c) => !withoutV6(p, c));
  // An answer that was cut off is none: the rule that lets everything in may be missing from it.
  const tables = nft.ok ? nftTables(nft.out) : [];
  const read = { v4: nft.ok, v6: nft.ok };
  // The "legacy" ones are of the older kind, which nft and the newer iptables don't see; the kernel follows both.
  for (const [cmd, v6] of [
    ['iptables', false],
    ['iptables-legacy', false],
    ['ip6tables', true],
    ['ip6tables-legacy', true],
  ] as const) {
    if (v6 && !all6.length) continue;
    // Asking these makes the kernel load what they need. So only where it is in use already.
    if (cmd.endsWith('-legacy') && !p.read(`/proc/net/${v6 ? 'ip6' : 'ip'}_tables_names`)?.trim()) continue;
    const r = await p.run(cmd, ['-S']);
    if (!r.ok) continue;
    tables.push(iptablesTable(r.out, v6));
    read[v6 ? 'v6' : 'v4'] = true;
  }
  const has = (re: RegExp) => tables.some((t) => [...t.chains.keys()].some((c) => re.test(c)));
  const name = has(/^ufw6?-/)
    ? 'ufw'
    : has(/^(filter_)?IN(PUT_ZONES|_public)$/)
      ? 'firewalld'
      : nft.ok
        ? 'nftables'
        : 'iptables';
  const open = all.filter((card) => !keptOut(tables, { card, v6: false }));
  const open6 = all6.filter((card) => !keptOut(tables, { card, v6: true }));
  if (!open.length && !open6.length) return { on: true, why: `${name} active` };
  const at = (list: string[]) => (list[0] === '?' ? '' : ` (${list.slice(0, 5).join(', ')})`);
  if (!open.length)
    return {
      on: false,
      why: read.v6
        ? `the ${name} rules keep out IPv4 connections only: IPv6 is open, or its rules are not understood${at(open6)}`
        : 'the rules keep out IPv4 connections, but those for IPv6 could not be read (nft or ip6tables is needed)',
    };
  const filters = tables.some(
    (t) => t.v4 && [...t.chains.values()].some((c) => c.policy !== undefined && c.rules.length),
  );
  return {
    on: false,
    why: filters
      ? `the ${name} rules let new connections in, or are not understood${at(open)}`
      : read.v4 && nft.ok
        ? 'no active host firewall detected (ufw, firewalld, nftables, iptables)'
        : 'no active host firewall detected; nftables/iptables rules could not be read (run the agent as a system service)',
  };
}
