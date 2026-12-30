import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Probe } from './collectors.ts';
import { linuxFirewall } from './firewall.ts';

type Command = 'nft' | 'iptables' | 'iptables-legacy' | 'ip6tables' | 'ip6tables-legacy';
type Answers = Partial<Record<Command, string | { cutOff: string }>>;
/** A computer with one network card to the outside (eth0) and one that Docker made. `off`: where IPv6 is switched off. */
const ask = (
  o: Answers,
  net: Record<string, string[]> = { eth0: ['device'], docker0: ['lower_veth1'], veth1: [] },
  off?: 'everywhere' | string[],
) =>
  linuxFirewall({
    run: async (cmd: string, args: string[]) => {
      const x = o[cmd as Command];
      if (x === undefined || (cmd === 'nft' && args[0] === '-t')) return { ok: false, out: '' }; // an older nft
      return typeof x === 'string' ? { ok: true, out: x } : { ok: false, out: x.cutOff, finished: false };
    },
    read: (f: string) => {
      const kind = /^\/proc\/net\/(ip6?)_tables_names$/.exec(f)?.[1];
      if (kind) return `${kind}tables-legacy` in o ? 'filter\n' : null;
      const card = /^\/proc\/sys\/net\/ipv6\/conf\/(.+)\/disable_ipv6$/.exec(f)?.[1];
      return card ? (Array.isArray(off) && off.includes(card) ? '1\n' : '0\n') : null;
    },
    list: (d: string) => (d === '/sys/class/net' ? ['lo', ...Object.keys(net)] : (net[d.split('/').pop()!] ?? [])),
    exists: (f: string) =>
      f === '/proc/net' ||
      (f === '/proc/net/if_inet6' && off !== 'everywhere') ||
      (/^\/sys\/class\/net\/[^/]+\/device$/.test(f) && !!net[f.split('/')[4]!]?.includes('device')),
    realpath: () => null,
  } as unknown as Probe);
const input = (rules: string[], policy = 'accept', more = '', family = 'inet') =>
  `table ${family} t {\n\tchain in {\n\t\ttype filter hook input priority filter; policy ${policy};\n${rules.map((r) => `\t\t${r}\n`).join('')}\t}\n${more}}\n`;

describe('the rules of real computers', () => {
  const real = new Map<string, Answers>();
  for (const part of readFileSync(new URL('testdata/firewalls.txt', import.meta.url), 'utf8')
    .replaceAll('\r\n', '\n') // a checkout on Windows
    .split('##### ')
    .slice(1)) {
    const [head, ...body] = part.split('\n');
    const [where, what, kind] = head!.trim().split(' ') as [string, string, 'nft' | 'ipt' | 'legacy'];
    const cmd = ({ nft: 'nft', ipt: 'iptables', legacy: 'iptables-legacy' } as const)[kind];
    real.set(`${where} ${what}`, { ...real.get(`${where} ${what}`), [cmd]: body.join('\n') });
  }
  it.each([
    ['ubuntu-24-04 public', true, /^firewalld active$/],
    ['ubuntu-24-04 iptables-backend', true, /^firewalld active/],
    ['ubuntu-24-04 ufw', true, /^ufw active$/],
    ['ubuntu-24-04 ufw-any', false, /^the ufw rules let new connections in.*\(eth0\)$/], // "ufw allow from any"
    ['ubuntu-24-04 legacy-drop', false, /IPv4 connections only: IPv6 is open/], // nft doesn't see these rules
    ['rockylinux-9 public', true, /^firewalld active$/],
    ['rockylinux-9 drop', true, /^firewalld active$/],
    ['rockylinux-9 trusted', false, /firewalld rules let/],
    ['rockylinux-9 eth0-trusted', false, /firewalld rules let/], // the default zone is "public", this card's isn't
    ['rockylinux-9 docker0-trusted', true, /^firewalld active$/], // containers may, the outside may not
    ['rockylinux-9 default-trusted-eth0-public', true, /^firewalld active$/],
    ['rockylinux-9 killed', true, /^firewalld active$/], // its rules are still in the kernel, and still work
    ['rockylinux-9 stopped', false, /no active host firewall/],
    ['rockylinux-9 ipt-drop', false, /IPv4 connections only: IPv6 is open/], // iptables was set up, ip6tables forgotten,
    ['rockylinux-9 ipt-drop-open', false, /let new connections in/], // policy DROP, but the first rule accepts everything
  ])('%s: %s', async (name, on, why) => {
    const o = real.get(name)!;
    expect(o, name).toBeDefined();
    expect(await ask(o)).toEqual({ on, why: expect.stringMatching(why) });
  });
});

/** Answers with the same rules for IPv6, where only IPv4 matters to the test. */
const both = (rules: string): Answers => ({ iptables: rules, ip6tables: rules });

describe('IPv4 and IPv6 each need their own protection', () => {
  const DROP = '-P INPUT DROP\n';
  const OPEN = '-P INPUT ACCEPT\n';
  const nft = (v4: string, v6: string) => input([], v4, '', 'ip') + input([], v6, '', 'ip6');
  it.each<[string, Answers, boolean, RegExp]>([
    ['IPv4 closed, IPv6 closed', { nft: nft('drop', 'drop') }, true, /active$/],
    ['IPv4 closed, IPv6 open', { nft: nft('drop', 'accept') }, false, /IPv6 is open/],
    ['IPv4 open, IPv6 closed', { nft: nft('accept', 'drop') }, false, /no active|let new connections in/],
    ['without nft: both closed', { iptables: DROP, ip6tables: DROP }, true, /iptables active$/],
    ['without nft: IPv6 open', { iptables: DROP, ip6tables: OPEN }, false, /IPv6 is open/],
    ['without nft: nobody answers for IPv6', { iptables: DROP }, false, /those for IPv6 could not be read/],
    [
      'without nft: the answer for IPv6 is cut off',
      { iptables: DROP, ip6tables: { cutOff: DROP } },
      false,
      /could not be read/,
    ],
    ['without nft: nobody answers for IPv4', { ip6tables: DROP }, false, /could not be read/],
    ['the older kind: IPv6 closed', { 'iptables-legacy': DROP, 'ip6tables-legacy': DROP }, true, /active$/],
    ['the older kind: IPv6 open', { 'iptables-legacy': DROP, 'ip6tables-legacy': OPEN }, false, /IPv6 is open/],
    [
      'nft open, the older kind closed',
      { nft: nft('accept', 'accept'), 'iptables-legacy': DROP, 'ip6tables-legacy': DROP },
      true,
      /active$/,
    ],
    ['one table for both', { nft: input([], 'drop') }, true, /nftables active$/],
    ['one table for both, IPv6 let in', { nft: input(['meta nfproto ipv6 accept'], 'drop') }, false, /IPv6 is open/],
    ['one table for both, refusing IPv4 only', { nft: input(['ip protocol tcp drop']) }, false, /IPv6 is open/],
  ])('%s', async (_name, o, on, why) => {
    expect(await ask(o)).toEqual({ on, why: expect.stringMatching(why) });
  });
  it('the older kind is asked only where the kernel has it already: asking would load it', async () => {
    const ran: string[] = [];
    const p = (names: string) =>
      ({
        run: async (cmd: string) => (ran.push(cmd), { ok: true, out: '' }),
        read: (f: string) => (f.endsWith('_tables_names') ? names : null),
        list: () => [],
        exists: () => true,
        realpath: () => null,
      }) as unknown as Probe;
    await linuxFirewall(p(''));
    expect(ran).toEqual(['nft', 'iptables', 'ip6tables']);
    await linuxFirewall(p('filter\n'));
    expect(ran.slice(3)).toEqual(['nft', 'iptables', 'iptables-legacy', 'ip6tables', 'ip6tables-legacy']);
  });
  it('IPv6 that is switched off needs none; "not known" counts as on', async () => {
    const o: Answers = { iptables: DROP };
    const net = { eth0: ['device'], eth1: ['device'] };
    expect((await ask(o, net, 'everywhere')).on).toBe(true);
    expect((await ask(o, net, ['eth0', 'eth1'])).on).toBe(true);
    expect((await ask(o, net, ['eth0'])).on).toBe(false);
    expect((await ask(o, {}, ['all'])).on).toBe(true);
    expect((await ask(o, {}, [])).on).toBe(false);
  });
});

describe('what the rules do with a new connection from outside', () => {
  const on = async (o: Answers, net?: Record<string, string[]>) => (await ask(o, net)).on;
  it('nftables: decided by order, jumps and the policy, not by a word that is somewhere in them', async () => {
    expect(await on({ nft: input(['tcp dport 22 accept'], 'drop') })).toBe(true);
    expect(await on({ nft: input(['ct state established,related accept', 'counter packets 5 bytes 9 drop']) })).toBe(
      true,
    );
    expect(
      await on({ nft: input(['log prefix "policy drop" level warn', 'tcp dport 23 drop comment "policy drop"']) }),
    ).toBe(false);
    for (const open of [
      'accept',
      'counter packets 1 bytes 2 accept comment "for now"',
      'ct state new accept',
      'ct state { new, established } accept',
      'meta l4proto { tcp, udp } accept',
      'ip saddr 0.0.0.0/0 accept',
      'tcp dport 0-65535 accept',
      'iifname "eth0" accept',
      'iifname { "eth0", "wlan0" } accept',
      'iifname "eth*" accept',
      'iifname != "docker0" accept',
      'log prefix "in: " accept',
    ])
      expect(await on({ nft: input([open], 'drop') }), open).toBe(false);
    for (const narrow of [
      'iifname "lo" accept',
      'iifname != "eth0" accept',
      'ip saddr 10.0.0.0/8 accept',
      'tcp dport { 22, 443 } accept',
      'udp dport 0-65535 accept',
      'limit rate 3/minute accept',
    ])
      expect(await on({ nft: input([narrow], 'drop') }), narrow).toBe(true);
    expect(await on({ nft: input(['ip saddr 203.0.113.9 drop']) }), 'one address only').toBe(false);
  });
  it('nftables: jump comes back, goto does not, return ends the chain', async () => {
    const chain = (name: string, ...rules: string[]) =>
      `\tchain ${name} {\n${rules.map((r) => `\t\t${r}\n`).join('')}\t}\n`;
    const via = (rule: string, ...body: string[]) => ({ nft: input([rule, 'drop'], 'accept', chain('x', ...body)) });
    expect(await on(via('jump x'))).toBe(true);
    expect(await on(via('goto x'))).toBe(false); // the "drop" after it is never reached
    expect(await on(via('jump x', 'accept'))).toBe(false);
    expect(await on(via('jump x', 'return', 'accept'))).toBe(true);
    expect(await on(via('iifname "docker0" jump x', 'accept'))).toBe(true);
    expect(await on(via('jump gone')), 'a chain that is not shown').toBe(false);
    expect(await on(via('jump x', 'jump x')), 'a circle ends').toBe(false);
  });
  it('several chains: one that refuses is enough, but only for the kind of traffic it sees', async () => {
    const open = input(['accept']);
    expect(await on({ nft: open + input([], 'drop') })).toBe(true);
    expect(await on({ nft: open + open })).toBe(false);
    expect(await on({ nft: input([], 'drop', '', 'ip6') }), 'IPv6 only').toBe(false);
    expect(await on({ nft: input([], 'drop', '', 'bridge') })).toBe(false);
    expect(await on({ nft: input([], 'drop').replace('hook input', 'hook forward') })).toBe(false);
    expect(await on({ nft: input([], 'drop').replace('type filter', 'type nat') })).toBe(false);
  });
  it('nftables and iptables together: the kernel asks both', async () => {
    const accepts = '-P INPUT ACCEPT\n';
    const drops = '-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n';
    const old = { 'iptables-legacy': drops, 'ip6tables-legacy': drops };
    expect(await on({ nft: input(['accept']), ...both(accepts), ...old })).toBe(true);
    expect(await on({ nft: input([], 'drop'), ...both(accepts) })).toBe(true);
    expect(await on({ nft: '', ...both(accepts) })).toBe(false);
  });
  it('iptables: the same rules, in its own words', async () => {
    const t = (...rules: string[]) => both(`-P INPUT DROP\n-N X\n${rules.map((r) => `-A ${r}\n`).join('')}`);
    for (const open of [
      'INPUT -j ACCEPT',
      'INPUT -m comment --comment "all of it -j DROP" -j ACCEPT',
      String.raw`INPUT -m comment --comment "she said \"-j DROP\" twice" -j ACCEPT`,
      'INPUT -p tcp -j ACCEPT',
      'INPUT -m state --state NEW,ESTABLISHED -j ACCEPT',
      'INPUT -i eth+ -j ACCEPT',
      'INPUT ! -i docker0 -j ACCEPT',
    ])
      expect(await on(t(open)), open).toBe(false);
    for (const narrow of [
      'INPUT -i lo -j ACCEPT',
      'INPUT -s 10.0.0.0/8 -j ACCEPT',
      'INPUT ! -p tcp -j ACCEPT',
      'INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
    ])
      expect(await on(t(narrow)), narrow).toBe(true);
    expect(await on(t('INPUT -j X', 'X -j ACCEPT'))).toBe(false);
    expect(await on(t('INPUT -j X', 'X -j RETURN', 'X -j ACCEPT'))).toBe(true);
    expect(await on(both('-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable\n'))).toBe(true);
  });
  it('a rule that is not understood is no protection, unless it is surely not about us', async () => {
    for (const strange of [
      'something new we have never seen accept',
      'meta time "2030-01-01" jump x',
      'queue num 0',
      'iifname "eth0" queue flags bypass to 0-3',
      'tcp option mptcp exists accept',
      'tcp dport vmap @ports',
      'ip saddr . tcp dport vmap { 10.0.0.1 . 22 : accept }',
      'meta hour vmap { "08:00"-"18:00" : accept }',
    ])
      expect(await on({ nft: input([strange], 'drop', '\tchain x {\n\t}\n') }), strange).toBe(false);
    for (const [fine, policy] of [
      ['udp dport 5 something new accept', 'drop'], // whatever the rest says: UDP
      ['meta l4proto ipv6-icmp xt match "icmp6" ip6 hoplimit 255 accept', 'drop'],
      ['iifname "docker0" something new accept', 'drop'],
      ['add @seen { ip saddr }', 'drop'], // decides nothing
    ] as const)
      expect(await on({ nft: input([fine], policy) }), fine).toBe(true);
    // That it might refuse us doesn't count, either.
    expect(await on({ nft: input(['something new drop']) })).toBe(false);
    const t = (rule: string, policy = 'DROP') => both(`-P INPUT ${policy}\n-A INPUT ${rule}\n`);
    for (const strange of [
      '-m bpf --bytecode "1,6 0 0 0" -j ACCEPT',
      '-m brandnew --x 1 -j ACCEPT',
      '-j NFQUEUE --queue-num 0',
      '-m brandnew -j NOTSHOWN',
    ])
      expect(await on(t(strange)), strange).toBe(false);
    for (const fine of [
      '-j LOG --log-prefix "x"',
      '-m set --match-set friends src -j ACCEPT',
      '-p udp -m brandnew --x 1 -j ACCEPT',
      '-m limit --limit 3/min -j ACCEPT',
      '-p tcp -m multiport --dports 22,443 -j ACCEPT',
      '-p tcp --tcp-flags SYN,ACK SYN -m tcp --dport 22 -j ACCEPT',
    ])
      expect(await on(t(fine)), fine).toBe(true);
    expect(await on(t('-m brandnew --x 1 -j DROP', 'ACCEPT'))).toBe(false);
  });
  it('everybody except somebody is nearly everybody', async () => {
    for (const open of [
      'ip saddr != 10.0.0.0/8 accept',
      'tcp dport != 23 accept',
      'ip saddr != { 10.0.0.1, 10.0.0.2 } tcp dport != 23 accept',
    ])
      expect(await on({ nft: input([open], 'drop') }), open).toBe(false);
    expect(await on({ nft: input(['ip saddr != 10.0.0.0/8 drop', 'ip6 saddr != fd00::/8 drop']) })).toBe(true);
    expect(await on({ nft: input(['ip saddr != 10.0.0.0/8 drop']) }), 'says nothing about IPv6').toBe(false);
    expect(await on(both('-P INPUT DROP\n-A INPUT ! -s 10.0.0.0/8 -j ACCEPT\n'))).toBe(false);
    expect(await on({ nft: input(['udp dport != 53 accept'], 'drop') }), 'still UDP').toBe(true);
  });
  it('nftables: verdict maps, as its own guide writes them', async () => {
    const guide = (inbound: string) => ({
      nft: input(
        [
          'ct state vmap { established : accept, related : accept, invalid : drop }',
          'iifname vmap { "lo" : accept, "eth0" : jump world, "eth1" : jump home }',
        ],
        'drop',
        `\tchain world {\n\t\t${inbound}\n\t}\n\tchain home {\n\t\taccept\n\t}\n`,
      ),
    });
    expect(await on(guide('tcp dport 22 accept'))).toBe(true);
    expect(await on(guide('accept'))).toBe(false);
    expect(await on(guide('tcp dport vmap { 22 : accept, 80 : jump home }'))).toBe(true);
    expect(await on(guide('tcp dport 22 accept'), { eth0: ['device'], eth1: ['device'] })).toBe(false);
  });
  it('an answer that was cut off is none, whatever its beginning says', async () => {
    const cutOff = input([], 'drop');
    expect(await ask({ nft: { cutOff } })).toEqual({ on: false, why: expect.stringMatching(/could not be read/) });
    expect(await on({ nft: { cutOff }, ...both('-P INPUT DROP\n') })).toBe(true); // the other one answered in full
    expect(await ask({})).toEqual({ on: false, why: expect.stringMatching(/could not be read/) });
  });
  it('every network card to the outside counts, also below a bridge; those of containers do not', async () => {
    const nft = input(['iifname "eth1" accept', 'iifname "docker0" accept'], 'drop');
    expect(await on({ nft }, { eth0: ['device'], docker0: ['lower_veth1'], veth1: [] })).toBe(true);
    expect(await ask({ nft }, { eth0: ['device'], eth1: ['device'] })).toEqual({
      on: false,
      why: expect.stringMatching(/\(eth1\)/),
    });
    const bridge = input(['iifname "br0" accept'], 'drop');
    expect(await on({ nft: bridge }, { eth0: ['device'], br0: ['lower_eth0'] })).toBe(false);
    expect(await on({ nft: bridge }, { eth0: ['device'], br0: ['lower_veth1'], veth1: [] })).toBe(true);
    expect(await on({ nft: input([], 'drop') }, {}), 'none known').toBe(true);
  });
});
