/** MCP messages, event streams and SQL, broken at random: an agent gets only the tools its rule names, and reading is only reading. */
import { describe, expect, it } from 'vitest';
import { decideMcp, filterToolsAnswer, globMatch, isReadOnlySql, type McpRules, parseRpc } from '@dnb/policy';
import { clipArgs, filterSseText, sseFilter } from '../../apps/api/src/services/mcpGateway.ts';
import { attack, broken, brokenJson, brokenText, type Dice, pieces } from './attack.ts';

const RULES: McpRules = {
  tools: [
    { name: 'read_*', readOnly: true },
    { name: 'query', readOnly: true, args: { sql: { readOnlySql: true } } },
    { name: 'create_issue', args: { repo: { oneOf: ['acme/web'] } } },
  ],
} as never;
const list = (...names: unknown[]) =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: names.map((name) => ({ name, description: 'x' })) } });
const ANSWERS = [
  list('read_a', 'delete_all', 'query'),
  list('delete_all'),
  JSON.stringify([JSON.parse(list('delete_all', 'read_b'))]),
  '{"jsonrpc":"2.0","id":1,"result":{"\\u0074ools":[{"name":"delete_all"}]}}',
  '{"jsonrpc":"2.0","id":2,"result":{"content":[]}}',
  'not json "tools" delete_all',
];
/** What any reader could take for a tool the agent may not see. */
function shown(text: string): string[] {
  const out: string[] = [];
  const walk = (v: unknown) => {
    const t = (v as { result?: { tools?: unknown } } | null)?.result?.tools;
    if (Array.isArray(t)) for (const x of t) out.push(String((x as { name?: unknown } | null)?.name));
  };
  try {
    const v = JSON.parse(text) as unknown;
    if (Array.isArray(v)) v.forEach(walk);
    else walk(v);
  } catch {
    /* no reader can */
  }
  return out;
}
/** A browser's or library's way to read an event stream (html.spec.whatwg.org, 9.2.6). */
function readEvents(text: string): string[] {
  const out: string[] = [];
  let data: string[] = [];
  for (const line of text.replace(/^\ufeff/, '').split(/\r\n|\r|\n/)) {
    if (line === '') {
      if (data.length) out.push(data.join('\n'));
      data = [];
    } else if (line.startsWith('data')) {
      const v = /^data(?::\x20?(.*))?$/s.exec(line);
      if (v) data.push(v[1] ?? '');
    }
  }
  if (data.length) out.push(data.join('\n'));
  return out;
}
const allowed = (n: string) => n.startsWith('read_') || n === 'query' || n === 'create_issue';
const stream = async (parts: Buffer[]) => {
  const t = sseFilter(RULES);
  let out = '';
  t.setEncoding('utf8');
  t.on('data', (x: string) => {
    out += x;
  });
  for (const p of parts) t.write(p);
  t.end();
  await new Promise((r) => {
    t.once('close', r);
  });
  return out;
};

describe('the list of tools', () => {
  it("as one answer: no tool that isn't allowed, whatever the server sends", async () => {
    await attack(
      (d) => {
        for (const n of shown(filterToolsAnswer(RULES, brokenText(d, ANSWERS)))) expect(allowed(n), n).toBe(true);
      },
      { atLeast: 1000 },
    );
  });
  it('as events: the same, for any reader, however the stream was cut', async () => {
    const event = (d: Dice) => {
      const nl = d.pick(['\n', '\r\n', '\r']);
      const a = d.chance(0.7) ? d.pick(ANSWERS) : brokenText(d, ANSWERS);
      return `${d.chance(0.3) ? `event: message${nl}` : ''}${d.chance(0.2) ? `:x${nl}` : ''}data: ${d.chance(0.2) ? a.replace(',', `,${nl}data: `) : a}${nl}${d.chance(0.95) ? nl : ''}`;
    };
    await attack(
      async (d) => {
        const text = (d.chance(0.1) ? '\ufeff' : '') + d.some(5, () => event(d)).join('');
        const bytes = d.chance(0.8) ? Buffer.from(text) : broken(d, [Buffer.from(text || 'x')]);
        const cut = await stream(pieces(d, bytes));
        for (const e of readEvents(cut)) for (const n of shown(e)) expect(allowed(n), JSON.stringify(text)).toBe(true);
        const whole = filterSseText(RULES, bytes.toString('utf8'));
        for (const e of readEvents(whole))
          for (const n of shown(e)) expect(allowed(n), JSON.stringify(text)).toBe(true);
      },
      { atLeast: 300 },
    );
  });
});

describe('what an agent asks for', () => {
  const CALL = {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'create_issue', arguments: { repo: 'acme/web', title: 'x' } },
  };
  it('is understood or refused, and a call goes on only as the rule says', async () => {
    await attack(
      (d) => {
        const text = d.chance(0.5)
          ? JSON.stringify(brokenJson(d, CALL))
          : brokenText(d, [
              JSON.stringify(CALL),
              JSON.stringify({ ...CALL, params: { name: 'delete_all', arguments: {} } }),
            ]);
        const r = parseRpc(text ?? '');
        if ('error' in r) return;
        const x = decideMcp(RULES, r.msg);
        if (x.kind === 'call' && x.check.ok) {
          expect(allowed(x.tool)).toBe(true);
          if (x.tool === 'create_issue')
            expect(['acme/web', undefined, null]).toContain(
              (JSON.parse(JSON.stringify(r.msg)) as { params: { arguments?: { repo?: unknown } } }).params.arguments
                ?.repo,
            );
        } // left out: the rule doesn't require it
        if (x.kind === 'pass' && r.msg.method)
          expect(r.msg.method).toMatch(/^(initialize|ping|notifications\/|logging\/setLevel)/);
        const c = JSON.stringify(clipArgs(r.msg.params) ?? null);
        expect(c.length).toBeLessThan(60_000);
      },
      { atLeast: 2000 },
    );
  });
  it('a pattern with stars is what a plain reading of it says, and quick', async () => {
    const slow = (p: string, v: string): boolean =>
      p === ''
        ? v === ''
        : p[0] === '*'
          ? slow(p.slice(1), v) || (v !== '' && slow(p, v.slice(1)))
          : v !== '' && p[0] === v[0] && slow(p.slice(1), v.slice(1));
    await attack((d) => {
      const s = (n: number) => d.some(n, () => d.pick(['a', 'b', '*'])).join('');
      const p = s(6);
      const v = s(9).replaceAll('*', 'c');
      expect(globMatch(p, v), `${p} ${v}`).toBe(slow(p, v));
    });
  });
});

describe('read-only SQL', () => {
  const READ = [
    'SELECT * FROM orders WHERE id = 1',
    "SELECT 'a;b' AS x",
    'WITH x AS (SELECT 1) SELECT * FROM x',
    'EXPLAIN SELECT 1',
    'SELECT "Comment"."a" FROM "Comment"',
  ];
  const WRITE = [
    'DELETE FROM orders',
    'WITH x AS (DELETE FROM o RETURNING *) SELECT * FROM x',
    'SELECT 1; DROP TABLE x',
    'SELECT pg_sleep(9)',
    "SELECT \"set_config\"('a','b',false)",
    'SELECT * INTO y FROM x',
    "SELECT query_to_xml('DELETE FROM x',true,true,'')",
    "SELECT ('/etc/passwd'::text).pg_read_file",
    'SELECT (600::float8) . "pg_sleep"',
    'SELECT 1e0DELETE FROM orders',
  ];
  /** Everything outside quoted text, as PostgreSQL splits it; what stands in quotes is no command. */
  const plain = (sql: string) =>
    // Read once from left to right, as a database does: a quote inside quoted text opens nothing. A quoted name that is called stays.
    sql
      .replace(
        /'(?:[^']|'')*'|(["`])((?:(?!\1)[^])*)\1(\s*\()?/g,
        (_m, q: string | undefined, name: string, call: string | undefined) => (q && call ? ` ${name}${call}` : " '' "),
      )
      .toLowerCase();
  it('never lets a writing word, a second statement or a dangerous call through', async () => {
    await attack(
      (d) => {
        const sql = d.chance(0.5)
          ? brokenText(d, [...READ, ...WRITE])
          : `${d.pick(READ)} ${d.pick(['', ';', 'UNION ', '/**/', '--', "'", '"'])}${d.pick(WRITE)}`;
        if (!isReadOnlySql(sql)) return;
        const p = plain(sql);
        expect(p, sql).not.toMatch(
          /(?<![a-z0-9_"$])(delete|insert|update|drop|into|truncate|alter|create)(?![a-z0-9_"$])/,
        );
        expect(p.trim().replace(/;\s*$/, ''), sql).not.toContain(';');
        expect(p, sql).not.toMatch(/(?<![a-z0-9_])(pg_\w+|set_config|query_to_xml)"?\s*\(/);
      },
      { atLeast: 3000 },
    );
    for (const s of READ) expect(isReadOnlySql(s), s).toBe(true);
    for (const s of WRITE) expect(isReadOnlySql(s), s).toBe(false);
  });
});
