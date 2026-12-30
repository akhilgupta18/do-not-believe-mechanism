import { describe, expect, it } from 'vitest';
import {
  checkToolCall,
  decideMcp,
  filterToolsAnswer,
  globMatch,
  isReadOnlySql,
  parseRpc,
  visibleTools,
  type McpRules,
} from './mcp.ts';

const rules: McpRules = {
  tools: [
    { name: 'query', readOnly: true, args: { sql: { readOnlySql: true, required: true, maxLength: 2000 } } },
    { name: 'github_*', readOnly: true, args: { repo: { glob: ['acme/*'] } } },
    { name: 'create_issue', args: { repo: { oneOf: ['acme/web', 'acme/api'] }, title: { maxLength: 80 } } },
    { name: 'read_file', readOnly: true, args: { path: { prefix: ['/srv/files/'] } } },
  ],
};

describe('names with *', () => {
  it('match literally, with * for any characters, without backtracking', () => {
    expect(globMatch('query', 'query')).toBe(true);
    expect(globMatch('query', 'query2')).toBe(false);
    expect(globMatch('github_*', 'github_search')).toBe(true);
    expect(globMatch('github_*', 'gitlab_search')).toBe(false);
    expect(globMatch('acme/*', 'acme/web')).toBe(true);
    expect(globMatch('acme/*', 'evil/acme/web')).toBe(false);
    expect(globMatch('a*b*c', 'axxbyyc')).toBe(true);
    expect(globMatch('a*b*c', 'acb')).toBe(false);
    expect(globMatch('ab*ba', 'aba')).toBe(false);
    expect(globMatch('*', '')).toBe(true);
    expect(globMatch('a.b', 'aXb')).toBe(false); // dots are dots
    const t0 = performance.now();
    globMatch('*a*a*a*a*a*a*a*a*b', 'a'.repeat(50_000));
    expect(performance.now() - t0).toBeLessThan(1000);
  });
});

describe('read-only SQL', () => {
  it('allows single read statements', () => {
    for (const q of [
      'SELECT * FROM orders',
      "select id from t where name = 'drop table x'",
      'WITH x AS (SELECT 1) SELECT * FROM x',
      'EXPLAIN SELECT 1',
      'SHOW search_path',
      'SELECT 1;',
      'select "update" from t',
    ])
      expect(isReadOnlySql(q), q).toBe(true);
  });
  it("refuses writes, several statements, comments and anything it can't be sure of", () => {
    for (const q of [
      'DELETE FROM orders',
      'UPDATE t SET a = 1',
      'SELECT 1; DROP TABLE t',
      'WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d',
      'SELECT * INTO copy FROM t',
      'SELECT * FROM t FOR UPDATE',
      'EXPLAIN ANALYZE DELETE FROM t',
      'select 1 -- ; drop',
      'select /* */ 1',
      'SELECT $$x$$',
      "SELECT 'unterminated",
      "COPY t TO '/tmp/x'",
      'SET ROLE admin',
      'CALL do_things()',
      'GRANT ALL ON t TO x',
      '',
      '   ;',
      'SELECT \\x',
    ])
      expect(isReadOnlySql(q), q).toBe(false);
  });
  it('refuses functions that change things, reach out, stall the server or run SQL given as text', () => {
    for (const q of [
      "SELECT set_config('role', 'admin', false)",
      'SELECT pg_terminate_backend(42)',
      'SELECT pg_sleep(600)',
      "SELECT pg_read_file('/etc/passwd')",
      "SELECT lo_import('/etc/passwd')",
      "SELECT * FROM dblink('host=x', 'DELETE FROM t') AS t(a int)",
      "SELECT nextval('seq')",
      "SELECT query_to_xml('DELETE FROM t', true, false, '')",
      "SELECT pg_catalog.set_config('a', 'b', false)",
      "SELECT \"set_config\"('a', 'b', false)",
      'SELECT "pg_sleep"   (5)',
      'SELECT "weird name"(1)',
      "SELECT ts_stat('DELETE FROM t')",
      'SELECT sleep(10)',
      'SELECT pg_sleep\f(5)',
      'SELECT pg_sleep\v (5)',
      'SELECT * FROM t FOR SHARE',
      'SELECT U&"!0073et_config" UESCAPE \'!\' (1)',
    ])
      expect(isReadOnlySql(q), q).toBe(false);
    for (const q of [
      'SELECT count(*), lower(name), coalesce(a, 0) FROM orders',
      'SELECT * FROM pg_tables',
      'SELECT "pg_sleep" FROM t',
      "SELECT 'pg_sleep(5)'",
    ])
      expect(isReadOnlySql(q), q).toBe(true);
  });
});

describe('tool calls', () => {
  it('deny by default; argument rules hold; the first matching rule decides', () => {
    expect(checkToolCall(rules, 'drop_database', {})).toMatchObject({
      ok: false,
      reason: expect.stringContaining('not allowed'),
    });
    expect(checkToolCall(rules, 'query', { sql: 'SELECT 1' })).toMatchObject({ ok: true, readOnly: true });
    expect(checkToolCall(rules, 'query', { sql: 'DELETE FROM t' })).toMatchObject({
      ok: false,
      reason: expect.stringContaining('read-only SQL'),
    });
    expect(checkToolCall(rules, 'query', {})).toMatchObject({
      ok: false,
      reason: expect.stringContaining('needs the argument "sql"'),
    });
    expect(checkToolCall(rules, 'query', { sql: `SELECT ${'1,'.repeat(1500)}1` })).toMatchObject({
      ok: false,
      reason: expect.stringContaining('longer than 2000'),
    });
    expect(checkToolCall(rules, 'github_search', { repo: 'acme/web' })).toMatchObject({ ok: true });
    expect(checkToolCall(rules, 'github_search', { repo: 'other/web' })).toMatchObject({ ok: false });
    expect(checkToolCall(rules, 'github_search', { repo: ['acme/web', 'other/x'] })).toMatchObject({
      ok: false,
      reason: expect.stringContaining('single value'),
    });
    expect(checkToolCall(rules, 'create_issue', { repo: 'acme/api', title: 'Bug' })).toMatchObject({
      ok: true,
      readOnly: false,
    });
    expect(checkToolCall(rules, 'create_issue', { repo: 'acme/secret' })).toMatchObject({ ok: false });
    expect(checkToolCall(rules, 'read_file', { path: '/srv/files/a.md' })).toMatchObject({ ok: true });
    expect(checkToolCall(rules, 'read_file', { path: '/etc/passwd' })).toMatchObject({ ok: false });
    expect(checkToolCall(rules, 'github_x', {})).toMatchObject({ ok: true }); // not sent, not required
  });
  it('"no other arguments": only the arguments with a rule; inherited names are never values', () => {
    const strict: McpRules = {
      tools: [{ name: 'create_issue', onlyListedArgs: true, args: { repo: { oneOf: ['acme/web'] } } }],
    };
    expect(checkToolCall(strict, 'create_issue', { repo: 'acme/web' }).ok).toBe(true);
    expect(checkToolCall(strict, 'create_issue', { repo: 'acme/web', Repo: 'acme/secret' })).toMatchObject({
      ok: false,
      reason: expect.stringContaining('"Repo"'),
    });
    expect(checkToolCall(strict, 'create_issue', { repo: 'acme/web', constructor: 'x' }).ok).toBe(false);
    expect(checkToolCall(rules, 'create_issue', { repo: 'acme/web', repository: 'acme/secret' }).ok).toBe(true); // without it: passed on as sent
    const proto: McpRules = { tools: [{ name: 't', args: { constructor: { required: true, oneOf: ['a'] } } }] };
    expect(checkToolCall(proto, 't', {})).toMatchObject({
      ok: false,
      reason: expect.stringContaining('needs the argument'),
    }); // not Object's own
  });
  it('only allowed tools are listed', () => {
    const tools = [{ name: 'query' }, { name: 'github_search' }, { name: 'drop_database' }, { name: 3 }, {}];
    expect(visibleTools(rules, tools).map((t) => t.name)).toEqual(['query', 'github_search']);
    const out = JSON.parse(
      filterToolsAnswer(rules, JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools, nextCursor: 'c' } })),
    );
    expect(out.result).toEqual({ tools: [{ name: 'query' }, { name: 'github_search' }], nextCursor: 'c' });
    expect(filterToolsAnswer(rules, 'not json')).toBe('not json');
    expect(filterToolsAnswer(rules, '{"jsonrpc":"2.0","id":2,"result":{"content":[]}}')).toBe(
      '{"jsonrpc":"2.0","id":2,"result":{"content":[]}}',
    );
  });
});

describe('messages', () => {
  it('one JSON-RPC 2.0 message per request', () => {
    expect(parseRpc('[{"jsonrpc":"2.0","method":"ping"}]')).toEqual({ error: expect.stringContaining('batches') });
    expect(parseRpc('{"method":"ping"}')).toEqual({ error: expect.stringContaining('JSON-RPC 2.0') });
    expect(parseRpc('nope')).toEqual({ error: expect.stringContaining('not JSON') });
    expect(parseRpc('{"jsonrpc":"2.0","method":"tools/call","params":[1]}')).toEqual({
      error: expect.stringContaining('object'),
    });
    expect(parseRpc('{"jsonrpc":"2.0","id":1,"method":"ping"}')).toEqual({
      msg: { jsonrpc: '2.0', id: 1, method: 'ping' },
    });
  });
  it('housekeeping passes, unknown methods and unallowed resources or prompts are refused', () => {
    for (const method of ['initialize', 'ping', 'notifications/initialized', 'notifications/cancelled'])
      expect(decideMcp(rules, { jsonrpc: '2.0', method }).kind, method).toBe('pass');
    expect(decideMcp(rules, { jsonrpc: '2.0', id: 1, result: {} }).kind).toBe('pass'); // an answer to the server
    expect(decideMcp(rules, { jsonrpc: '2.0', method: 'tools/list' }).kind).toBe('list');
    expect(decideMcp(rules, { jsonrpc: '2.0', method: 'resources/read' })).toMatchObject({ kind: 'refuse' });
    expect(decideMcp({ ...rules, resources: true }, { jsonrpc: '2.0', method: 'resources/read' }).kind).toBe('pass');
    expect(decideMcp(rules, { jsonrpc: '2.0', method: 'prompts/get' })).toMatchObject({ kind: 'refuse' });
    expect(decideMcp(rules, { jsonrpc: '2.0', method: 'sampling/createMessage' })).toMatchObject({ kind: 'refuse' });
    expect(decideMcp(rules, { jsonrpc: '2.0', method: 'tools/call', params: {} })).toMatchObject({ kind: 'refuse' });
    expect(
      decideMcp(rules, { jsonrpc: '2.0', method: 'tools/call', params: { name: 'query', arguments: 'x' } }),
    ).toMatchObject({ kind: 'refuse' });
    expect(
      decideMcp(rules, {
        jsonrpc: '2.0',
        method: 'tools/call',
        params: { name: 'query', arguments: { sql: 'SELECT 1' } },
      }),
    ).toMatchObject({ kind: 'call', tool: 'query', check: { ok: true } });
  });
});

it('something quoted after a semicolon is a second statement, not nothing', () => {
  for (const sql of [
    'SELECT 1; "x"',
    'SELECT 1; "sp_who"',
    "SELECT 1; 'x'",
    'SELECT 1; `x`',
    '"x" SELECT 1',
    "'x' SELECT 1",
  ])
    expect(isReadOnlySql(sql), sql).toBe(false);
  for (const sql of [
    'SELECT 1;',
    "SELECT 'a;b';",
    'SELECT "Name" FROM "Comment" WHERE "Name" = \'x\' ;',
    "SELECT q FROM t WHERE a = 'q'",
    "SELECT 'a' 'b'",
  ])
    expect(isReadOnlySql(sql), sql).toBe(true);
});
