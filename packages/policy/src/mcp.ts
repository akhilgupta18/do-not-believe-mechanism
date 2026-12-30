/**
 * MCP gateway rules (Model Context Protocol, JSON-RPC 2.0 over HTTP). DNB sits between an AI agent and an MCP server
 * and decides on every message: which methods, which tools, and which argument values. Deny by default: a tool that no
 * rule names can neither be called nor seen in `tools/list`.
 *
 * Rules are plain values an administrator writes (names with `*`, lists, prefixes), never regular expressions: a
 * pattern from a form must not be able to stall the gateway.
 */

/** What a value of one argument may be. Several kinds in one rule: the value must meet all of them. */
export interface McpArgRule {
  /** Exactly one of these (text, compared as written). */
  oneOf?: string[];
  /** Starts with one of these. */
  prefix?: string[];
  /** Matches one of these names, `*` standing for any characters (e.g. `acme/*`). */
  glob?: string[];
  /** A single read-only SQL statement (SELECT, WITH, EXPLAIN, SHOW, VALUES, TABLE). A first check, not a guarantee:
   *  the server should still connect with a read-only role. */
  readOnlySql?: boolean;
  /** At most this many characters. */
  maxLength?: number;
  /** The argument must be sent. */
  required?: boolean;
}

export interface McpToolRule {
  /** The tool's name, `*` standing for any characters (`github_*`). */
  name: string;
  /** Reads only: allowed with read access (also for a read-only delegation). Others need write access. */
  readOnly?: boolean;
  /** Rules per argument. Arguments not listed are allowed as sent, unless `onlyListedArgs`. */
  args?: Record<string, McpArgRule>;
  /** Only the arguments in `args` may be sent: a server that also takes another spelling (`repository`, `Repo`) can't
   *  be used to go around a rule. */
  onlyListedArgs?: boolean;
}

export interface McpRules {
  tools: McpToolRule[];
  /** `resources/*` (reading files or records the server offers). Off unless allowed. */
  resources?: boolean;
  /** `prompts/*` (prompt templates). Off unless allowed. */
  prompts?: boolean;
}

export const MCP_MAX_RULES = 100;
export const MCP_MAX_VALUES = 100;

/** `*` matches any run of characters; everything else is literal. Linear: no backtracking explosion. */
export function globMatch(pattern: string, value: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) return pattern === value;
  if (!value.startsWith(parts[0]!) || !value.endsWith(parts.at(-1)!)) return false;
  let at = parts[0]!.length;
  const end = value.length - parts.at(-1)!.length;
  if (at > end) return false;
  for (const p of parts.slice(1, -1)) {
    const i = value.indexOf(p, at);
    if (i < 0 || i + p.length > end) return false;
    at = i + p.length;
  }
  return true;
}

const SQL_START = new Set(['select', 'with', 'explain', 'show', 'values', 'table']);
// Anything that writes, changes the schema or the session, runs code, or holds locks. Checked as whole words outside
// quoted text, anywhere in the statement (a CTE can hide an INSERT: `WITH x AS (DELETE …) SELECT …`).
const SQL_FORBIDDEN = new Set([
  'insert',
  'update',
  'delete',
  'merge',
  'upsert',
  'replace',
  'drop',
  'alter',
  'create',
  'truncate',
  'rename',
  'grant',
  'revoke',
  'copy',
  'call',
  'do',
  'execute',
  'exec',
  'prepare',
  'deallocate',
  'lock',
  'vacuum',
  'analyze',
  'reindex',
  'cluster',
  'refresh',
  'comment',
  'security',
  'set',
  'reset',
  'listen',
  'notify',
  'unlisten',
  'load',
  'import',
  'attach',
  'detach',
  'pragma',
  'into',
  'begin',
  'commit',
  'rollback',
  'savepoint',
  'release',
  'discard',
  'checkpoint',
  'handler',
  'outfile',
  'dumpfile',
  'share',
  'uescape',
  'waitfor',
  'shutdown',
  'kill',
  // SQL Server needs no `;` between statements
  'backup',
  'restore',
  'dbcc',
  'deny',
  'reconfigure',
  'use',
  'bulk',
  'declare',
  'setuser',
  'revert',
  'readtext',
  'updatetext',
  'writetext',
  'raiserror',
  'while',
  'enable',
  'disable',
]);
// Functions that change the session or the database, reach other databases or files, stall the server, or run SQL
// given as text (`query_to_xml('DELETE …')`). Many of them work even in a read-only transaction.
const SQL_FORBIDDEN_CALLS = new Set([
  'set_config',
  'setseed',
  'nextval',
  'setval',
  'txid_current',
  'query_to_xml',
  'query_to_xmlschema',
  'query_to_xml_and_xmlschema',
  'cursor_to_xml',
  'cursor_to_xmlschema',
  'ts_stat',
  'ts_rewrite',
  'connectby',
  'xpath_table',
  'sleep',
  'benchmark',
  'load_file',
  'get_lock',
  'release_lock',
  'openrowset',
  'opendatasource',
  'openquery',
  'readfile',
  'writefile',
  'load_extension',
  'edit',
  'fts3_tokenizer',
  // Common extensions that run SQL given as text, call out or read files: pg_cron, pg_net, http, aws_s3, aws_lambda, DuckDB
  'cron',
  'net',
  'http',
  'aws_s3',
  'aws_lambda',
  'read_text',
  'read_blob',
  'read_csv',
  'read_csv_auto',
  'read_json',
  'read_json_auto',
  'read_parquet',
  'release_all_locks',
  'httpuritype',
  'uritype',
  'ftpuritype',
  'dburitype',
  'xdburitype',
  'urifactory',
]);
const SQL_FORBIDDEN_CALL_PREFIXES = [
  'pg_',
  'lo_',
  'http_',
  'dblink',
  'binary_upgrade_',
  'crosstab',
  'xp_',
  'sp_',
  'dbms_',
  'utl_',
  'sys_exec',
  'sys_eval',
];
const QUOTED_CALL = 'dnb_quoted_name';
const riskyName = (w: string) => SQL_FORBIDDEN_CALLS.has(w) || SQL_FORBIDDEN_CALL_PREFIXES.some((p) => w.startsWith(p));

/** Is this one read-only SQL statement? Refuses whatever it can't be sure about (comments, dollar quoting, several statements). */
export function isReadOnlySql(sql: string): boolean {
  if (sql.length > 20_000) return false;
  if (/--|\/\*|\$|\\|#/.test(sql)) return false; // comments (# in MySQL), dollar quoting, backslash escapes: not worth the risk
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(sql)) return false;
  // A quoted name first is a procedure to SQL Server (`"sp_sqlexec" '…'`); `]]`, ''' and """ end quoted text in some databases and not in others.
  if (/^\s*["`[]/.test(sql) || /\]\]|'''|"""/.test(sql)) return false;
  const after = (from: number) => {
    let k = from;
    while (k < sql.length && /\s/.test(sql[k]!)) k++;
    return sql[k] ?? '';
  };
  const called = (name: string) => ` ${/^[a-z_][a-z0-9_]*$/.test(name) ? name : QUOTED_CALL} `;
  // Before a dot it is a schema or package: kept if it may not be called (`"UTL_HTTP"."REQUEST"(…)`), else only its place (a table named "Comment" is fine).
  const place = (name: string) => ` ${riskyName(name) ? name : 'q'} `;
  let text = '';
  let i = 0;
  while (i < sql.length) {
    // drop quoted text ('…'); quoted names ("…", `…`) are kept
    const q = sql[i]!;
    if (q === '[') {
      // A quoted name in SQL Server and SQLite, an array in PostgreSQL. A quote inside means something else in each, unless it is a
      // whole piece of text: `ARRAY['a','b']` is fine, `[a']` is not. (Looked at here, where a bracket inside quoted text is known to be text.)
      const end = sql.indexOf(']', i);
      const inside = sql.slice(i + 1, end < 0 ? undefined : end);
      if (/['"`]/.test(inside.replace(/'[^'"`]*'/g, ''))) return false;
      if (end < 0 || /'/.test(inside)) {
        text += q;
        i++;
        continue;
      }
      const next = after(end + 1);
      const name = inside.trim().toLowerCase();
      // Before a dot it can also be the place in a list (`a[i].f`): marked, because `.f` may then call the function f.
      text +=
        next === '('
          ? called(name)
          : next === '.' && !inside.includes('(')
            ? ` §${place(name)}`
            : sql.slice(i, end + 1);
      i = end + 1;
      continue; // `arr[f(1)].x`: f is a call
    }
    if (q !== "'" && q !== '"' && q !== '`') {
      text += q;
      i++;
      continue;
    }
    if (q === "'" && /(?:^|[^a-z0-9_])n?q$/i.test(text)) return false; // Oracle's q'(…)': it ends elsewhere than other databases think
    let j = i + 1;
    for (;;) {
      if (j >= sql.length) return false;
      if (sql[j] === q) {
        if (sql[j + 1] === q) {
          j += 2;
          continue;
        }
        break;
      }
      j++;
    }
    // A quoted name that is called is checked like any other (`"set_config"(…)`); one that isn't a plain word never may be.
    const name = sql.slice(i + 1, j).toLowerCase();
    const next = q === "'" ? '' : after(j + 1);
    const attribute = q !== "'" && /\.\s*$/.test(text);
    text += next === '(' ? called(name) : next === '.' || attribute ? place(name) : ' q ';
    i = j + 1; // its place stays: `SELECT 1; "x"` is two statements
  }
  const body = text.trim().replace(/;\s*$/, '');
  if (!body || body.includes(';') || body.includes('//')) return false; // `//` starts a comment in Snowflake
  const words = body.toLowerCase().match(/[a-z_][a-z0-9_]*/g) ?? [];
  if (!SQL_START.has(words[0] ?? '')) return false;
  if (words.some((w) => SQL_FORBIDDEN.has(w))) return false;
  const lower = body.toLowerCase();
  // Some databases end a number at the first letter that doesn't fit, and read a second word there: `1e0DELETE`.
  for (const n of lower.matchAll(/(?<![\w.])(?:0x[0-9a-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?)/g))
    if (/[a-z_]/.test(lower[n.index + n[0].length] ?? '')) return false;
  // PostgreSQL calls a function also as if it were a part of a value: `('/etc/passwd'::text).pg_read_file`.
  for (const v of lower.matchAll(/(?:[)\]]|§\s*\w+)\s*((?:\.\s*[a-z_][a-z0-9_]*\s*)+)/g))
    if (v[1]!.split('.').some((f) => riskyName(f.trim()))) return false;
  const calls: string[] = [];
  // A name followed by `(` (any space between, form feed too) is a call; `utl_http.request(` is one of the package utl_http.
  for (const w of lower.matchAll(/[a-z_][a-z0-9_]*(?:\s*\.\s*[a-z_][a-z0-9_]*)*/g)) {
    let k = w.index + w[0].length;
    while (/\s/.test(lower[k] ?? '')) k++;
    if (lower[k] === '(') calls.push(...w[0].split('.').map((x) => x.trim()));
  }
  return !calls.some((f) => f === QUOTED_CALL || riskyName(f));
}

export type McpCheck = { ok: true; readOnly: boolean; rule: McpToolRule } | { ok: false; reason: string };

const asText = (v: unknown) =>
  typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : null;

/** One spelling for names that some JSON readers (Go's, .NET's) take as the same: letter case, and the letters that fold to s and k. */
const fold = (s: string) => s.toUpperCase().toLowerCase();
/** The value leaves the folder it starts in, plainly or percent-encoded. */
const climbs = (v: string): boolean =>
  /(^|[/\\])\.\.([/\\]|$)/.test(v.replace(/%2e/gi, '.').replace(/%2f/gi, '/').replace(/%5c/gi, '\\'));

/** The first rule that can never decide, because one before it already matches everything it names: the reader would think it does. */
export function shadowedTool(tools: { name: string }[]): { name: string; by: string } | null {
  for (const [i, t] of tools.entries()) {
    const by = tools.slice(0, i).find((x) => globMatch(x.name, t.name));
    if (by) return { name: t.name, by: by.name };
  }
  return null;
}

/** May this tool be called with these arguments? The first rule whose name matches decides. */
export function checkToolCall(rules: McpRules, name: string, args: Record<string, unknown> | undefined): McpCheck {
  const rule = rules.tools.find((r) => globMatch(r.name, name));
  if (!rule) return { ok: false, reason: `The tool "${name}" is not allowed for this agent.` };
  // Some servers read `Repo` as `repo`: a rule for one must not be passed with the other.
  const ruled = new Map(Object.keys(rule.args ?? {}).map((k) => [fold(k), k]));
  const variant = Object.keys(args ?? {}).find((k) => ruled.has(fold(k)) && !Object.hasOwn(rule.args ?? {}, k));
  if (variant !== undefined)
    return {
      ok: false,
      reason: `The argument "${variant.slice(0, 60)}" of "${name}" must be written "${ruled.get(fold(variant))}".`,
    };
  if (rule.onlyListedArgs) {
    const other = Object.keys(args ?? {}).find((k) => !Object.hasOwn(rule.args ?? {}, k));
    if (other !== undefined)
      return {
        ok: false,
        reason: `The argument "${other.slice(0, 60)}" of "${name}" is not allowed (only: ${
          Object.keys(rule.args ?? {})
            .slice(0, 10)
            .join(', ') || 'none'
        }).`,
      };
  }
  for (const [arg, r] of Object.entries(rule.args ?? {})) {
    const sent = args && Object.hasOwn(args, arg) ? args[arg] : undefined;
    if (sent === undefined || sent === null) {
      if (r.required) return { ok: false, reason: `"${name}" needs the argument "${arg}".` };
      continue;
    }
    const v = asText(sent);
    if (v === null) return { ok: false, reason: `The argument "${arg}" of "${name}" must be a single value here.` };
    if (r.maxLength !== undefined && v.length > r.maxLength)
      return { ok: false, reason: `The argument "${arg}" of "${name}" is longer than ${r.maxLength} characters.` };
    if (r.oneOf && !r.oneOf.includes(v))
      return {
        ok: false,
        reason: `The argument "${arg}" of "${name}" must be one of: ${r.oneOf.slice(0, 10).join(', ')}.`,
      };
    // "Below /srv/files" must not mean "/srv/files/../../etc".
    if ((r.prefix || r.glob) && climbs(v))
      return { ok: false, reason: `The argument "${arg}" of "${name}" must not contain "..".` };
    if (r.prefix && !r.prefix.some((p) => v.startsWith(p)))
      return {
        ok: false,
        reason: `The argument "${arg}" of "${name}" must start with: ${r.prefix.slice(0, 10).join(', ')}.`,
      };
    if (r.glob && !r.glob.some((g) => globMatch(g, v)))
      return { ok: false, reason: `The argument "${arg}" of "${name}" must match: ${r.glob.slice(0, 10).join(', ')}.` };
    if (r.readOnlySql && !isReadOnlySql(v))
      return {
        ok: false,
        reason: `"${name}" may only run a single read-only SQL statement (SELECT, WITH, EXPLAIN, SHOW).`,
      };
  }
  return { ok: true, readOnly: !!rule.readOnly, rule };
}

/** The tools an agent may see: those a rule names (descriptions and schemas as the server sent them). */
export function visibleTools<T extends { name?: unknown }>(rules: McpRules, tools: T[]): T[] {
  return tools.filter(
    (t) => typeof t.name === 'string' && rules.tools.some((r) => globMatch(r.name, t.name as string)),
  );
}

export interface RpcMessage {
  jsonrpc: '2.0';
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: unknown;
}

/** Names the gateway decides on. A server that ignores letter case would take `Name` for `name`, and the last one wins. */
const ENVELOPE = ['jsonrpc', 'id', 'method', 'params', 'result', 'error'];
const PARAMS = ['name', 'arguments', 'uri', 'ref', 'argument', 'cursor', '_meta'];
const misspelt = (o: object, known: string[]) =>
  Object.keys(o).find((k) => !known.includes(k) && known.includes(fold(k)));

/** One JSON-RPC message from the agent. Batches (arrays) are refused: one decision per request. */
export function parseRpc(body: string): { msg: RpcMessage } | { error: string } {
  let v: unknown;
  // JavaScript rounds whole numbers beyond 2^53: the tool would act on another record than the agent named.
  let rounded = false;
  try {
    v = JSON.parse(body, (_k, x: unknown) => {
      if (typeof x === 'number' && Math.abs(x) > Number.MAX_SAFE_INTEGER) rounded = true;
      return x;
    });
  } catch {
    return { error: 'The request is not valid JSON-RPC (not JSON).' };
  }
  if (rounded)
    return {
      error:
        'The message has a number that is too large to be passed on exactly. Send it as text ("1234567890123456789").',
    };
  if (Array.isArray(v)) return { error: 'JSON-RPC batches are not accepted: send one message per request.' };
  if (!v || typeof v !== 'object' || (v as RpcMessage).jsonrpc !== '2.0')
    return { error: 'The request is not a JSON-RPC 2.0 message.' };
  const m = v as RpcMessage;
  // Typed as the JSON says, so checked as unknown values: a hostile client sends anything.
  const method: unknown = m.method;
  const params: unknown = m.params;
  if (method !== undefined && typeof method !== 'string') return { error: 'The JSON-RPC method must be text.' };
  if (params !== undefined && (typeof params !== 'object' || params === null || Array.isArray(params)))
    return { error: 'MCP parameters must be an object.' };
  const odd = misspelt(m, ENVELOPE) ?? (params ? misspelt(params as object, PARAMS) : undefined);
  if (odd !== undefined)
    return { error: `"${odd.slice(0, 60)}" is not a JSON-RPC name: servers could read it as another one.` };
  // Without a method it can only be the answer to something the server asked.
  if (method === undefined && (params !== undefined || (m.result === undefined) === (m.error === undefined)))
    return { error: 'The message has no method and is not an answer.' };
  return { msg: m };
}

export type McpDecision =
  | { kind: 'pass' } // protocol housekeeping, answers to the server
  | { kind: 'list' } // tools/list: the answer is filtered
  | { kind: 'call'; tool: string; check: McpCheck }
  | { kind: 'refuse'; reason: string };

/** What to do with one message. Methods nobody allowed are refused. */
export function decideMcp(rules: McpRules, m: RpcMessage): McpDecision {
  if (m.method === undefined) return { kind: 'pass' }; // a result or error the agent sends back to the server
  const method = m.method;
  if (
    method === 'initialize' ||
    method === 'ping' ||
    method.startsWith('notifications/') ||
    method === 'logging/setLevel'
  )
    return { kind: 'pass' };
  if (method === 'completion/complete') {
    // completing names lists them: as much as reading the thing itself
    const ref = m.params?.ref;
    const type: unknown = ref && typeof ref === 'object' ? (ref as { type?: unknown }).type : undefined;
    if ((type === 'ref/resource' && rules.resources) || (type === 'ref/prompt' && rules.prompts))
      return { kind: 'pass' };
    return { kind: 'refuse', reason: 'Completions of this MCP server are not allowed for this agent.' };
  }
  if (method === 'tools/list') return { kind: 'list' };
  if (method === 'tools/call') {
    const name = m.params?.name;
    if (typeof name !== 'string' || !name) return { kind: 'refuse', reason: 'tools/call needs the name of a tool.' };
    const args = m.params?.arguments;
    if (args !== undefined && (typeof args !== 'object' || args === null || Array.isArray(args)))
      return { kind: 'refuse', reason: 'Tool arguments must be an object.' };
    return { kind: 'call', tool: name, check: checkToolCall(rules, name, args as Record<string, unknown> | undefined) };
  }
  if (method.startsWith('resources/'))
    return rules.resources
      ? { kind: 'pass' }
      : { kind: 'refuse', reason: 'Resources of this MCP server are not allowed for this agent.' };
  if (method.startsWith('prompts/'))
    return rules.prompts
      ? { kind: 'pass' }
      : { kind: 'refuse', reason: 'Prompts of this MCP server are not allowed for this agent.' };
  return { kind: 'refuse', reason: `The MCP method "${method.slice(0, 60)}" is not allowed through DNB.` };
}

/** Sent instead of an answer that may hold a tool list but can't be read: unchecked tools never reach the agent. */
export const UNREADABLE_TOOLS = JSON.stringify({
  jsonrpc: '2.0',
  id: null,
  error: {
    code: -32001,
    message: 'The MCP server sent an answer DNB could not read; it may hold tools, so it was held back.',
    data: { reason: 'MCP_UNREADABLE', by: 'Do Not Believe gateway' },
  },
});

/** tools/list answers, JSON or one Server-Sent Event's data: only the tools the agent may use. Other messages are passed on
 *  as read (written out again, so a duplicate key means to the agent what it meant to DNB); unreadable ones that mention
 *  tools are held back. */
export function filterToolsAnswer(rules: McpRules, json: string): string {
  const mayHoldTools = /"tools"|\\u/.test(json); // also spelled with escapes: "\u0074ools"
  type Answer = { result?: { tools?: { name?: unknown }[] } } | null;
  // Once over the answer, never once per level: a few kilobytes of nested brackets must not keep the gateway busy.
  const filtered = (v: Answer): Answer =>
    v && typeof v === 'object' && Array.isArray(v.result?.tools)
      ? { ...v, result: { ...v.result, tools: visibleTools(rules, v.result.tools) } }
      : v;
  try {
    const v = JSON.parse(json) as Answer | Answer[];
    if (!v || typeof v !== 'object') return json;
    if (!Array.isArray(v)) return mayHoldTools ? JSON.stringify(filtered(v)) : json;
    // A batch of answers is flat: a list inside it is no answer.
    if (v.some((x) => Array.isArray(x))) return mayHoldTools ? UNREADABLE_TOOLS : json;
    return mayHoldTools ? JSON.stringify(v.map(filtered)) : json;
  } catch {
    return mayHoldTools ? UNREADABLE_TOOLS : json;
  } // not JSON, or nested too deeply to write out
}
