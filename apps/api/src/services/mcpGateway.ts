import { Transform } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { filterToolsAnswer, type McpRules } from '@dnb/policy';

/** Largest tools/list answer (or single event) the gateway holds to filter it. */
export const MCP_ANSWER_LIMIT = 4 * 1024 * 1024;

/** A JSON-RPC error the agent's MCP client shows as the tool's failure (HTTP 200: the transport worked). */
export function rpcError(id: unknown, message: string, reason: string) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code: -32001, message, data: { reason, by: 'Do Not Believe gateway' } },
  };
}

/** Tool arguments for the audit log: values cut to 200 characters, at most 20 keys and 3 levels (masking happens after), and
 *  4 KB in all: an agent chooses them, and every event is stored and sent on. */
export function clipArgs(v: unknown): unknown {
  const clipped = clip(v);
  const size = JSON.stringify(clipped)?.length ?? 0;
  if (size <= 4096 || clipped === null || typeof clipped !== 'object') return clipped;
  const out: Record<string, unknown> = {};
  let left = 4096;
  for (const [k, x] of Object.entries(clipped)) {
    left -= JSON.stringify(x)?.length ?? 0;
    out[k] = left > 0 ? x : '[…]';
  }
  return out;
}
function clip(v: unknown, depth = 0): unknown {
  if (typeof v === 'string') return v.length > 200 ? `${v.slice(0, 200)}…` : v;
  if (v === null || typeof v !== 'object') return v;
  if (depth >= 3) return '[…]';
  if (Array.isArray(v)) return v.slice(0, 20).map((x) => clip(x, depth + 1));
  return Object.fromEntries(
    Object.entries(v)
      .slice(0, 20)
      .map(([k, x]) => [k.slice(0, 60), clip(x, depth + 1)]),
  );
}

// SSE lines end in CRLF, LF or a lone CR; a blank line ends an event.
const LINE_END = /\r\n|\r(?!\n)|\n/;

/** Rewrites one Server-Sent Event: its data, if it is a tools/list answer, keeps only the allowed tools. */
function filterEvent(rules: McpRules, event: string): string {
  const lines = event.split(LINE_END);
  const data = lines.filter((l) => l.startsWith('data:')).map((l) => l.slice(l.startsWith('data: ') ? 6 : 5));
  if (!data.length) return event;
  const filtered = filterToolsAnswer(rules, data.join('\n'));
  return [...lines.filter((l) => !l.startsWith('data:')), ...filtered.split('\n').map((l) => `data: ${l}`)].join('\n');
}

/** Splits off the complete events; the rest (an event still arriving) is returned last. `from`: where a new blank line
 *  may start (what was searched before needn't be searched again: a long event in many chunks stays linear). */
function events(text: string, final: boolean, from = 0): { done: [string, string][]; rest: string } {
  const done: [string, string][] = [];
  let start = 0;
  let m: RegExpExecArray | null;
  const re = /(?:\r\n|\r(?!\n)|\n)(?:\r\n|\r(?!\n)|\n)/g;
  re.lastIndex = from; // a new one per call: lastIndex is its state
  while ((m = re.exec(text))) {
    const end = m.index + m[0].length;
    // A CR at the very end may be the first half of a CRLF still on its way: wait for the next chunk.
    if (!final && end === text.length && text.endsWith('\r')) break;
    done.push([text.slice(start, m.index), m[0]]);
    start = end;
  }
  return { done, rest: text.slice(start) };
}

/** A whole event stream at once (the buffered data path). */
export function filterSseText(rules: McpRules, text: string): string {
  // Readers skip a byte order mark at the start (as in sseFilter below): left there, it would hide the first `data:` from us.
  const { done, rest } = events(text.replace(/^\uFEFF/, ''), true);
  return (
    done.map(([e, sep]) => (e ? filterEvent(rules, e) : e) + sep).join('') + (rest ? filterEvent(rules, rest) : '')
  );
}

/** The same, as events arrive (the streaming data path). An event larger than the limit ends the stream. */
export function sseFilter(rules: McpRules): Transform {
  let held = '';
  let begun = false;
  const utf8 = new StringDecoder('utf8'); // a character split across chunks stays whole
  /** Readers of event streams skip a byte order mark at the start; left there, it would hide the first `data:` from us. */
  const next = (t: string) => {
    if (begun || !t) return t;
    begun = true;
    return t.replace(/^\uFEFF/, '');
  };
  return new Transform({
    transform(chunk: Buffer, _e, done) {
      // A blank line is at most 4 characters: one that ends in the new chunk starts no earlier than 3 before it.
      const { done: ready, rest } = events(held + next(utf8.write(chunk)), false, Math.max(0, held.length - 3));
      for (const [e, sep] of ready) this.push((e ? filterEvent(rules, e) : e) + sep);
      held = rest;
      done(held.length > MCP_ANSWER_LIMIT ? new Error('an event from the MCP server is too large to check') : null);
    },
    flush(done) {
      held += utf8.end();
      if (held) this.push(filterEvent(rules, held));
      done();
    },
  });
}
