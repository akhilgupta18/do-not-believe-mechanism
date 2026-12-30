import { EventEmitter } from 'node:events';
import { Duplex } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import pg from 'pg';
import ssh2 from 'ssh2';
import type { WebSocket } from 'ws';
import { z } from 'zod';
import { keepAlive } from '@dnb/shared/keepalive';
import { closeReason, waitForSocket } from '../streams.ts';
import { FLAG, mysqlRun, mysqlSignIn, packet } from './mysqlClient.ts';
import { stopStatement } from './mysqlGateway.ts';
import { CANCEL_REQUEST, firstMessage as startMessage } from './postgresClient.ts';

/**
 * A terminal and a SQL page in the browser, for apps DNB signs in to. The browser gets no way of its own to the app: here is
 * a client program that goes through the same tunnel as everybody else's (routes/tunnel.ts), so the same checks, recording,
 * watching and limits hold.
 */

/** Both ends of a WebSocket in memory: the tunnel has this one, the client program here has `client`. As on a real
 * line, nothing arrives while the other side is still speaking: SSH programs lose their place otherwise. */
export class InnerSocket extends EventEmitter {
  readonly OPEN = 1;
  readyState = 1;
  isPaused = false;
  reason = '';
  readonly client: Duplex;
  private held?: () => void;
  private onTheWay = 0;
  constructor() {
    super();
    this.client = new Duplex({
      allowHalfOpen: false,
      read: () => undefined,
      write: (d: Buffer, _enc, cb) => {
        setImmediate(() => {
          if (this.readyState === 1) this.emit('message', d);
          if (this.isPaused) this.held = cb;
          else cb();
        });
      },
      final: (cb) => {
        this.gone(1000);
        cb();
      },
      destroy: (e, cb) => {
        this.gone(1000);
        cb(e);
      },
    });
    this.client.on('error', () => undefined);
  }
  get bufferedAmount() {
    return this.onTheWay + this.client.readableLength;
  }
  send(d: Buffer) {
    if (this.readyState !== 1) return;
    this.onTheWay += d.length;
    setImmediate(() => {
      this.onTheWay -= d.length;
      if (!this.client.destroyed) this.client.push(d);
    });
  }
  pause() {
    this.isPaused = true;
  }
  resume() {
    this.isPaused = false;
    const cb = this.held;
    this.held = undefined;
    cb?.();
  }
  /** A question (whenTaken) is answered once everything before it was read; a sign of life at once. */
  ping(question?: string) {
    if (question === undefined) {
      setImmediate(() => this.emit('pong', ''));
      return;
    }
    const t = setInterval(() => {
      if (this.readyState !== 1 || !this.bufferedAmount) {
        clearInterval(t);
        this.emit('pong', question);
      }
    }, 10);
    t.unref();
  }
  terminate() {
    this.close(1006, 'the connection was lost');
  }
  close(code = 1000, reason = '') {
    if (this.readyState !== 1) return;
    this.reason = reason;
    this.gone(code);
    setImmediate(() => {
      if (!this.client.destroyed) this.client.push(null);
    });
  }
  private gone(code: number) {
    if (this.readyState !== 1) return;
    this.readyState = 3;
    setImmediate(() => {
      this.resume();
      this.emit('close', code);
    });
  }
}

export const MAX_ROWS = 1000;
const MAX_CELL = 10_000;
const MAX_RESULT = 4 * 1024 * 1024;
const MAX_SQL = 500_000;
const size = { cols: z.number().int().min(1).max(500), rows: z.number().int().min(1).max(200) };
export const hello = z
  .object({
    ticket: z.string().max(100),
    login: z.string().max(100).optional(),
    database: z.string().max(63).optional(),
    cols: size.cols.default(80),
    rows: size.rows.default(24),
  })
  .strict();
const fromBrowser = z.discriminatedUnion('t', [
  z.object({ t: z.literal('resize'), ...size }).strict(),
  z.object({ t: z.literal('query'), sql: z.string().min(1).max(MAX_SQL) }).strict(),
  z.object({ t: z.literal('cancel') }).strict(),
]);
type FromBrowser = z.infer<typeof fromBrowser>;
const parse = (d: Buffer): FromBrowser | undefined => {
  try {
    return fromBrowser.safeParse(JSON.parse(d.toString('utf8'))).data;
  } catch {
    return undefined;
  }
};

/** The browser's first message; nothing else is accepted before it, and it has 10 seconds. */
export function firstMessage(ws: WebSocket): Promise<z.infer<typeof hello>> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('nothing was said')), 10_000);
    ws.once('close', () => {
      clearTimeout(t);
      reject(new Error('gone'));
    });
    ws.once('message', (d: Buffer, binary: boolean) => {
      clearTimeout(t);
      ws.pause(); // what follows waits until somebody listens
      try {
        if (binary) throw new Error('not text');
        resolve(hello.parse(JSON.parse(d.toString('utf8'))));
      } catch {
        reject(new Error('not understood'));
      }
    });
  });
}

/** Reading again, or the browser's answer to the goodbye would never be seen. */
export const hangUp = (ws: WebSocket, code: number, reason: string) => {
  ws.resume();
  ws.close(code, closeReason(reason));
};

export interface BrowserConsole {
  ws: WebSocket;
  owner: string;
  start: z.infer<typeof hello>;
  /** A new connection through the tunnel. */ connect: () => InnerSocket;
}
const speaker = (ws: WebSocket) => {
  let over = false;
  const say = (m: Record<string, unknown>) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(m));
  };
  return {
    say,
    end: (reason: string) => {
      if (over) return;
      over = true;
      say({ t: 'end', reason });
      hangUp(ws, 1000, reason);
    },
  };
};

export function terminal(o: BrowserConsole) {
  const { ws } = o;
  const { say, end } = speaker(ws);
  keepAlive(ws);
  const inner = o.connect();
  const client = new ssh2.Client();
  let shell: ssh2.ClientChannel | undefined;
  const drain = new EventEmitter();
  const show = (d: Buffer) => {
    if (ws.readyState !== ws.OPEN) return;
    ws.send(d);
    if (ws.bufferedAmount >= 4 * 1024 * 1024) {
      shell?.pause();
      waitForSocket(ws, drain);
    }
  };
  drain.on('drain', () => shell?.resume());
  const words = new StringDecoder('utf8');
  client.on('banner', (text) => show(Buffer.from(text)));
  client.on('error', () => undefined); // 'close' follows
  client.on('close', () => end(inner.reason || 'The connection was closed.'));
  client.on('ready', () =>
    client.shell({ term: 'xterm-256color', cols: o.start.cols, rows: o.start.rows }, (e, ch) => {
      if (e) {
        end('The server refused a terminal.');
        client.end();
        return;
      }
      shell = ch;
      say({ t: 'ready' });
      ch.on('data', show);
      ch.stderr.on('data', show);
      ch.on('error', () => undefined);
      ch.on('drain', () => ws.resume());
      ch.on('close', () => {
        end('The session has ended.');
        client.end();
      });
      ws.resume();
    }),
  );
  ws.on('message', (d: Buffer, binary: boolean) => {
    if (binary) {
      const text = words.write(d);
      if (text && shell?.writable && !shell.write(text)) ws.pause();
      return;
    }
    const m = parse(d);
    if (m?.t === 'resize') shell?.setWindow(m.rows, m.cols, 0, 0);
  });
  ws.on('close', () => {
    client.end();
    inner.client.destroy();
  });
  // Its other end is this very process: there is no key to compare.
  client.connect({
    sock: inner.client,
    username: o.start.login ?? '',
    authHandler: ['none'],
    hostVerifier: () => true,
    readyTimeout: 20_000,
  });
}

/** pg wants a net.Socket; this is one that is connected already. */
const asSocket = (d: Duplex) =>
  Object.assign(d, {
    setNoDelay: () => d,
    setKeepAlive: () => d,
    ref: () => d,
    unref: () => d,
    connect: () => {
      setImmediate(() => d.emit('connect'));
      return d;
    },
  });

interface Fields {
  name: string;
}
interface PgResult {
  command: string | null;
  rowCount: number | null;
  fields: Fields[];
}
interface PgQuery extends EventEmitter {
  submit: (c: unknown) => void;
}

interface Shown {
  rows: (string | null)[][];
  more: boolean;
}
/** What of a result goes to the browser: the first rows, and of long values the beginning. */
function limit() {
  let bytes = 0;
  return (s: Shown, row: (string | null)[]) => {
    if (s.rows.length >= MAX_ROWS || bytes > MAX_RESULT) {
      s.more = true;
      return;
    }
    s.rows.push(
      row.map((v) => {
        const cell = v !== null && v.length > MAX_CELL ? `${v.slice(0, MAX_CELL)}…` : v;
        bytes += cell?.length ?? 4;
        return cell;
      }),
    );
  };
}
interface Database {
  connect: () => Promise<unknown>;
  run: (sql: string) => Promise<object[]>;
  cancel: () => void;
  close: () => void;
}

export function sqlPage(o: BrowserConsole, kind: 'postgres' | 'mysql') {
  const { ws } = o;
  const { say, end } = speaker(ws);
  keepAlive(ws);
  const inner = o.connect();
  let busy = false;
  let ready = false;
  const over = () => end(inner.reason || 'The connection was closed.');
  const db = (kind === 'mysql' ? mysql : postgres)(o, inner, over);
  const run = async (sql: string) => {
    busy = true;
    try {
      say({ t: 'done', results: await db.run(sql) });
    } catch (e) {
      const { message, hint, position } = e as Error & { hint?: string; position?: string };
      say({ t: 'error', message, ...(hint ? { hint } : {}), ...(position ? { position: Number(position) } : {}) });
    } finally {
      busy = false;
    }
  };
  ws.on('message', (d: Buffer, binary: boolean) => {
    const m = binary ? undefined : parse(d);
    if (m?.t === 'cancel' && busy) db.cancel();
    if (m?.t !== 'query' || !ready) return;
    if (busy) say({ t: 'error', message: 'The last statement is still running.', busy: true });
    else void run(m.sql);
  });
  ws.on('close', () => {
    db.close();
    inner.client.destroy();
  });
  ws.resume();
  db.connect().then(
    () => {
      ready = true;
      say({ t: 'ready' });
    },
    (e: Error) => end(inner.reason || e.message.replace(/^dnb: /, '')),
  );
}

function postgres(o: BrowserConsole, inner: InnerSocket, over: () => void): Database {
  const client = new pg.Client({
    stream: () => asSocket(inner.client),
    user: 'browser',
    password: '',
    ...(o.start.database ? { database: o.start.database } : {}),
    application_name: 'DNB in the browser',
  } as pg.ClientConfig);
  client.on('error', () => undefined);
  client.on('end', over);
  return {
    connect: () => client.connect(),
    run: (sql) =>
      new Promise((resolve, reject) => {
        const seen = new Map<PgResult, Shown>();
        const add = limit();
        const Query = pg.Query as unknown as new (c: object) => PgQuery;
        // As text, as the database shows it: no date or number changes on the way.
        const q = new Query({ text: sql, rowMode: 'array', types: { getTypeParser: () => (v: string) => v } });
        // With a listener of our own pg keeps no rows, however many there are.
        q.on('row', (row: (string | null)[], r: PgResult) => {
          let s = seen.get(r);
          if (!s) seen.set(r, (s = { rows: [], more: false }));
          add(s, row);
        });
        q.on('error', reject);
        q.on('end', (all: PgResult | PgResult[]) =>
          resolve(
            [all].flat().map((r) => ({
              command: r.command ?? '',
              count: r.rowCount,
              columns: r.fields.map((f) => f.name),
              ...(seen.get(r) ?? { rows: [], more: false }),
            })),
          ),
        );
        client.query(q as unknown as pg.Query);
      }),
    cancel: () => {
      const c = client as unknown as { processID: number; secretKey: number };
      const key = Buffer.alloc(8);
      key.writeInt32BE(c.processID, 0);
      key.writeInt32BE(c.secretKey, 4);
      // Not ended by us: the tunnel may not be open yet, and nobody opens one for a program that has gone.
      const line = o.connect().client;
      line.resume();
      line.write(startMessage(CANCEL_REQUEST, key));
    },
    close: () => void client.end().catch(() => undefined),
  };
}

function mysql(o: BrowserConsole, inner: InnerSocket, over: () => void): Database {
  const c = inner.client;
  let thread = 0;
  c.on('close', over);
  return {
    connect: async () => {
      thread = (
        await mysqlSignIn(
          c,
          '',
          { tls: 'off' },
          {
            user: 'browser',
            password: '',
            database: o.start.database,
            flags: FLAG.MULTI_RESULTS | FLAG.MULTI_STATEMENTS,
          },
        )
      ).greeting.thread;
    },
    run: async (sql) => {
      const shown: Shown[] = [];
      const add = limit();
      const results = await mysqlRun(c, sql, (row, i) => add((shown[i] ??= { rows: [], more: false }), row));
      return results.map((r, i) => ({
        command: r.columns.length ? 'Result' : 'OK',
        ...r,
        ...(shown[i] ?? { rows: [], more: false }),
      }));
    },
    cancel: () => void stopStatement(o.owner, thread).catch(() => undefined),
    close: () => {
      if (c.writable) c.write(packet(0, Buffer.from([1])));
    },
  };
}
