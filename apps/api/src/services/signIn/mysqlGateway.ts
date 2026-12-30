import { randomBytes, randomInt } from 'node:crypto';
import { pipeline, Transform, type Duplex, type TransformCallback } from 'node:stream';
import { TunnelSocket } from '../webStream.ts';
import type { CleanUp, GateContext } from './gateway.ts';
import {
  errorOf,
  errorPacket,
  Fields,
  FLAG,
  greet,
  type Hello,
  MysqlError,
  mysqlRun,
  mysqlSignIn,
  okPacket,
  packet,
  readHello,
  takePacket,
} from './mysqlClient.ts';
import { ANSWER_MS, textOf, within } from './postgresClient.ts';
import type { DatabaseSettings } from './settings.ts';

/**
 * MySQL and MariaDB, as for PostgreSQL: every connection gets a database user of its own, made with the management account
 * and given the role the administrator chose. As soon as it is signed in the user is locked, so nobody can sign in with it
 * again; afterwards it is removed. The person's program signs in to DNB with any name and no password.
 *
 * Recorded: every statement and how it began to answer. Not recorded: values of prepared statements, results.
 */
export const MAX_STATEMENT = 16 * 1024 * 1024 - 2;
const TMP = 'dnb_tmp_';
const STALE_SECONDS = 24 * 3600;

/** What programs may use. Left out on purpose: TLS and compression (the tunnel has TLS), files of the person's computer, and what changes how statements are sent. */
const OFFERED =
  FLAG.LONG_PASSWORD |
  FLAG.FOUND_ROWS |
  FLAG.LONG_FLAG |
  FLAG.WITH_DB |
  FLAG.IGNORE_SPACE |
  FLAG.PROTOCOL_41 |
  FLAG.INTERACTIVE |
  FLAG.IGNORE_SIGPIPE |
  FLAG.TRANSACTIONS |
  FLAG.SECURE |
  FLAG.MULTI_STATEMENTS |
  FLAG.MULTI_RESULTS |
  FLAG.PS_MULTI_RESULTS |
  FLAG.PLUGIN_AUTH |
  FLAG.CONNECT_ATTRS |
  FLAG.AUTH_LENENC |
  FLAG.SESSION_TRACK |
  FLAG.NO_EOF;
/** Of these the database must know too: both sides of the gateway speak alike. */
const PASSED =
  FLAG.FOUND_ROWS |
  FLAG.LONG_FLAG |
  FLAG.IGNORE_SPACE |
  FLAG.INTERACTIVE |
  FLAG.MULTI_STATEMENTS |
  FLAG.MULTI_RESULTS |
  FLAG.PS_MULTI_RESULTS |
  FLAG.SESSION_TRACK |
  FLAG.NO_EOF;

const quote = (s: string) => {
  if (s.includes('\0')) throw new MysqlError('a name contains a zero byte');
  return `'${s.replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
};
/** How a user signs in: said each time, since MariaDB's default, and that of some MySQL servers, is the old way with SHA-1. */
const identified = (mariadb: boolean, password: string) =>
  mariadb
    ? `IDENTIFIED VIA ed25519 USING PASSWORD(${quote(password)})`
    : `IDENTIFIED WITH caching_sha2_password BY ${quote(password)}`;
const newPassword = () => randomBytes(24).toString('base64url'); // 32 characters, as ed25519 needs
const PLUGIN_MISSING = 1524;
const seconds = () => Math.floor(Date.now() / 1000);
/** At most 32 characters. The time says which ones were left behind. */
export const temporaryMysqlName = (label: string, now = seconds()) =>
  `${TMP}${now.toString(16).padStart(8, '0')}${randomBytes(3).toString('hex')}_${label
    .split('@')[0]!
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .slice(0, 9)}`;
export const isStale = (name: string, now = seconds()) => {
  const m = /^dnb_tmp_([0-9a-f]{8})[0-9a-f]{6}_/.exec(name);
  return !!m && Number.parseInt(m[1]!, 16) < now - STALE_SECONDS;
};

export class MysqlUsers {
  private readonly open: () => Promise<Duplex>;
  private readonly host: string;
  private readonly s: DatabaseSettings;
  private readonly password: string;
  constructor(o: { open: () => Promise<Duplex>; host: string; settings: DatabaseSettings; password: string }) {
    this.open = o.open;
    this.host = o.host;
    this.s = o.settings;
    this.password = o.password;
  }
  async with<T>(
    fn: (
      run: (sql: string) => Promise<(string | null)[][]>,
      server: { mariadb: boolean; version: string; flags: number; charset: number },
    ) => Promise<T>,
  ): Promise<T> {
    const raw = await this.open();
    const work = async () => {
      const { c, greeting } = await mysqlSignIn(raw, this.host, this.s, { user: this.s.user, password: this.password });
      // Backslashes and quotes mean the same whatever the server's settings are.
      const run = async (sql: string) => {
        const rows: (string | null)[][] = [];
        await mysqlRun(c, sql, (r) => rows.push(r));
        return rows;
      };
      await run(`SET SESSION sql_mode = ''`);
      const out = await fn(run, greeting);
      c.end(packet(0, Buffer.from([1])));
      return out;
    };
    try {
      return await within(work(), () => raw.destroy());
    } catch (e) {
      raw.destroy();
      throw e;
    }
  }
  /** Made, and signed in by `use`; then locked. */
  create<T>(
    label: string,
    use: (
      user: string,
      password: string,
      server: { mariadb: boolean; version: string; flags: number; charset: number },
    ) => Promise<T>,
  ): Promise<{ user: string; out: T }> {
    return this.with(async (run, server) => {
      const names = await run(`SELECT User FROM mysql.user WHERE User LIKE 'dnb\\\\_tmp\\\\_%' LIMIT 1000`).catch(
        () => [],
      );
      for (const [name] of names.filter(([n]) => n && isStale(n)).slice(0, 20))
        await run(`DROP USER IF EXISTS ${quote(name!)}@'%'`).catch(() => undefined);
      const user = temporaryMysqlName(label);
      const who = `${quote(user)}@'%'`;
      const password = newPassword();
      await run(`CREATE USER ${who} ${identified(server.mariadb, password)}`).catch((e: MysqlError) => {
        throw e.code === PLUGIN_MISSING && server.mariadb
          ? new MysqlError(
              "the database needs its ed25519 plugin: run INSTALL SONAME 'auth_ed25519' there once",
              e.code,
            )
          : e;
      });
      try {
        await run(`GRANT ${quote(this.s.role)} TO ${who}`);
        if (!server.mariadb) await run(`SET DEFAULT ROLE ${quote(this.s.role)} TO ${who}`);
        const out = await use(user, password, server);
        await run(`ALTER USER ${who} ACCOUNT LOCK`);
        return { user, out };
      } catch (e) {
        await run(`DROP USER IF EXISTS ${who}`).catch(() => undefined);
        throw e;
      }
    });
  }
  remove(user: string) {
    return this.with((run) => run(`DROP USER IF EXISTS ${quote(user)}@'%'`));
  }
  /** Everyone may stop their own statements, and nobody else's: so DNB signs in as that user once more. */
  kill(user: string, thread: number, statementOnly: boolean) {
    return this.with(async (run, server) => {
      const who = `${quote(user)}@'%'`;
      const password = newPassword();
      await run(`ALTER USER ${who} ${identified(server.mariadb, password)} ACCOUNT UNLOCK`);
      try {
        const raw = await this.open();
        const stop = async () => {
          const { c } = await mysqlSignIn(raw, this.host, this.s, { user, password });
          await mysqlRun(c, `KILL ${statementOnly ? 'QUERY' : 'CONNECTION'} ${thread}`);
        };
        try {
          await within(stop(), () => raw.destroy(), ANSWER_MS / 2);
        } finally {
          raw.destroy();
        }
      } finally {
        await run(`ALTER USER ${who} ACCOUNT LOCK`);
      }
    });
  }
}

const COM: Record<number, 'quiet' | 'plain'> = {
  1: 'quiet',
  2: 'plain',
  3: 'plain',
  4: 'plain',
  9: 'plain',
  0x0c: 'plain',
  0x0e: 'plain',
  0x16: 'plain',
  0x17: 'plain',
  0x18: 'quiet',
  0x19: 'quiet',
  0x1a: 'plain',
  0x1b: 'plain',
  0x1c: 'plain',
  0x1f: 'plain',
  0xfa: 'plain',
};
export interface Asked {
  code: number;
  answered: boolean;
}

/**
 * What the person's program asks for. A command goes on only when all of it is here and was looked at, so nothing reaches
 * the database that is not recorded first. `seen` returns false to keep a command back.
 */
export class CommandTap extends Transform {
  private parts: Buffer[] = [];
  private have = 0;
  private more = false;
  private readonly seen: (code: number, body: Buffer) => boolean;
  constructor(seen: (code: number, body: Buffer) => boolean) {
    super();
    this.seen = seen;
  }
  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback) {
    this.parts.push(chunk);
    this.have += chunk.length;
    try {
      this.look();
    } catch (e) {
      cb(e as Error);
      return;
    }
    cb();
  }
  private look() {
    while (this.have >= 4) {
      // Put together once if the length itself came in pieces, not again with every further piece of a long statement.
      if (this.parts[0]!.length < 4) this.parts = [Buffer.concat(this.parts)];
      const n = this.parts[0]!.readUIntLE(0, 3);
      if (this.have < n + 4) return;
      const all = this.parts.length === 1 ? this.parts[0]! : Buffer.concat(this.parts);
      const one = all.subarray(0, n + 4);
      const rest = all.subarray(n + 4);
      this.parts = rest.length ? [rest] : [];
      this.have = rest.length;
      const going = this.more;
      this.more = n === 0xffffff;
      if (going) {
        this.push(one);
        continue;
      } // the rest of a long one: values, no statement
      if (one[3] !== 0 || !n) throw new MysqlError('not a MySQL command');
      const code = one[4]!;
      if (!COM[code]) throw new MysqlError('this command is not available through DNB');
      if (this.more && (code === 3 || code === 0x16)) throw new MysqlError('a statement is too long to be recorded');
      if (this.seen(code, one.subarray(5))) this.push(one);
    }
  }
}
/**
 * The first message of each answer: how it went. Messages are numbered from 1 in each answer, and after 255 comes 0 again: so number 1
 * also comes in the middle of a long answer. There the message before it had number 0, and was no end of an answer.
 */
export class AnswerTap extends Transform {
  private inside = false;
  private zero: Buffer[] | null = null;
  private head = Buffer.alloc(0);
  private left = 0;
  private kept: Buffer[] | null = null;
  private want = 0;
  private readonly expected: () => boolean;
  private readonly seen: (body: Buffer) => void;
  constructor(expected: () => boolean, seen: (body: Buffer) => void) {
    super();
    this.expected = expected;
    this.seen = seen;
  }
  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback) {
    let at = 0;
    while (at < chunk.length) {
      if (this.head.length < 4) {
        const part = chunk.subarray(at, at + 4 - this.head.length);
        at += part.length;
        this.head = Buffer.concat([this.head, part]);
        if (this.head.length < 4) break;
        this.left = this.head.readUIntLE(0, 3);
        this.kept = this.head[3] === 1 && !this.inside && this.expected() ? [] : null;
        this.want = 8192;
        this.zero = this.head[3] === 0 ? [] : null;
        this.inside = false;
      }
      const part = chunk.subarray(at, at + this.left);
      at += part.length;
      this.left -= part.length;
      if (this.kept && this.want > 0) {
        const p = part.subarray(0, this.want);
        this.kept.push(p);
        this.want -= p.length;
      }
      if (this.zero && this.want > 0) {
        this.zero.push(part.subarray(0, 64));
        this.want -= part.length;
      }
      if (!this.left) {
        this.head = Buffer.alloc(0);
        try {
          if (this.zero) this.inside = !endOfAnswer(Buffer.concat(this.zero));
          if (this.kept) this.seen(Buffer.concat(this.kept));
        } catch (e) {
          cb(e as Error);
          return;
        }
        this.zero = null;
        this.kept = null;
      }
    }
    cb(null, chunk);
  }
}
const MORE_RESULTS = 8;
/** An error, or the end of a result with no other one behind it. A row never starts with these bytes (0xfe: only one of 16 MB). */
function endOfAnswer(b: Buffer): boolean {
  if (b[0] === 0xff) return true;
  if (b[0] !== 0xfe) return false;
  if (b.length === 5) return !(b.readUInt16LE(3) & MORE_RESULTS);
  const f = new Fields(b, 1); // the newer kind: changed rows, last number, status
  f.size();
  f.size();
  return !(f.int(2) & MORE_RESULTS);
}
/** Only short statements are looked at: a statement may have 16 MB, and a pattern must not have to search that. */
const KILL = /^KILL\s+(?:(QUERY|CONNECTION)\s+)?(\d{1,10})$/i;
export const killOf = (sql: string) => (sql.length > 200 ? null : KILL.exec(sql.trim().replace(/;$/, '').trim()));
/** Running connections on this replica, by the number their program was told: so that Ctrl-C (another connection that says KILL QUERY) works. */
const running = new Map<string, (statementOnly: boolean) => Promise<void>>();
/** For the page in the browser, which runs here as well. */
export const stopStatement = async (owner: string, thread: number) => {
  await running.get(`${owner}|${thread}`)?.(true);
};
const THREADS = 0x80000000; // ours are above, so they are never taken for one of the database's

export function mysqlGateway(ctx: GateContext, settings: DatabaseSettings, password: string): CleanUp {
  const { local, recorder } = ctx;
  let first = !ctx.watched;
  const waiting: number[] = []; // commands without an answer yet
  /** What can't be recorded any more doesn't go on to the database. */
  const keep = (k: string, d: Record<string, unknown>) => {
    if (recorder && !recorder.add(k, d)) throw new MysqlError('the recording has ended');
  };
  /** The connection that is open already, and then new ones. */
  const connection = async () => {
    if (!first) return new TunnelSocket(ctx.open);
    first = false;
    return new TunnelSocket(async () => ctx.stream);
  };
  const users = new MysqlUsers({ open: connection, host: ctx.host, settings, password });
  const thread = THREADS + randomInt(0x7fffffff);
  const key = (n: number) => `${ctx.owner}|${n}`;
  let user = '';
  let real = 0;
  let app: Duplex | undefined;
  let over = false;
  let left = false;
  let seq = 0;
  let state = '';

  const signIn = async (
    name: string,
    pw: string,
    server: { mariadb: boolean; version: string; flags: number; charset: number },
  ) => {
    user = name;
    local.write(
      greet({
        version: server.version,
        thread,
        flags: (server.flags & OFFERED) >>> 0,
        charset: server.charset,
        nonce: randomBytes(20).map((b) => b & 0x7f || 1) as Buffer,
      }),
    );
    const m = await takePacket(local, 1024 * 1024);
    const hello: Hello = readHello(m.body);
    seq = m.seq + 1;
    state = 'HY000';
    const signed = await mysqlSignIn(await connection(), ctx.host, settings, {
      user: name,
      password: pw,
      flags: (hello.flags & PASSED & server.flags) >>> 0,
      charset: hello.charset,
      maxPacket: hello.maxPacket,
    });
    app = signed.c;
    real = signed.greeting.thread;
    return { hello, mariadb: server.mariadb };
  };
  /** Before the program has the connection: `mysqlRun` reads answers as without NO_EOF, which makes no difference for these. */
  const prepare = async (c: Duplex, mariadb: boolean, database: string) => {
    if (mariadb) await mysqlRun(c, `SET ROLE ${quote(settings.role)}`);
    if (!database) return;
    c.write(packet(0, Buffer.concat([Buffer.from([2]), Buffer.from(database)])));
    const answer = (await takePacket(c)).body;
    if (answer[0] === 0xff) {
      const e = errorOf(answer);
      throw Object.assign(new MysqlError(e.message, e.code), { forThem: true });
    }
  };

  const run = async () => {
    await ctx.watched?.();
    let ready: { hello: Hello; mariadb: boolean };
    let database: string;
    try {
      ({ out: ready } = await users.create(ctx.actorLabel, signIn));
      if (over) throw new MysqlError('the connection was closed');
      database = ready.hello.database || settings.database;
      await recorder?.setLogin(database);
      await prepare(app!, ready.mariadb, database);
    } catch (e) {
      if (!over && !(e as { forThem?: boolean }).forThem) ctx.problem((e as Error).message);
      throw (e as { forThem?: boolean }).forThem
        ? e
        : new MysqlError('the database could not be opened. Tell your administrator.');
    }
    recorder?.add('start', { database, user });
    if (ready.hello.answered && ready.hello.plugin === 'caching_sha2_password')
      local.write(packet(seq++, Buffer.from([1, 3]))); // a program with a password waits for this
    local.write(okPacket(seq));
    running.set(key(thread), (statementOnly) => users.kill(user, real, statementOnly));

    const asked = (code: number, body: Buffer) => {
      if (code === 1) left = true;
      if (code === 3) {
        const sql = textOf(body);
        const kill = killOf(sql);
        const stop = kill && running.get(key(Number(kill[2])));
        keep('query', { sql });
        if (stop) {
          stop(kill[1]?.toUpperCase() === 'QUERY').then(
            () => local.write(okPacket(1)),
            () => local.write(errorPacket(1, 1094, 'HY000', 'dnb: the statement could not be stopped')),
          );
          return false;
        }
      } else if (code === 0x16) keep('prepare', { name: '', sql: textOf(body) });
      else if (code === 2) keep('query', { sql: `USE ${textOf(body)}` });
      else if (code === 0x17 || code === 0xfa)
        keep('run', { name: `#${body.length >= 4 ? body.readUInt32LE(0) : '?'}` });
      else if (code === 0x0c) keep('query', { sql: `KILL ${body.length >= 4 ? body.readUInt32LE(0) : ''}` });
      if (COM[code] === 'plain') waiting.push(code);
      return true;
    };
    const answered = (b: Buffer) => {
      const code = waiting.shift();
      if (b[0] === 0xff) {
        const e = errorOf(b);
        recorder?.add('error', { code: String(e.code), message: e.message });
        return;
      }
      if (code === 0x16 && b.length >= 5) recorder?.add('done', { tag: `Prepared as #${b.readUInt32LE(1)}` });
      else if ((code === 3 || code === 0x17 || code === 0xfa) && b.length) {
        if (b[0] === 0) {
          const n = new Fields(b, 1).size() ?? 0;
          recorder?.add('done', { tag: `OK, ${n} ${n === 1 ? 'row' : 'rows'} changed` });
        } else recorder?.add('done', { tag: 'Rows' });
      }
    };
    const done = (e?: Error | null) => {
      if (e instanceof MysqlError && !local.destroyed) local.write(errorPacket(1, 1105, 'HY000', `dnb: ${e.message}`));
      ctx.finish(e instanceof MysqlError ? e.message : 'the database connection ended');
    };
    const down = new AnswerTap(() => waiting.length > 0, answered);
    pipeline(local, new CommandTap(asked), app!, (e) => {
      if (e) done(e);
    });
    down.on('data', (d: Buffer) => {
      if (!local.write(d)) {
        down.pause();
        local.once('drain', () => down.resume());
      }
    });
    pipeline(app!, down, done);
  };
  run().catch((e: unknown) => {
    const m = e instanceof MysqlError ? e : new MysqlError((e as Error).message);
    if (!local.destroyed) local.write(errorPacket(seq, m.code || 1105, state, `dnb: ${m.message}`));
    ctx.finish(m.message);
  });

  return async () => {
    over = true;
    running.delete(key(thread));
    try {
      // Otherwise the database goes on with a long statement of someone who has left, or must stop.
      if (user && real && (!left || waiting.length)) await users.kill(user, real, false).catch(() => undefined);
      app?.destroy();
      if (user) await users.remove(user);
    } catch (e) {
      ctx.problem(`the temporary user ${user} could not be removed: ${(e as Error).message}`);
    }
  };
}
