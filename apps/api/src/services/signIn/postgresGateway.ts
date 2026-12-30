import { randomBytes } from 'node:crypto';
import { pipeline, Transform, type Duplex, type TransformCallback } from 'node:stream';
import { TunnelSocket } from '../webStream.ts';
import type { CleanUp, GateContext } from './gateway.ts';
import {
  CANCEL_REQUEST,
  cstrings,
  errorFields,
  GSS_REQUEST,
  literal,
  message,
  PostgresAdmin,
  PostgresError,
  postgresSignIn,
  scramVerifier,
  sendCancel,
  SSL_REQUEST,
  take,
  textOf,
  within,
} from './postgresClient.ts';
import type { Recorder } from './recorder.ts';
import type { DatabaseSettings } from './settings.ts';

/**
 * PostgreSQL: every connection gets a database user of its own. It is made with the management account, belongs to the role
 * the administrator chose, can sign in for 5 minutes and once, and is removed afterwards. The person's program signs in to
 * DNB with any name and no password (the tunnel already knows who they are), and never sees a real one.
 *
 * Recorded: every statement and how it ended. Not recorded: values given to prepared statements, results, COPY data.
 */
export const LOGIN_MINUTES = 5;
/** Text of one statement. A longer one can't be recorded whole, so it isn't sent. */
export const MAX_STATEMENT = 16 * 1024 * 1024;
const MAX_STARTUP = 10_000;
const TMP = 'dnb_tmp_';

/** Looks at the messages passing by; the bytes stay as they are. `keep`: how much of a message of this type it wants to see. */
export class MessageTap extends Transform {
  private readonly head = Buffer.alloc(5);
  private headLen = 0;
  private left = 0;
  private kept: Buffer[] = [];
  private want = 0;
  private size = 0;
  private readonly keep: (type: string) => number;
  private readonly seen: (type: string, body: Buffer, size: number) => void;
  constructor(keep: (type: string) => number, seen: (type: string, body: Buffer, size: number) => void) {
    super();
    this.keep = keep;
    this.seen = seen;
  }
  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback) {
    try {
      this.look(chunk);
    } catch (e) {
      cb(e as Error);
      return;
    }
    cb(null, chunk);
  }
  private look(chunk: Buffer) {
    let at = 0;
    while (at < chunk.length) {
      if (this.headLen < 5) {
        this.head[this.headLen++] = chunk[at++]!;
        if (this.headLen < 5) continue;
        this.size = this.head.readUInt32BE(1) - 4;
        if (this.size < 0) throw new PostgresError('not a PostgreSQL message');
        this.left = this.size;
        this.kept = [];
        this.want = Math.min(this.size, this.keep(this.type()));
      }
      const part = chunk.subarray(at, at + this.left);
      if (this.want > 0 && part.length) {
        const p = part.subarray(0, this.want);
        this.kept.push(p);
        this.want -= p.length;
      }
      at += part.length;
      this.left -= part.length;
      if (!this.left) {
        this.headLen = 0;
        if (this.keep(this.type())) this.seen(this.type(), Buffer.concat(this.kept), this.size);
        this.kept = [];
      }
    }
  }
  private type() {
    return String.fromCharCode(this.head[0]!);
  }
}
const untilZero = (b: Buffer, from = 0) => {
  const end = b.indexOf(0, from);
  const to = end < 0 ? b.length : end;
  return { text: textOf(b.subarray(from, to)), next: to + 1 };
};

/**
 * What the person's program asks for, as recorded events. Every statement that is prepared is recorded when it is sent, and
 * every run with the name it was prepared under: which text a name stands for is not guessed here, because the database may
 * have refused one of two statements with the same name.
 */
const MAX_NAMES = 64 * 1024;
export function statements(add: (k: string, data: Record<string, unknown>) => void) {
  const keep = (type: string) => ({ Q: MAX_STATEMENT, P: MAX_STATEMENT, B: MAX_NAMES, F: 4 })[type] ?? 0;
  const seen = (type: string, body: Buffer, size: number) => {
    if ((type === 'Q' || type === 'P') && size > MAX_STATEMENT)
      throw new PostgresError('a statement is too long to be recorded');
    if (type === 'Q') add('query', { sql: untilZero(body).text });
    else if (type === 'P') {
      const name = untilZero(body);
      add('prepare', { name: name.text, sql: untilZero(body, name.next).text });
    } else if (type === 'B') {
      const name = untilZero(body, untilZero(body).next);
      if (name.next > body.length) throw new PostgresError('the name of a statement is too long to be recorded');
      add('run', { name: name.text });
    } else if (type === 'F' && body.length === 4)
      add('query', { sql: `(function call, object ${body.readUInt32BE(0)})` });
  };
  return { keep, seen };
}

export const temporaryName = (label: string) =>
  `${TMP}${randomBytes(6).toString('hex')}_${label
    .split('@')[0]!
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .slice(0, 30)}`;
/** Runs in the database with its own quoting (format) and its own clock. */
const doFormat = (template: string, ...args: string[]) =>
  `EXECUTE format(${literal(template)}${args.map((a) => `, ${a}`).join('')});`;
const block = (body: string) => {
  const tag = `$dnb_${randomBytes(6).toString('hex')}$`;
  return `DO ${tag} BEGIN ${body} END ${tag}`;
};

export class TemporaryUsers {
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
  private async with<T>(database: string, fn: (a: PostgresAdmin) => Promise<T>): Promise<T> {
    const raw = await this.open();
    const work = async () => {
      const admin = new PostgresAdmin(
        await postgresSignIn(raw, this.host, this.s, {
          user: this.s.user,
          password: this.password,
          database,
          params: { application_name: 'dnb', search_path: 'pg_catalog' },
        }),
      );
      const out = await fn(admin);
      admin.close();
      return out;
    };
    try {
      return await within(work(), () => raw.destroy());
    } catch (e) {
      raw.destroy();
      throw e;
    }
  }
  async create(label: string, database: string): Promise<{ user: string; password: string }> {
    const user = temporaryName(label);
    const password = randomBytes(24).toString('base64url');
    const verifier = await scramVerifier(password);
    await this.with(database, async (a) => {
      await this.removeStale(a);
      await a.run(
        block(
          [
            doFormat(
              'CREATE ROLE %I LOGIN CONNECTION LIMIT 1 PASSWORD %L VALID UNTIL %L IN ROLE %I',
              literal(user),
              literal(verifier),
              `now() + interval '${LOGIN_MINUTES} minutes'`,
              literal(this.s.role),
            ),
            // What they create belongs to the role, not to a user that is about to go.
            doFormat('ALTER ROLE %I SET role TO %L', literal(user), literal(this.s.role)),
          ].join(' '),
        ),
      );
    });
    return { user, password };
  }
  /** `working`: their connection may still be at a statement (or have the next one already). Closing it stops neither, so the database ends it. */
  remove(user: string, database: string, working = false): Promise<void> {
    return this.with(database, async (a) => {
      if (working)
        await a
          .run(
            block(
              `IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = ${literal(user)}) THEN ${doFormat('GRANT %I TO CURRENT_USER', literal(user))} PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = ${literal(user)}; END IF;`,
            ),
          )
          .catch(() => undefined);
      await this.drop(a, user);
    });
  }
  private async drop(a: PostgresAdmin, user: string) {
    const drop = block(doFormat('DROP ROLE IF EXISTS %I', literal(user)));
    try {
      await a.run(drop);
      return;
    } catch (e) {
      if ((e as PostgresError).code !== '2BP01') throw e;
    } // something still belongs to them
    try {
      await a.run(
        block(
          [
            doFormat('GRANT %I TO CURRENT_USER', literal(user)),
            doFormat('REASSIGN OWNED BY %I TO %I', literal(user), literal(this.s.role)),
            doFormat('DROP OWNED BY %I', literal(user)),
          ].join(' '),
        ),
      );
      await a.run(drop);
    } catch (e) {
      await a.run(block(doFormat('ALTER ROLE %I NOLOGIN', literal(user))));
      throw e;
    }
  }
  /** Left behind when DNB stopped in the middle: past their time, and not connected. */
  private async removeStale(a: PostgresAdmin) {
    const rows = await a.run(
      `SELECT r.rolname FROM pg_roles r WHERE r.rolname ~ '^${TMP}[0-9a-f]{12}_' AND r.rolvaliduntil < now() - interval '1 minute' AND NOT EXISTS (SELECT 1 FROM pg_stat_activity s WHERE s.usename = r.rolname) LIMIT 20`,
    );
    for (const [name] of rows) if (name) await this.drop(a, name).catch(() => undefined);
  }
}

/** What the program asks for first: TLS (not needed here, the tunnel has it), to cancel a statement, or a connection. */
async function readStart(
  local: Duplex,
): Promise<{ cancel: Buffer } | { params: Record<string, string>; minor: number }> {
  for (;;) {
    const n = (await take(local, 4)).readUInt32BE(0);
    if (n < 8 || n > MAX_STARTUP) throw new PostgresError('not a PostgreSQL program');
    const m = await take(local, n - 4);
    const code = m.readUInt32BE(0);
    if (code === SSL_REQUEST || code === GSS_REQUEST) {
      local.write('N');
      continue;
    }
    if (code === CANCEL_REQUEST) return { cancel: m.subarray(4) };
    if (code >>> 16 !== 3) throw new PostgresError('this version of the PostgreSQL protocol is not supported');
    const parts = m.subarray(4).toString('utf8').split('\0');
    const params: Record<string, string> = {};
    for (let i = 0; i + 1 < parts.length && parts[i]; i += 2) params[parts[i]!] = parts[i + 1]!;
    return { params, minor: code & 0xffff };
  }
}
/** Only version 3.0 here: tell a newer program so, and which of its options are not known. */
function negotiate(params: Record<string, string>, minor: number): Buffer | null {
  const unknown = Object.keys(params).filter((k) => k.startsWith('_pq_.'));
  for (const k of unknown) delete params[k];
  if (!minor && !unknown.length) return null;
  const b = Buffer.alloc(8);
  b.writeUInt32BE(0, 0);
  b.writeUInt32BE(unknown.length, 4);
  return message('v', Buffer.concat([b, cstrings(...unknown)]));
}
export const fatal = (text: string) =>
  message('E', Buffer.concat([cstrings('SFATAL', 'VFATAL', 'C28000', `Mdnb: ${text}`), Buffer.from([0])]));

export function postgresGateway(ctx: GateContext, settings: DatabaseSettings, password: string): CleanUp {
  const { local } = ctx;
  let recorder: Recorder | undefined;
  /** What can't be recorded any more doesn't go on to the database. */
  const keep = (k: string, d: Record<string, unknown>) => {
    if (recorder && !recorder.add(k, d)) throw new PostgresError('the recording has ended');
  };
  const connection = async () => new TunnelSocket(ctx.open);
  const users = new TemporaryUsers({ open: connection, host: ctx.host, settings, password });
  let user = '';
  let database = '';
  let cancelKey: Buffer | undefined;
  let app: Duplex | undefined;
  let over = false;
  let open = 0;
  let ran = false; // statements the database has not finished: each ends with one "ready"

  const run = async () => {
    const start = await readStart(local);
    const first = new TunnelSocket(async () => ctx.stream);
    if ('cancel' in start) {
      await sendCancel(first, ctx.host, settings, start.cancel);
      ctx.finish('cancel request sent');
      return;
    }
    recorder = await ctx.record(); // not for a cancel request: that is no session
    if (ctx.watched)
      await ctx.watched().catch((e: Error) => {
        throw new PostgresError(e.message);
      });
    const { params } = start;
    const hello = negotiate(params, start.minor);
    if (params.replication && !/^(false|off|no|0)$/i.test(params.replication))
      throw new PostgresError('replication is not available through DNB');
    const wanted = params.database || settings.database;
    for (const k of ['user', 'database', 'replication']) delete params[k];
    await recorder?.setLogin(wanted);
    let made: { user: string; password: string };
    try {
      made = await users.create(ctx.actorLabel, wanted);
      user = made.user;
      database = wanted;
      if (over) {
        await users.remove(user, database);
        return;
      }
      const raw = ctx.watched ? await connection() : first;
      app = await within(
        postgresSignIn(raw, ctx.host, settings, { user, password: made.password, database, params }),
        () => raw.destroy(),
      );
    } catch (e) {
      ctx.problem((e as Error).message);
      throw new PostgresError(
        (e as PostgresError).code === '3D000'
          ? `database "${wanted}" does not exist`
          : 'the database could not be opened. Tell your administrator.',
      );
    }
    recorder?.add('start', { database, user });
    if (hello) local.write(hello);
    local.write(message('R', Buffer.alloc(4))); // signed in
    const asked = statements(keep);
    const up = new MessageTap(
      (t) => (recorder ? asked.keep(t) : 0) || (t === 'Q' || t === 'S' || t === 'E' || t === 'F' ? 1 : 0),
      (t, b, n) => {
        if (t === 'Q' || t === 'S' || t === 'F')
          open++; // each is answered with one "ready"
        else if (t === 'E') ran = true;
        if (recorder) asked.seen(t, b, n);
      },
    );
    const down = new MessageTap(
      (t) => (({ K: 256, Z: 1, ...(recorder ? { C: 256, E: 8192 } : {}) }) as Record<string, number>)[t] ?? 0,
      (t, b) => {
        if (t === 'K') cancelKey = Buffer.from(b);
        else if (t === 'Z') {
          open = Math.max(0, open - 1);
          if (!open) ran = false;
        } else if (t === 'C') recorder?.add('done', { tag: untilZero(b).text });
        else {
          const f = errorFields(b);
          recorder?.add('error', { code: f.C, message: f.M });
        }
      },
    );
    const done = (e?: Error | null) => {
      if (e instanceof PostgresError && !local.destroyed) local.write(fatal(e.message));
      ctx.finish(e instanceof PostgresError ? e.message : 'the database connection ended');
    };
    pipeline(local, up, app, (e) => {
      if (e) done(e);
    });
    down.on('data', (d: Buffer) => {
      if (!local.write(d)) {
        down.pause();
        local.once('drain', () => down.resume());
      }
    });
    pipeline(app, down, done);
  };
  run().catch((e: unknown) => {
    if (!local.destroyed)
      local.write(fatal(e instanceof PostgresError ? e.message : 'the session could not be started'));
    ctx.finish((e as Error).message);
  });

  return async () => {
    over = true;
    // Otherwise the database goes on with a long statement of someone who has left, or must stop.
    const working = open > 0 || ran;
    if (working && cancelKey)
      await connection()
        .then((c) => sendCancel(c, ctx.host, settings, cancelKey!))
        .catch(() => undefined);
    app?.destroy();
    if (!user) return;
    try {
      await users.remove(user, database, working);
    } catch (e) {
      ctx.problem(`the temporary user ${user} could not be removed: ${(e as Error).message}`);
    }
  };
}
