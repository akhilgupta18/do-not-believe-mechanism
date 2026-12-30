import { constants, createHash, createPrivateKey, publicEncrypt, sign } from 'node:crypto';
import type { Duplex } from 'node:stream';
import { overTls, PostgresError, take } from './postgresClient.ts';
import type { DatabaseSettings } from './settings.ts';

/** Just enough of the MySQL protocol (MySQL and MariaDB) to sign in, on either side of it, and to run statements. */
export class MysqlError extends Error {
  readonly code: number;
  constructor(message: string, code = 0) {
    super(message);
    this.code = code;
  }
}
export const FLAG = {
  LONG_PASSWORD: 1,
  FOUND_ROWS: 2,
  LONG_FLAG: 4,
  WITH_DB: 8,
  IGNORE_SPACE: 0x100,
  PROTOCOL_41: 0x200,
  INTERACTIVE: 0x400,
  SSL: 0x800,
  IGNORE_SIGPIPE: 0x1000,
  TRANSACTIONS: 0x2000,
  SECURE: 0x8000,
  MULTI_STATEMENTS: 0x10000,
  MULTI_RESULTS: 0x20000,
  PS_MULTI_RESULTS: 0x40000,
  PLUGIN_AUTH: 0x80000,
  CONNECT_ATTRS: 0x100000,
  AUTH_LENENC: 0x200000,
  SESSION_TRACK: 0x800000,
  NO_EOF: 0x1000000,
} as const;
const NEEDED = FLAG.LONG_PASSWORD | FLAG.PROTOCOL_41 | FLAG.SECURE | FLAG.PLUGIN_AUTH | FLAG.TRANSACTIONS;
export const UTF8 = 45; // utf8mb4_general_ci: MySQL and MariaDB both have it
const WHOLE = 0xffffff; // a packet this long goes on in the next one
const MAX_MESSAGE = 64 * 1024 * 1024;

export async function takePacket(s: Duplex, max = MAX_MESSAGE): Promise<{ seq: number; body: Buffer }> {
  const parts: Buffer[] = [];
  let size = 0;
  for (;;) {
    let h: Buffer;
    try {
      h = await take(s, 4);
    } catch {
      throw new MysqlError('the connection ended');
    }
    const n = h.readUIntLE(0, 3);
    size += n;
    if (size > max) throw new MysqlError('a message is too long');
    try {
      parts.push(await take(s, n));
    } catch {
      throw new MysqlError('the connection ended');
    }
    if (n < WHOLE) return { seq: h[3]!, body: parts.length === 1 ? parts[0]! : Buffer.concat(parts) };
  }
}
export function packet(seq: number, body: Buffer): Buffer {
  const h = Buffer.alloc(4);
  h.writeUIntLE(body.length, 0, 3);
  h[3] = seq & 0xff;
  return Buffer.concat([h, body]);
}
const u = (bytes: number, v: number) => {
  const b = Buffer.alloc(bytes);
  b.writeUIntLE(v, 0, bytes);
  return b;
};
const zero = (s: string) => Buffer.from(`${s}\0`);

/** Reads the fields of one message, one after the other. */
export class Fields {
  private at = 0;
  private readonly b: Buffer;
  constructor(b: Buffer, at = 0) {
    this.b = b;
    this.at = at;
  }
  private need(n: number) {
    if (n < 0 || this.at + n > this.b.length) throw new MysqlError('not a MySQL message');
  }
  int(n: number) {
    this.need(n);
    const v = this.b.readUIntLE(this.at, n);
    this.at += n;
    return v;
  }
  bytes(n: number) {
    this.need(n);
    const v = this.b.subarray(this.at, this.at + n);
    this.at += n;
    return v;
  }
  text() {
    const end = this.b.indexOf(0, this.at);
    const to = end < 0 ? this.b.length : end;
    const v = this.b.toString('utf8', this.at, to);
    this.at = to + 1;
    return v;
  }
  /** A number of 1 to 9 bytes; null: the NULL of a row. */
  size(): number | null {
    const first = this.int(1);
    if (first < 0xfb) return first;
    if (first === 0xfb) return null;
    if (first === 0xfc) return this.int(2);
    if (first === 0xfd) return this.int(3);
    this.need(8);
    const v = this.b.readBigUInt64LE(this.at);
    this.at += 8;
    return Number(v);
  }
  sized() {
    const n = this.size();
    return n === null ? null : this.bytes(n);
  }
  get left() {
    return Math.max(0, this.b.length - this.at);
  }
}

export function errorOf(body: Buffer): MysqlError {
  const text = body.toString('utf8', 3);
  return new MysqlError(text.startsWith('#') ? text.slice(6) : text, body.length > 2 ? body.readUInt16LE(1) : 0);
}
export const errorPacket = (seq: number, code: number, state: string, message: string) =>
  packet(
    seq,
    Buffer.concat([Buffer.from([0xff]), u(2, code), Buffer.from(state ? `#${state}` : ''), Buffer.from(message)]),
  );
export const okPacket = (seq: number) => packet(seq, Buffer.from([0, 0, 0, 2, 0, 0, 0]));

export interface Greeting {
  version: string;
  thread: number;
  flags: number;
  charset: number;
  nonce: Buffer;
  plugin: string;
  mariadb: boolean;
}
export function readGreeting(body: Buffer): Greeting {
  if (body[0] === 0xff) throw errorOf(body);
  const f = new Fields(body);
  if (f.int(1) !== 10) throw new MysqlError('not a MySQL server');
  const version = f.text();
  const thread = f.int(4);
  const first = Buffer.from(f.bytes(8));
  f.int(1);
  let flags = f.int(2);
  const charset = f.int(1);
  f.int(2);
  flags = (flags + f.int(2) * 0x10000) >>> 0;
  const len = f.int(1);
  f.bytes(10);
  const rest = Buffer.from(f.bytes(Math.max(13, len - 8)));
  return {
    version,
    thread,
    flags,
    charset,
    nonce: Buffer.concat([first, rest]).subarray(0, 20),
    plugin: f.text(),
    mariadb: /mariadb/i.test(version),
  };
}
/** What DNB says to the person's program. */
export function greet(g: Pick<Greeting, 'version' | 'thread' | 'flags' | 'charset' | 'nonce'>): Buffer {
  return packet(
    0,
    Buffer.concat([
      Buffer.from([10]),
      zero(g.version),
      u(4, g.thread),
      g.nonce.subarray(0, 8),
      Buffer.from([0]),
      u(2, g.flags & 0xffff),
      Buffer.from([g.charset]),
      u(2, 2),
      u(2, g.flags >>> 16),
      Buffer.from([21]),
      Buffer.alloc(10),
      g.nonce.subarray(8, 20),
      Buffer.from([0]),
      zero('caching_sha2_password'),
    ]),
  );
}
export interface Hello {
  flags: number;
  maxPacket: number;
  charset: number;
  user: string;
  database: string;
  plugin: string;
  answered: boolean;
}
/** `answered`: with a password. Without one, some programs send nothing and others a zero byte. */
export function readHello(body: Buffer): Hello {
  const f = new Fields(body);
  const flags = f.int(4);
  if (!(flags & FLAG.PROTOCOL_41)) throw new MysqlError('this program is too old');
  if (flags & FLAG.SSL) throw new MysqlError('DNB offers no TLS here: the tunnel has it already');
  const maxPacket = f.int(4);
  const charset = f.int(1);
  f.bytes(23);
  const user = f.text();
  const answer = flags & FLAG.AUTH_LENENC ? f.sized() : flags & FLAG.SECURE ? f.bytes(f.int(1)) : Buffer.from(f.text());
  return {
    flags,
    maxPacket,
    charset,
    user,
    answered: (answer?.length ?? 0) > 1,
    database: flags & FLAG.WITH_DB ? f.text() : '',
    plugin: flags & FLAG.PLUGIN_AUTH && f.left ? f.text() : '',
  };
}

const hash = (alg: string, ...d: Buffer[]) => {
  const h = createHash(alg);
  for (const x of d) h.update(x);
  return h.digest();
};
const xor = (a: Buffer, b: Buffer) => Buffer.from(a.map((x, i) => x ^ b[i % b.length]!));
const sealed = (key: Buffer, secret: Buffer) => {
  try {
    return publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING }, secret);
  } catch {
    throw new MysqlError("the database sent a key that can't be used");
  }
};
/** An Ed25519 key is 32 bytes and then these in front (PKCS#8). */
const ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
/**
 * The ways to answer the database's question, and how long the question is. MySQL's own, and MariaDB's. The older mysql_native_password
 * is left out on purpose: it rests on SHA-1.
 */
const ANSWER: Record<string, { asks: number; answer: (password: string, nonce: Buffer) => Buffer } | undefined> = {
  caching_sha2_password: {
    asks: 20,
    answer: (p, n) => {
      /* eslint-disable sonarjs/hashing -- this is how MySQL's sign-in works; the password is 24 random bytes, or the administrator's */
      const once = hash('sha256', Buffer.from(p));
      return xor(once, hash('sha256', hash('sha256', once), n));
      /* eslint-enable sonarjs/hashing */
    },
  },
  // MariaDB takes the password itself for the key, so a standard signature needs one of exactly that length.
  client_ed25519: {
    asks: 32,
    answer: (p, n) => {
      const key = Buffer.from(p);
      if (key.length !== 32)
        throw new MysqlError(
          "for MariaDB, the management account's password must be exactly 32 characters long (openssl rand -base64 24 makes one)",
        );
      return sign(null, n, createPrivateKey({ key: Buffer.concat([ED25519, key]), format: 'der', type: 'pkcs8' }));
    },
  },
};

export interface Login {
  user: string;
  password: string;
  database?: string;
  flags?: number;
  charset?: number;
  maxPacket?: number;
}
export interface SignedIn {
  c: Duplex;
  greeting: Greeting;
}
/** Signed in. The password itself is only ever sent through TLS, or encrypted with the server's own key. */
export async function mysqlSignIn(
  raw: Duplex,
  host: string,
  s: Pick<DatabaseSettings, 'tls' | 'ca'>,
  l: Login,
): Promise<SignedIn> {
  let c = raw;
  const greeting = readGreeting((await takePacket(c)).body);
  let seq = 1;
  let { nonce } = greeting;
  const flags = ((l.flags ?? FLAG.MULTI_RESULTS) | NEEDED | (l.database ? FLAG.WITH_DB : 0)) >>> 0;
  const start = (f: number) =>
    Buffer.concat([u(4, f), u(4, l.maxPacket ?? MAX_MESSAGE), Buffer.from([l.charset ?? UTF8]), Buffer.alloc(23)]);
  let sent = flags;
  if (s.tls !== 'off') {
    if (!(greeting.flags & FLAG.SSL)) throw new MysqlError('the database offers no TLS, but this app requires it');
    sent = (flags | FLAG.SSL) >>> 0;
    c.write(packet(seq++, start(sent)));
    try {
      c = await overTls(raw, host, s);
    } catch (e) {
      throw new MysqlError((e as PostgresError).message);
    }
  }
  // Where the account needs another way, the server asks again.
  let plugin = 'caching_sha2_password';
  const answer = l.password ? ANSWER[plugin]!.answer(l.password, nonce) : Buffer.alloc(0);
  c.write(
    packet(
      seq,
      Buffer.concat([
        start(sent),
        zero(l.user),
        Buffer.from([answer.length]),
        answer,
        ...(l.database ? [zero(l.database)] : []),
        zero(plugin),
      ]),
    ),
  );
  for (;;) {
    const m = await takePacket(c);
    const kind = m.body[0];
    seq = m.seq + 1;
    if (kind === 0) return { c, greeting };
    if (kind === 0xff) throw errorOf(m.body);
    if (kind === 0xfe) {
      const f = new Fields(m.body, 1);
      plugin = f.text();
      const how = Object.hasOwn(ANSWER, plugin) ? ANSWER[plugin] : undefined;
      nonce = Buffer.from(f.bytes(Math.min(how?.asks ?? 0, f.left)));
      if (!how || nonce.length !== how.asks)
        throw new MysqlError(
          `the database asks for the password in a way DNB does not support (${plugin.slice(0, 60)}): the account must use ${
            greeting.mariadb ? 'ed25519' : 'caching_sha2_password'
          }`,
        );
      c.write(packet(seq, how.answer(l.password, nonce)));
    } else if (kind === 1 && plugin === 'caching_sha2_password') {
      if (m.body[1] === 3) continue; // it knew the password already
      if (m.body[1] === 4)
        c.write(packet(seq, s.tls === 'off' ? Buffer.from([2]) : zero(l.password))); // the whole password, please; without TLS: first your key
      else if (s.tls === 'off' && m.body.includes('BEGIN PUBLIC KEY'))
        c.write(packet(seq, sealed(m.body.subarray(1), xor(zero(l.password), nonce))));
      else throw new MysqlError('unexpected answer while signing in');
    } else throw new MysqlError('unexpected answer while signing in');
  }
}

export interface MysqlResult {
  columns: string[];
  count: number | null;
}
/** Runs statements (several, if the connection allows it). Text values; `row` sees each row, and nothing is kept here. */
export async function mysqlRun(
  c: Duplex,
  sql: string,
  row: (values: (string | null)[], result: number) => void = () => undefined,
): Promise<MysqlResult[]> {
  c.write(packet(0, Buffer.concat([Buffer.from([3]), Buffer.from(sql)])));
  const results: MysqlResult[] = [];
  for (;;) {
    const first = (await takePacket(c)).body;
    let status: number;
    if (first[0] === 0xff) throw errorOf(first);
    if (first[0] === 0) {
      const f = new Fields(first, 1);
      const count = f.size();
      f.size();
      status = f.int(2);
      results.push({ columns: [], count });
    } else {
      const n = new Fields(first).size() ?? 0;
      const r: MysqlResult = { columns: [], count: 0 };
      const at = results.push(r) - 1;
      for (let i = 0; i < n; i++) {
        const f = new Fields((await takePacket(c)).body);
        for (let k = 0; k < 4; k++) f.sized();
        r.columns.push(f.sized()?.toString('utf8') ?? '');
      }
      await takePacket(c); // the end of the columns
      for (;;) {
        const b = (await takePacket(c)).body;
        if (b[0] === 0xff) throw errorOf(b);
        if (b[0] === 0xfe && b.length < 9) {
          status = b.readUInt16LE(3);
          break;
        }
        const f = new Fields(b);
        const values: (string | null)[] = [];
        for (let i = 0; i < n; i++) values.push(f.sized()?.toString('utf8') ?? null);
        r.count!++;
        row(values, at);
      }
    }
    if (!(status & 8)) return results; // no more results
  }
}
