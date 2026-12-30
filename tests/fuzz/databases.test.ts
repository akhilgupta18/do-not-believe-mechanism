/** What programs and database servers send, broken at random: DNB reads PostgreSQL's and MySQL's protocols itself. */
import { duplexPair, type Transform } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  cstrings,
  firstMessage,
  message,
  PostgresError,
  postgresSignIn,
  SSL_REQUEST,
  takeMessage,
  textOf,
} from '../../apps/api/src/services/signIn/postgresClient.ts';
import { MessageTap, statements } from '../../apps/api/src/services/signIn/postgresGateway.ts';
import {
  errorPacket,
  FLAG,
  greet,
  MysqlError,
  mysqlSignIn,
  okPacket,
  packet,
  readGreeting,
  readHello,
  takePacket,
} from '../../apps/api/src/services/signIn/mysqlClient.ts';
import { AnswerTap, CommandTap } from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { attack, broken, type Dice, pieces } from './attack.ts';

const int32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};
/** What comes out of a stream for these pieces, and the error that ended it. */
async function through(t: Transform, parts: Buffer[]): Promise<{ out: Buffer; error: Error | null }> {
  const out: Buffer[] = [];
  t.on('data', (b: Buffer) => out.push(b));
  return new Promise((done) => {
    let over = false;
    const end = (error: Error | null) => {
      if (!over) {
        over = true;
        done({ out: Buffer.concat(out), error });
      }
    };
    t.on('error', end);
    t.on('end', () => end(null));
    for (const p of parts) if (!over) t.write(p);
    t.end();
  });
}
const own = (e: unknown, kinds: (abstract new (...a: never[]) => Error)[]) => {
  if (!kinds.some((k) => e instanceof k)) throw e as Error;
};

const SQL = ['SELECT 1', 'DROP TABLE x; SELECT 2', '', "SELECT 'ü😀'", 'x'.repeat(3000)];
const PG = [
  ...SQL.map((s) => message('Q', cstrings(s))),
  message('P', Buffer.concat([cstrings('s1', 'SELECT $1'), Buffer.from([0, 0])])),
  message('B', Buffer.concat([cstrings('', 's1'), Buffer.alloc(6)])),
  message('F', int32(1598)),
  message('E', Buffer.concat([cstrings(''), int32(0)])),
  message('S', Buffer.alloc(0)),
  message('X', Buffer.alloc(0)),
  message('d', Buffer.from('1,2\n')),
  message('c', Buffer.alloc(0)),
];

/** Another reader of the same bytes, written as plainly as possible: the messages a PostgreSQL server would act on. */
function asServer(b: Buffer): { type: string; body: Buffer }[] {
  const out: { type: string; body: Buffer }[] = [];
  for (let at = 0; at + 5 <= b.length;) {
    const n = b.readUInt32BE(at + 1);
    if (n < 4 || at + 1 + n > b.length) break;
    out.push({ type: String.fromCharCode(b[at]!), body: b.subarray(at + 5, at + 1 + n) });
    at += 1 + n;
  }
  return out;
}
const upToZero = (b: Buffer, from = 0) => {
  const e = b.indexOf(0, from);
  return { text: textOf(b.subarray(from, e < 0 ? b.length : e)), next: e < 0 ? b.length + 1 : e + 1 };
};

describe('PostgreSQL', () => {
  it('a program: every statement that reaches the database was recorded, and nothing is changed on the way', async () => {
    await attack(async (d) => {
      const sent = Buffer.concat(d.some(6, () => (d.chance(0.6) ? d.pick(PG) : broken(d, PG))));
      const kept: [string, Record<string, unknown>][] = [];
      const { keep, seen } = statements((k, data) => {
        kept.push([k, data]);
      });
      const { out, error } = await through(new MessageTap(keep, seen), pieces(d, sent));
      if (error) own(error, [PostgresError]);
      else expect(out.equals(sent)).toBe(true);
      expect(sent.subarray(0, out.length).equals(out)).toBe(true);
      const run = asServer(out).flatMap(({ type, body }) =>
        type === 'Q' ? [upToZero(body).text] : type === 'P' ? [upToZero(body, upToZero(body).next).text] : [],
      );
      expect(
        kept
          .filter(([k]) => k === 'query' || k === 'prepare')
          .map(([, x]) => x.sql)
          .filter((s) => !String(s).startsWith('(function call'))
          .slice(0, error ? run.length : undefined),
      ).toEqual(run); // recorded and then not sent, because something after it was wrong: that is safe
      const named = asServer(out)
        .filter((m) => m.type === 'B')
        .map((m) => upToZero(m.body, upToZero(m.body).next).text);
      expect(
        kept
          .filter(([k]) => k === 'run')
          .map(([, x]) => x.name)
          .slice(0, error ? named.length : undefined),
      ).toEqual(named);
    });
  });
  it('a server: whatever it says to our sign-in ends with an answer or an error of ours, and never hangs', async () => {
    const S = [
      Buffer.from('S'),
      Buffer.from('N'),
      message('R', int32(0)),
      message('R', Buffer.concat([int32(10), cstrings('SCRAM-SHA-256', '')])),
      message('R', Buffer.concat([int32(11), Buffer.from('r=abc,s=QUJD,i=4096')])),
      message('R', Buffer.concat([int32(12), Buffer.from('v=QUJD')])),
      message('R', int32(3)),
      message('E', cstrings('SFATAL', 'C28P01', 'Mno', '')),
      message('S', cstrings('server_version', '18')),
      message('K', Buffer.alloc(8)),
      message('Z', Buffer.from('I')),
      message('v', Buffer.alloc(8)),
    ];
    await attack(
      async (d) => {
        const [ours, server] = duplexPair();
        server.on('error', () => undefined);
        server.resume();
        const answer = Buffer.concat([d.pick(S), ...d.some(5, () => (d.chance(0.7) ? d.pick(S) : broken(d, S)))]);
        const work = postgresSignIn(
          ours,
          'db',
          { tls: d.pick(['off', 'require'] as const) },
          { user: 'u', password: 'p', database: 'x' },
        ).then(
          (c) => {
            c.destroy();
          },
          (e: unknown) => {
            own(e, [PostgresError]);
          },
        );
        for (const p of pieces(d, answer)) server.write(p);
        server.end();
        await work;
        ours.destroy();
      },
      { atLeast: 20 },
    );
  });
  it('reading one message: in pieces or whole, the same', async () => {
    await attack(async (d) => {
      const b = d.chance(0.5) ? broken(d, PG) : d.pick(PG);
      const read = async (parts: Buffer[]) => {
        const [a, z] = duplexPair();
        for (const p of parts) z.write(p);
        z.end();
        try {
          const m = await takeMessage(a);
          return [m.type, m.body.toString('hex')];
        } catch (e) {
          own(e, [PostgresError]);
          return (e as Error).message;
        }
      };
      expect(await read(pieces(d, b))).toEqual(await read([b]));
    });
  });
  it('the first message of a program', () => {
    expect(firstMessage(SSL_REQUEST).length).toBe(8);
  });
});

const u = (n: number, v: number) => {
  const b = Buffer.alloc(n);
  b.writeUIntLE(v, 0, n);
  return b;
};
const command = (code: number, text: string | Buffer) =>
  packet(0, Buffer.concat([Buffer.from([code]), Buffer.from(text as string)]));
const MY = [
  ...SQL.map((s) => command(3, s)),
  command(0x16, 'SELECT ?'),
  command(0x17, Buffer.concat([u(4, 1), Buffer.alloc(5)])),
  command(1, ''),
  command(0x0e, ''),
  command(2, 'shop'),
  command(0x19, u(4, 1)),
  command(0x11, 'root\0'),
  command(0x12, ''),
  command(0x1f, ''),
  command(0x1b, u(2, 0)),
  command(0x04, 't\0'),
];
const GREETING = greet({
  version: '8.4.0',
  thread: 7,
  flags: 0xffffffff & ~FLAG.SSL,
  charset: 45,
  nonce: Buffer.alloc(20, 0x61),
});
const HELLO = packet(
  1,
  Buffer.concat([
    u(4, FLAG.PROTOCOL_41 | FLAG.SECURE | FLAG.PLUGIN_AUTH | FLAG.WITH_DB),
    u(4, 1 << 24),
    Buffer.from([45]),
    Buffer.alloc(23),
    Buffer.from('alice\0'),
    Buffer.from([0]),
    Buffer.from('shop\0mysql_native_password\0'),
  ]),
);

describe('MySQL and MariaDB', () => {
  it('a program: what reaches the database was looked at first, whole, and unchanged', async () => {
    await attack(async (d) => {
      const sent = Buffer.concat(d.some(6, () => (d.chance(0.6) ? d.pick(MY) : broken(d, MY))));
      const looked: string[] = [];
      const back = new Set<number>();
      const { out, error } = await through(
        new CommandTap((code, body) => {
          const go = !d.chance(0.1);
          if (go) looked.push(`${code}:${body.toString('hex')}`);
          else back.add(looked.length);
          return go;
        }),
        pieces(d, sent),
      );
      if (error) own(error, [MysqlError]);
      // The server's side: every packet it gets is one that was looked at, in the same order.
      const got: string[] = [];
      for (let at = 0; at < out.length;) {
        const n = out.readUIntLE(at, 3);
        expect(at + 4 + n).toBeLessThanOrEqual(out.length);
        expect(out[at + 3]).toBe(0);
        got.push(`${out[at + 4]}:${out.subarray(at + 5, at + 4 + n).toString('hex')}`);
        at += 4 + n;
      }
      expect(got).toEqual(looked);
    });
  });
  it('commands that would lead past DNB never get through', async () => {
    await attack(async (d) => {
      const code = d.pick([0x05, 0x06, 0x07, 0x11, 0x12, 0x13, 0x14, 0x15, 0x1d, 0x1e, 0x20, 0xff]);
      const { out, error } = await through(
        new CommandTap(() => true),
        pieces(d, Buffer.concat([d.pick(MY.slice(0, 5)), command(code, d.bytes(d.int(9)))])),
      );
      expect(error).toBeInstanceOf(MysqlError);
      expect(out.includes(Buffer.from([0, 0, code]))).toBe(false);
    });
  });
  it('the answers pass as they are, and the first of each is the same however it was cut', async () => {
    const A = [
      okPacket(1),
      errorPacket(1, 1064, '42000', 'no'),
      packet(1, Buffer.from([2])),
      packet(2, Buffer.from('def')),
      packet(1, Buffer.alloc(9000, 1)),
      packet(1, Buffer.alloc(0)),
    ];
    await attack(async (d) => {
      const b = Buffer.concat(d.some(6, () => (d.chance(0.6) ? d.pick(A) : broken(d, A))));
      const run = async (p: Buffer[]) => {
        const seen: string[] = [];
        const r = await through(
          new AnswerTap(
            () => true,
            (x) => {
              seen.push(x.toString('hex'));
            },
          ),
          p,
        );
        expect(r.error).toBeNull();
        expect(r.out.equals(b)).toBe(true);
        return seen;
      };
      expect(await run(pieces(d, b))).toEqual(await run([b]));
    });
  });
  it("a server's greeting and a program's: read, or refused with an error of ours", async () => {
    await attack((d) => {
      for (const [f, b] of [
        [readGreeting, GREETING],
        [readHello, HELLO],
      ] as const) {
        try {
          f(broken(d, [b.subarray(4)]));
        } catch (e) {
          own(e, [MysqlError]);
        }
      }
    });
  });
  it('a server: whatever it says to our sign-in ends', async () => {
    const S = [
      GREETING,
      okPacket(2),
      errorPacket(2, 1045, '28000', 'denied'),
      packet(2, Buffer.concat([Buffer.from([0xfe]), Buffer.from('caching_sha2_password\0'), Buffer.alloc(21, 1)])),
      packet(4, Buffer.from([1, 3])),
      packet(4, Buffer.from([1, 4])),
      packet(2, Buffer.concat([Buffer.from([0xfe]), Buffer.from('mysql_clear_password\0')])),
      packet(5, Buffer.from('\u0001-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----')),
    ];
    await attack(
      async (d) => {
        const [ours, server] = duplexPair();
        server.on('error', () => undefined);
        server.resume();
        const work = mysqlSignIn(ours, 'db', { tls: 'off', database: '' } as never, { user: 'u', password: 'p' }).then(
          (r) => {
            r.c.destroy();
          },
          (e: unknown) => {
            own(e, [MysqlError, PostgresError]);
          },
        );
        for (const p of pieces(
          d,
          Buffer.concat([
            d.chance(0.8) ? GREETING : broken(d, S),
            ...d.some(4, () => (d.chance(0.6) ? d.pick(S) : broken(d, S))),
          ]),
        ))
          server.write(p);
        server.end();
        await work;
        ours.destroy();
      },
      { atLeast: 20 },
    );
  });
  it("one long message in pieces doesn't cost more than its length", async () => {
    const big = command(3, 'x'.repeat(8 * 1024 * 1024));
    // Compared with itself, not with a clock: put together again with every piece, eight times the length would cost 64 times as much.
    const took = async (part: Buffer) => {
      const began = performance.now();
      const { out } = await through(new CommandTap(() => true), [
        part.subarray(0, 1),
        part.subarray(1, 3),
        ...Array.from({ length: Math.ceil(part.length / 4097) }, (_x, i) =>
          part.subarray(3 + i * 4097, 3 + (i + 1) * 4097),
        ),
      ]);
      expect(out.length).toBe(part.length);
      return performance.now() - began;
    };
    await took(big); // warm
    const small = Math.min(
      ...(await Promise.all([took(command(3, 'x'.repeat(1024 * 1024)))])),
      await took(command(3, 'x'.repeat(1024 * 1024))),
    );
    expect(await took(big)).toBeLessThan(Math.max(small, 5) * 40);
    await attack(async (d) => {
      const [a, z] = duplexPair();
      for (const p of pieces(d, packet(0, d.bytes(d.int(300))))) z.write(p);
      z.end();
      await takePacket(a);
    });
  });
});
