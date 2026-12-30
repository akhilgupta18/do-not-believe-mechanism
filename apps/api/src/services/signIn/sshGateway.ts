import { StringDecoder } from 'node:string_decoder';
import type { Duplex } from 'node:stream';
import ssh2, {
  type Client,
  type ClientChannel,
  type Connection,
  type PseudoTtyInfo,
  type ServerChannel,
  type Session,
} from 'ssh2';
import { TunnelSocket } from '../webStream.ts';
import type { CleanUp, GateContext } from './gateway.ts';
import type { Recorder } from './recorder.ts';
import type { SshSecret, SshSettings } from './settings.ts';
import { keyFromPem, opensshPrivateKey } from './sshCert.ts';
import { sshSignIn, SshSignInError } from './sshClient.ts';

/**
 * An SSH server for the person's program (the tunnel already knows who they are, so it asks for nothing), and an SSH client
 * to the real server. Terminals, commands and SFTP go through; port, agent and X11 forwarding don't: they would lead past
 * the one app the person may open.
 *
 * Recorded: what a terminal showed, but not what was typed (passwords); of a command without a terminal also its input,
 * because nothing shows it; of SFTP only that it was used and how much was copied.
 */
/** A command without a terminal may copy gigabytes: this much of each direction is recorded, and then that it was cut. */
export const COMMAND_BYTES = 1024 * 1024;
const MAX_ENV = 64;
const MAX_CHANNELS = 32; // at the same time, on one connection

type Kind = 'shell' | 'exec' | 'subsystem';
const wordsFor = (e: unknown) => {
  if (e instanceof SshSignInError && e.kind === 'host_key')
    return "This server's identity changed, so DNB did not connect. Tell your administrator.";
  if (e instanceof SshSignInError && e.kind === 'refused')
    return 'The server did not accept DNB. Tell your administrator.';
  return 'The server could not be reached.';
};

export function sshGateway(ctx: GateContext, settings: SshSettings, secret: SshSecret): CleanUp {
  const { recorder } = ctx;
  let upstream: Client | undefined;
  let channels = 0;
  let open = 0;
  let over = false;
  const server = new ssh2.Server({
    hostKeys: [opensshPrivateKey(keyFromPem(secret.gateway))],
    ident: 'DNB',
    ...(recorder
      ? {
          banner: `Do Not Believe: this session on ${ctx.appName.replace(/\p{Cc}/gu, ' ')} is recorded${ctx.watched ? ' and watched' : ''}.\r\n`,
        }
      : {}),
  });

  server.on('connection', (conn: Connection) => {
    let login = '';
    let signedIn: Promise<Client> | undefined;
    conn.on('error', () => undefined); // 'close' follows
    conn.on('close', () => ctx.finish('the connection was closed'));
    conn.on('authentication', (a) => {
      if (a.method === 'none') {
        login = a.username;
        a.accept();
      } else a.reject(['none']);
    });
    const connect = async () => {
      await recorder?.setLogin(login);
      const c = await sshSignIn(new TunnelSocket(ctx.watched ? ctx.open : async () => ctx.stream), {
        ca: keyFromPem(secret.ca),
        login,
        keyId: `dnb:${ctx.actorLabel}${recorder ? `:${recorder.id}` : ''}`,
        hostKey: settings.hostKey,
      });
      if (over) {
        c.end();
        throw new Error('the connection was closed');
      }
      upstream = c;
      c.on('close', () => conn.end());
      return c;
    };
    conn.on('ready', () => {
      conn.on('session', (accept, reject) => {
        if (open >= MAX_CHANNELS) {
          reject();
          return;
        }
        open++;
        const id = ++channels;
        let counted = true;
        const closed = () => {
          if (counted) {
            counted = false;
            open--;
          }
        };
        const serverFor = async (say: (text: string) => void) => {
          if (!settings.logins.includes(login))
            return Promise.reject(new Error(`You can sign in here as: ${settings.logins.join(', ')} (ssh <name>@…).`));
          if (ctx.watched && !signedIn) {
            say('Waiting for somebody to watch this session…');
            await ctx.watched();
          }
          signedIn ??= connect().catch((e: unknown) => {
            ctx.problem((e as Error).message);
            throw new Error(wordsFor(e));
          });
          return signedIn;
        };
        relay(accept(), id, serverFor, recorder, closed);
      });
    });
  });
  server.injectSocket(ctx.local as unknown as import('node:net').Socket);
  return () => {
    over = true;
    upstream?.end();
  };
}

/** One terminal, command or SFTP connection. */
function relay(
  session: Session,
  id: number,
  serverFor: (say: (text: string) => void) => Promise<Client>,
  recorder: Recorder | undefined,
  closed: () => void,
) {
  session.on('close', closed);
  let pty: PseudoTtyInfo | undefined;
  const env: Record<string, string> = {};
  let up: ClientChannel | undefined;
  let started = false;
  session.on('pty', (accept, reject, info) => {
    // Once it runs, it has a terminal or not: with one, what is typed is not recorded, because the output shows it.
    if (started) {
      reject?.();
      return;
    }
    pty = info;
    accept?.();
  });
  session.on('env', (accept, _reject, info) => {
    if (Object.keys(env).length < MAX_ENV) env[info.key] = info.val;
    accept?.();
  });
  session.on('window-change', (accept, _reject, w) => {
    if (pty) Object.assign(pty, w);
    up?.setWindow(w.rows, w.cols, w.height, w.width);
    recorder?.add('resize', { c: id, cols: w.cols, rows: w.rows });
    accept?.();
  });
  session.on('signal', (accept, _reject, s) => {
    up?.signal(s.name);
    accept?.();
  });

  // Accepted at once: programs send their input without waiting for the answer.
  const begin = (kind: Kind, what: string, ch: ServerChannel) => {
    started = true;
    ch.on('error', () => undefined);
    ch.on('close', closed);
    recorder?.add('start', {
      c: id,
      kind,
      ...(what ? { command: what } : {}),
      ...(pty ? { cols: pty.cols, rows: pty.rows } : {}),
    });
    serverFor((text) => {
      if (!ch.destroyed) ch.stderr.write(`dnb: ${text}\r\n`);
    })
      .then((client) =>
        openOn(client, kind, what, pty, env, (c) => {
          up = c;
          if (ch.destroyed) {
            c.destroy();
            return;
          }
          if (recorder) record(recorder, id, ch, c, { terminal: !!pty, files: kind === 'subsystem' });
          join(ch, c, (code, signal) => recorder?.add('exit', { c: id, code, ...(signal ? { signal } : {}) }));
        }),
      )
      .catch((e: unknown) => {
        if (ch.destroyed) return;
        const message = (e as Error).message;
        recorder?.add('refused', { c: id, message });
        ch.stderr.write(`dnb: ${message}\r\n`);
        ch.exit(255);
        ch.end();
        ch.close();
      });
  };
  session.on('shell', (accept) => begin('shell', '', accept()));
  session.on('exec', (accept, _reject, info) => begin('exec', info.command, accept()));
  session.on('subsystem', (accept, reject, info) => {
    if (info.name === 'sftp') begin('subsystem', 'sftp', accept());
    else reject?.();
  });
}

/** `opened` runs at once, not after a promise: the exit code of a quick command comes in the same moment, and only once. */
function openOn(
  client: Client,
  kind: Kind,
  what: string,
  pty: PseudoTtyInfo | undefined,
  env: Record<string, string>,
  opened: (c: ClientChannel) => void,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const done = (e: Error | undefined, c: ClientChannel) => {
      if (e) {
        reject(new Error('The server refused this.'));
        return;
      }
      opened(c);
      resolve();
    };
    // ssh2 waits forever for the answers to an empty environment.
    const withEnv = Object.keys(env).length ? { env } : {};
    if (kind === 'shell') client.shell((pty ?? false) as PseudoTtyInfo, withEnv, done);
    else if (kind === 'exec') client.exec(what, { ...withEnv, ...(pty ? { pty } : {}) }, done);
    else client.subsys(what, done);
  });
}

function join(ch: ServerChannel, up: ClientChannel, exited: (code: number | null, signal?: string) => void) {
  up.on('error', () => undefined);
  up.on('exit', (code: number | null, signal?: string, core?: boolean, text?: string) => {
    exited(code, signal);
    if (ch.destroyed) return;
    if (code === null && signal) ch.exit(signal.replace(/^SIG/, ''), !!core, text ?? '');
    else ch.exit(code ?? 0);
  });
  // The end of the output does not end the channel: ssh2 would close it, and an exit code that comes after it would be lost.
  ch.pipe(up);
  up.pipe(ch, { end: false });
  up.stderr.pipe(ch.stderr, { end: false });
  up.on('close', () => {
    if (ch.writableFinished) ch.close();
    else {
      ch.once('finish', () => ch.close());
      ch.end();
    }
  });
  ch.on('close', () => up.close());
}

function record(
  recorder: Recorder,
  id: number,
  ch: ServerChannel,
  up: ClientChannel,
  o: { terminal: boolean; files: boolean },
) {
  const tap = (from: Duplex | NodeJS.ReadableStream, k: 'in' | 'out' | 'err') => {
    const text = new StringDecoder('utf8');
    let n = 0;
    let cut = false;
    from.on('data', (d: Buffer) => {
      n += d.length;
      if (o.files || cut) return;
      if (!o.terminal && n > COMMAND_BYTES) {
        cut = true;
        recorder.partial();
        recorder.add('cut', { c: id, of: k });
        return;
      }
      const s = text.write(d);
      if (s) recorder.add(k, { c: id, d: s });
    });
    return () => n;
  };
  const sent = o.terminal ? undefined : tap(ch, 'in');
  const got = tap(up, 'out');
  tap(up.stderr, 'err');
  up.on('close', () => recorder.add('end', { c: id, bytesOut: got(), ...(sent ? { bytesIn: sent() } : {}) }));
}
