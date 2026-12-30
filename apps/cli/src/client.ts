import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server, type Socket } from 'node:net';
import WebSocket from 'ws';
import { keepAlive, whenTaken } from '@dnb/shared/keepalive';

/**
 * dnb client library: a portal link with the hash of the client's secret, the code the portal then shows, redeemed
 * together with the secret for a tunnel credential; then the private app on a local port. Every local TCP connection
 * becomes one WebSocket stream to the broker, which re-checks policy and relays through a connector. Nothing listens
 * beyond loopback.
 */

export interface TunnelInfo {
  token: string;
  expiresAt: string;
  app: { alias: string; name: string; type: string; protocol: string };
  /** DNB signs in to the app itself: the person needs no key and no password. */
  signIn?: {
    kind: 'ssh' | 'postgres' | 'mysql' | 'kubernetes';
    recorded: boolean;
    watched?: boolean;
    logins?: string[];
  };
}
/** How to use the app now, when DNB signs in to it. */
export function howToSignIn(info: TunnelInfo, port: number): string[] {
  const s = info.signIn;
  if (!s) return [];
  // The host key belongs to the app, not to the port: ssh would warn about it when another app uses the port next time.
  const line = {
    ssh: `ssh -p ${port} -o HostKeyAlias=dnb-${info.app.alias} ${plain(s.logins?.[0] ?? 'name')}@127.0.0.1`,
    postgres: `psql -h 127.0.0.1 -p ${port}`,
    mysql: `mysql -h 127.0.0.1 -P ${port}`,
    kubernetes: `kubectl --kubeconfig /dev/null --server http://127.0.0.1:${port} get pods`,
  }[s.kind];
  const others = (s.logins ?? []).slice(1).map(plain);
  return [
    `${line}   (DNB signs you in: no key or password needed)`,
    ...(others.length ? [`You can also sign in as: ${others.join(', ')}`] : []),
    ...(s.recorded ? ['This session is recorded.'] : []),
    ...(s.watched ? ['It starts when a colleague watches it: ask someone who may.'] : []),
  ];
}
export interface ServeOptions {
  /** How long to wait for more answers after the local program stopped sending. */
  halfOpenMs?: number;
  url: string;
  token: string | (() => string);
  localPort: number;
  /** A service: which app, and what proves who it is, made anew for each connection. */
  service?: { alias: string; headers: () => Promise<Record<string, string>> };
  host?: string;
  log?: (msg: string) => void;
  onClosed?: (info: { code: number; reason: string }) => void;
}

/** What the control plane sends, without control characters: they could rewrite what the terminal shows. */
export const plain = (s: string) => s.replace(/\p{Cc}+/gu, ' ');

export function checkUrl(url: string): URL {
  const u = new URL(url);
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) {
    throw new Error('The control plane URL must use https:// (plain http is only allowed for localhost development).');
  }
  return u;
}

/** The client's own secret and its hash (as PKCE): only this client can redeem the code shown for its link. */
export function newConnectSecret(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

/** The portal link to open, signed in: it carries only the hash of the secret. */
export async function startLink(url: string, alias: string, challenge: string): Promise<string> {
  const u = checkUrl(url);
  const r = await fetch(new URL(`/api/tunnel/start?alias=${encodeURIComponent(alias)}&challenge=${challenge}`, u));
  const body = (await r.json().catch(() => ({}))) as { url?: string; error?: { message: string } };
  if (!r.ok || !body.url)
    throw new Error(body.error ? plain(body.error.message) : `Could not reach ${u.origin} (HTTP ${r.status})`);
  return plain(body.url);
}

/**
 * `dnb connect <alias>`: the client's secret, the link to open (`show`), the code the person types (`ask`), the tunnel.
 * The secret stays in memory: never written down, never sent before the code.
 */
export async function connect(o: {
  url: string;
  alias: string;
  localPort: number;
  show: (link: string) => void;
  ask: () => Promise<string>;
  log?: (m: string) => void;
}): Promise<{ info: TunnelInfo; server: Server }> {
  const { verifier, challenge } = newConnectSecret();
  // The local port first: a code is good for one use, and a port that is taken must not cost it.
  let token = '';
  const server = await serve({ url: o.url, token: () => token, localPort: o.localPort, log: o.log });
  let info: TunnelInfo;
  try {
    o.show(await startLink(o.url, o.alias, challenge));
    for (let tries = 1; ; tries++) {
      try {
        info = await exchange(o.url, (await o.ask()).trim(), verifier);
        break;
      } catch (e) {
        if (tries >= 3 || !(e instanceof RefusedCode)) throw e;
        o.log?.(e.message);
      } // a typing mistake
    }
  } catch (e) {
    server.close();
    throw e;
  }
  token = info.token;
  if (info.app.alias !== o.alias) o.log?.(`Note: this code is for "${info.app.alias}", not "${o.alias}".`);
  return { info, server };
}

class RefusedCode extends Error {}
export async function exchange(url: string, code: string, verifier: string): Promise<TunnelInfo> {
  const u = checkUrl(url);
  const r = await fetch(new URL('/api/tunnel/exchange', u), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ code, verifier }),
  });
  const body = (await r.json().catch(() => ({}))) as TunnelInfo & { error?: { message: string } };
  if (r.status === 400 && code.replace(/[\s-]/g, '').length !== 10)
    throw new RefusedCode('That is not a complete code. It looks like K7QMD-2XWFA: type it again.');
  if (r.status === 400 || r.status === 401)
    throw new RefusedCode(body.error ? plain(body.error.message) : 'That code was not accepted.');
  if (!r.ok) throw new Error(body.error ? plain(body.error.message) : `Exchange failed (HTTP ${r.status})`);
  return { ...body, app: { ...body.app, alias: plain(body.app.alias), name: plain(body.app.name) } };
}

const CLOSE_MEANING: Record<number, string> = {
  4401: 'Your tunnel credential is no longer valid (session ended or signed out).',
  4403: 'Access was denied by policy.',
  4410: 'Your access session ended.',
  4503: 'The application is unavailable (no connector could reach it).',
  4504: 'The way to the application broke.',
};

export function serve(o: ServeOptions): Promise<Server> {
  const log = o.log ?? (() => undefined);
  const wsUrl = new URL(
    `/api/tunnel/connect${o.service ? `?app=${encodeURIComponent(o.service.alias)}` : ''}`,
    checkUrl(o.url),
  )
    .toString()
    .replace(/^http/, 'ws');
  // A program that has said all it has to say (`nc -N`, some HTTP clients) still waits for the answer: the connection stays
  // open for it until the other side is done, or silent for a while.
  const server = createServer({ allowHalfOpen: true, pauseOnConnect: true }, (sock: Socket) => {
    if (o.service) {
      const early = () => undefined;
      sock.on('error', early);
      o.service.headers().then(
        (h) => {
          if (!sock.destroyed) carry(sock, h);
        },
        (e: Error) => {
          log(e.message);
          sock.resetAndDestroy();
        },
      );
      return;
    }
    const token = typeof o.token === 'function' ? o.token() : o.token;
    if (!token) {
      sock.destroy();
      return;
    } // the code hasn't been typed yet
    carry(sock, { authorization: `Bearer ${token}` });
  });
  const carry = (sock: Socket, headers: Record<string, string>) => {
    let quiet: NodeJS.Timeout | undefined;
    const wait = () => {
      clearTimeout(quiet);
      quiet = setTimeout(() => ws.close(1000), o.halfOpenMs ?? 15_000);
    };
    // What the program sent may still wait for a slow line or a busy app: the end is said only once all of it was taken.
    let ended = false;
    sock.on('end', () => {
      ended = true;
      whenTaken(ws, (taken) => {
        if (sock.destroyed) return;
        if (taken) wait();
        else ws.close(4504);
      });
    });
    sock.pause();
    const ws = new WebSocket(wsUrl, {
      headers,
      handshakeTimeout: 15_000,
      maxPayload: 1024 * 1024,
      perMessageDeflate: false,
    });
    keepAlive(ws);
    ws.on('open', () => {
      sock.on('data', (d) => {
        ws.send(d);
        if (ws.bufferedAmount > 4 * 1024 * 1024) {
          sock.pause();
          const t = setInterval(() => {
            if (ws.readyState !== ws.OPEN || ws.bufferedAmount < 1024 * 1024) {
              clearInterval(t);
              sock.resume();
            }
          }, 20);
        }
      });
      sock.resume();
    });
    ws.on('message', (d) => {
      if (sock.destroyed) return;
      if (quiet) wait();
      if (!sock.write(d as Buffer)) ws.pause?.();
    });
    sock.on('drain', () => ws.resume?.());
    ws.on('close', (code, reasonBuf) => {
      const reason = plain(reasonBuf.toString()) || CLOSE_MEANING[code] || '';
      if (sock.destroyed) {
        o.onClosed?.({ code, reason });
        return;
      } // the program left first: nothing to tell it
      if (code >= 4000) log(`Connection closed: ${CLOSE_MEANING[code] ?? ''} ${reason}`.trim());
      o.onClosed?.({ code, reason });
      if (code === 1006 || code === 4504) {
        log('The connection was lost: what the program received may be incomplete.');
        sock.resetAndDestroy();
        return;
      } // an error for the program too, not a normal end
      sock.destroySoon(); // what we already received still reaches the local program
    });
    ws.on('error', (e) => {
      log(`Tunnel error: ${e.message}`);
      sock.destroy();
    });
    sock.on('error', () => undefined); // 'close' follows
    sock.on('close', () => {
      clearTimeout(quiet);
      quiet = undefined;
      if (ws.readyState === ws.CONNECTING) {
        ws.close(1000);
        return;
      }
      ws.resume?.(); // nobody reads the answer any more, but the news that the upload arrived must come through
      whenTaken(ws, (taken) => {
        if (ws.readyState === ws.OPEN) ws.close(taken && ended ? 1000 : 4504);
      }); // 4504: not all of it, so not a normal end for the app
    });
  };
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(o.localPort, o.host ?? '127.0.0.1', () => resolve(server));
  });
}
