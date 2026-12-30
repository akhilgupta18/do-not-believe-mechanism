import type { IncomingHttpHeaders, IncomingMessage } from 'node:http';
import type { Socket } from 'node:net';

/**
 * WebSockets of published web apps. The handshake goes through the same checks as any request to the app, and counts as a
 * WRITE: what is said inside a WebSocket can't be judged message by message, so read-only access is not enough.
 * After the app's "101 Switching Protocols" the broker only passes bytes on, and asks again regularly whether the person
 * may still use the app.
 */

/** Open at the same time, per replica: one person. Apart from ordinary requests, which they must not crowd out. */
export const MAX_PERSON_WEBSOCKETS = 100;

/** Is something wrong with this handshake (RFC 6455, 4.2.1)? Said before the app sees anything. */
export function handshakeProblem(method: string, h: IncomingHttpHeaders): string | null {
  if (method !== 'GET' || h['transfer-encoding'] !== undefined || Number(h['content-length'] ?? 0) !== 0)
    return 'A WebSocket starts with a GET request without a body.';
  if (h['sec-websocket-version'] !== '13') return 'Only version 13 of the WebSocket protocol is supported.';
  if (!/^[A-Za-z0-9+/]{22}==$/.test(String(h['sec-websocket-key'] ?? '')))
    return 'The WebSocket key is missing or invalid.';
  return null;
}

/**
 * Browsers send cookies with a WebSocket whichever site opens it, and no CORS check applies: without this, a page on another
 * site (or on another app of the same domain) could use the app as the person. Browsers always name the origin; a program
 * that names none carries no one else's cookies.
 */
export function sameOriginSocket(h: IncomingHttpHeaders, self: string): boolean {
  if (h.origin === undefined) return h['sec-fetch-site'] === undefined;
  return h.origin.toLowerCase() === self.toLowerCase();
}

/** The app's answer as the visitor gets it: only what belongs to the handshake, and the cookies prepared like any other. */
export function switchingProtocols(res: IncomingMessage, cookies: string[]): string {
  const lines = ['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade'];
  for (const k of ['sec-websocket-accept', 'sec-websocket-protocol', 'sec-websocket-extensions']) {
    const v = res.headers[k];
    if (v !== undefined) lines.push(`${k}: ${String(v)}`);
  }
  for (const c of cookies) lines.push(`set-cookie: ${c}`);
  return `${lines.join('\r\n')}\r\n\r\n`;
}

/** Did the app really switch to a WebSocket? */
export const switched = (res: IncomingMessage) =>
  String(res.headers.upgrade ?? '').toLowerCase() === 'websocket' && !!res.headers['sec-websocket-accept'];

/** A frame that only answers the app's ping: the browser sends it by itself, so it doesn't show that anyone is there. */
const isPong = (d: Buffer) => (d[0]! & 0x0f) === 0x0a;

/** Pass bytes both ways until one side ends; the last bytes still reach a slow reader. `used` is told when the visitor sends something. */
export function relay(visitor: Socket, app: Socket, used: () => void) {
  app.removeAllListeners('timeout');
  app.setTimeout(0); // a quiet WebSocket is normal
  visitor.setTimeout(0);
  visitor.setNoDelay(true);
  visitor.setKeepAlive(true, 30_000);
  visitor.on('error', () => app.destroy());
  app.on('error', () => visitor.destroy());
  visitor.on('data', (d: Buffer) => {
    if (!isPong(d)) used();
  });
  visitor.pipe(app);
  app.pipe(visitor);
  visitor.once('end', () => app.destroySoon());
  app.once('end', () => visitor.destroySoon());
  visitor.once('close', () => app.destroy());
  app.once('close', () => visitor.destroySoon());
}
