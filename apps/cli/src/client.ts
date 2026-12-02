import { createServer, type Server, type Socket } from 'node:net';
import WebSocket from 'ws';

/**
 * dnb client library: exchange a portal connect code for a tunnel credential, then expose the
 * private app on a local port. Every local TCP connection becomes one WebSocket stream to the
 * broker, which re-checks policy and relays through a connector. Nothing listens beyond loopback.
 */

export interface TunnelInfo { token: string; expiresAt: string; app: { alias: string; name: string; type: string; protocol: string } }
export interface ServeOptions {
  url: string; token: string; localPort: number; host?: string;
  log?: (msg: string) => void;
  onClosed?: (info: { code: number; reason: string }) => void;
}

export function checkUrl(url: string): URL {
  const u = new URL(url);
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) {
    throw new Error('The control plane URL must use https:// (plain http is only allowed for localhost development).');
  }
  return u;
}

export async function exchange(url: string, code: string): Promise<TunnelInfo> {
  const u = checkUrl(url);
  const r = await fetch(new URL('/api/tunnel/exchange', u), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
  const body = await r.json().catch(() => ({})) as TunnelInfo & { error?: { message: string } };
  if (!r.ok) throw new Error(body.error?.message ?? `Exchange failed (HTTP ${r.status})`);
  return body;
}

const CLOSE_MEANING: Record<number, string> = {
  4401: 'Your tunnel credential is no longer valid (session ended or signed out).',
  4403: 'Access was denied by policy.',
  4410: 'Your access session ended.',
  4503: 'The application is unavailable (no connector could reach it).',
};

export function serve(o: ServeOptions): Promise<Server> {
  const log = o.log ?? (() => undefined);
  const wsUrl = new URL('/api/tunnel/connect', checkUrl(o.url)).toString().replace(/^http/, 'ws');
  const server = createServer((sock: Socket) => {
    sock.pause();
    const ws = new WebSocket(wsUrl, { headers: { authorization: `Bearer ${o.token}` }, handshakeTimeout: 15_000 });
    ws.on('open', () => {
      sock.on('data', (d) => { ws.send(d); if (ws.bufferedAmount > 4 * 1024 * 1024) { sock.pause(); const t = setInterval(() => { if (ws.readyState !== ws.OPEN || ws.bufferedAmount < 1024 * 1024) { clearInterval(t); sock.resume(); } }, 20); } });
      sock.resume();
    });
    ws.on('message', (d) => { if (!sock.write(d as Buffer)) ws.pause?.(); });
    sock.on('drain', () => ws.resume?.());
    ws.on('close', (code, reasonBuf) => {
      const reason = reasonBuf.toString() || CLOSE_MEANING[code] || '';
      if (code >= 4000) log(`Connection closed: ${CLOSE_MEANING[code] ?? ''} ${reason}`.trim());
      o.onClosed?.({ code, reason });
      sock.destroySoon(); // what we already received still reaches the local program
    });
    ws.on('error', (e) => { log(`Tunnel error: ${e.message}`); sock.destroy(); });
    sock.on('close', () => { if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) ws.close(1000); });
    sock.on('error', () => ws.close(1000));
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(o.localPort, o.host ?? '127.0.0.1', () => resolve(server));
  });
}
