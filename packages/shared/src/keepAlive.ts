/** The part of a `ws` WebSocket this needs (this package has no dependencies). */
export interface KeepAliveSocket {
  readonly OPEN: number;
  readonly readyState: number;
  readonly isPaused: boolean;
  ping(): void;
  terminate(): void;
  on(event: 'ping' | 'pong' | 'message', cb: () => void): unknown;
  once(event: 'close', cb: () => void): unknown;
}

/**
 * Keep a long-lived WebSocket alive and notice when the peer is gone. A NAT, firewall or proxy drops idle
 * connections without telling either end: pings keep it open, and a peer silent for `misses` intervals is
 * terminated (otherwise it looks connected, and every use of it times out, until TCP gives up many minutes later).
 */
export function keepAlive(ws: KeepAliveSocket, everyMs = 20_000, misses = 3): () => void {
  let missed = 0;
  const alive = () => { missed = 0; };
  ws.on('pong', alive); ws.on('ping', alive); ws.on('message', alive);
  const t = setInterval(() => {
    if (ws.readyState !== ws.OPEN) return;
    if (ws.isPaused) { missed = 0; return; } // we stopped reading (backpressure): silence proves nothing
    if (missed >= misses) { ws.terminate(); return; }
    missed++;
    ws.ping();
  }, everyMs);
  t.unref?.();
  const stop = () => clearInterval(t);
  ws.once('close', stop);
  return stop;
}
