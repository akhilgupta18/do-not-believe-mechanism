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
  const alive = () => {
    missed = 0;
  };
  ws.on('pong', alive);
  ws.on('ping', alive);
  ws.on('message', alive);
  const t = setInterval(() => {
    if (ws.readyState !== ws.OPEN) return;
    // We stopped reading (backpressure): silence proves nothing. The peer hears nothing from us either, as we don't see its
    // pings; ours tell it that we are alive.
    if (ws.isPaused) {
      missed = 0;
      ws.ping();
      return;
    }
    if (missed >= misses) {
      ws.terminate();
      return;
    }
    missed++;
    ws.ping();
  }, everyMs);
  t.unref?.();
  const stop = () => clearInterval(t);
  ws.once('close', stop);
  return stop;
}

/** How long the last bytes of a finished connection may wait for whoever reads them slowly. */
export const LAST_BYTES_MS = 30 * 60_000;
export interface FinishingSocket {
  readonly OPEN: number;
  readonly readyState: number;
  ping(data: string): void;
  on(event: 'pong', cb: (data: { toString(): string }) => void): unknown;
  once(event: 'close', cb: () => void): unknown;
  off(event: 'pong' | 'close', cb: (data: { toString(): string }) => void): unknown;
}
/**
 * Calls back once the peer has read everything sent so far (true), or never will (false: the connection ended, or `withinMs`
 * passed). A close sent at once would cut off what still waits here or on the way: the library ends a closing connection
 * after 30 seconds. The question travels behind the data, so its answer means that the data arrived.
 */
export function whenTaken(ws: FinishingSocket, cb: (taken: boolean) => void, withinMs = LAST_BYTES_MS): void {
  if (ws.readyState !== ws.OPEN) {
    cb(false);
    return;
  }
  const question = `taken-${++questions}`;
  const done = (taken: boolean) => {
    clearTimeout(t);
    ws.off('pong', answer);
    ws.off('close', ended);
    cb(taken);
  };
  const answer = (d: { toString(): string }) => {
    if (d.toString() === question) done(true);
  };
  const ended = () => done(false);
  const t = setTimeout(() => done(false), withinMs);
  t.unref?.();
  ws.on('pong', answer);
  ws.once('close', ended);
  ws.ping(question);
}
let questions = 0;
