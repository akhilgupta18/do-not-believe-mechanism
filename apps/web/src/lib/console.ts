import { useEffect, useRef, useState } from 'react';

/** For terminals: whichever of these the computer has. */
export const TERMINAL_FONT =
  'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", "Liberation Mono", monospace';

export type Said =
  | { t: 'ready' }
  | { t: 'end'; reason: string }
  | { t: 'done'; results: SqlResult[] }
  | { t: 'error'; message: string; hint?: string; position?: number; busy?: boolean };
export interface SqlResult {
  command: string;
  count: number | null;
  columns: string[];
  rows: (string | null)[][];
  more: boolean;
}
export interface ConsoleLine {
  state: 'waiting' | 'ready' | 'ended';
  reason: string;
  type: (text: string) => void;
  say: (m: object) => void;
}

/** The connection of a terminal or SQL page. `start` holds a ticket that works once, so this opens once and never again. */
export function useConsoleLine(
  start: object,
  on: { screen?: (d: Uint8Array) => void; said?: (m: Said) => void },
): ConsoleLine {
  const [state, setState] = useState<ConsoleLine['state']>('waiting');
  const [reason, setReason] = useState('');
  const ws = useRef<WebSocket | null>(null);
  const handlers = useRef(on);
  handlers.current = on;
  const first = useRef(start);
  useEffect(() => {
    // Later: React runs effects twice while developing, and the ticket would be gone with the first.
    let line: WebSocket | undefined;
    const t = setTimeout(() => {
      line = new WebSocket(`${window.location.origin.replace(/^http/, 'ws')}/api/portal/console`);
      line.binaryType = 'arraybuffer';
      ws.current = line;
      line.onopen = () => line!.send(JSON.stringify(first.current));
      line.onmessage = (e: MessageEvent<string | ArrayBuffer>) => {
        if (typeof e.data !== 'string') {
          handlers.current.screen?.(new Uint8Array(e.data));
          return;
        }
        const m = JSON.parse(e.data) as Said;
        if (m.t === 'ready') setState('ready');
        if (m.t === 'end') setReason(m.reason);
        handlers.current.said?.(m);
      };
      line.onclose = (e) => {
        setReason((r) => r || e.reason || 'The connection was lost.');
        setState('ended');
      };
    }, 0);
    return () => {
      clearTimeout(t);
      if (line) {
        line.onclose = null;
        line.close();
      }
    };
  }, []);
  const send = (d: string | Uint8Array<ArrayBuffer>) => {
    if (ws.current?.readyState === 1) ws.current.send(d);
  };
  return { state, reason, type: (text) => send(new TextEncoder().encode(text)), say: (m) => send(JSON.stringify(m)) };
}
