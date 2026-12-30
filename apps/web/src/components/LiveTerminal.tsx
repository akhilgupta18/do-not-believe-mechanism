import { useEffect, useRef } from 'react';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { TERMINAL_FONT, useConsoleLine } from '../lib/console';
import { ConsoleState } from './ConsoleState';

/** A terminal on a server that DNB signs in to. */
export default function LiveTerminal({
  ticket,
  login,
  onAgain,
}: {
  ticket: string;
  login: string;
  onAgain: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const early = useRef<Uint8Array[]>([]);
  const line = useConsoleLine(
    { ticket, login },
    {
      screen: (d) => {
        if (term.current) term.current.write(d);
        else early.current.push(d);
      },
    },
  );
  const now = useRef(line);
  now.current = line;
  useEffect(() => {
    // What a server prints can't open links.
    const t = new Terminal({
      scrollback: 10_000,
      fontSize: 13,
      fontFamily: TERMINAL_FONT,
      cursorBlink: true,
      linkHandler: { activate: () => undefined },
    });
    t.open(box.current!);
    term.current = t;
    early.current.splice(0).forEach((d) => t.write(d));
    t.onData((d) => now.current.type(d));
    t.onResize((s) => now.current.say({ t: 'resize', ...s }));
    const fit = () => {
      const screen = box.current?.querySelector('.xterm-screen');
      if (!screen?.clientWidth || !box.current) return;
      const cols = Math.floor((box.current.clientWidth - 32) / (screen.clientWidth / t.cols));
      const rows = Math.floor((box.current.clientHeight - 16) / (screen.clientHeight / t.rows));
      if (cols > 1 && rows > 1) t.resize(Math.min(cols, 500), Math.min(rows, 200));
    };
    fit();
    const seen = new ResizeObserver(fit);
    seen.observe(box.current!);
    return () => {
      seen.disconnect();
      t.dispose();
      term.current = null;
    };
  }, []);
  const { state } = line;
  useEffect(() => {
    const t = term.current;
    if (state !== 'ready' || !t) return;
    now.current.say({ t: 'resize', cols: t.cols, rows: t.rows });
    t.focus();
  }, [state]);
  return (
    <div className="space-y-3">
      <ConsoleState line={line} onAgain={onAgain} />
      <div ref={box} className="h-[65vh] min-h-64 overflow-hidden rounded-lg bg-black p-2" />
    </div>
  );
}
