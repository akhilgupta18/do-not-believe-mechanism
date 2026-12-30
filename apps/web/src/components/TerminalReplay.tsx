import { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play } from 'lucide-react';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { TERMINAL_FONT } from '../lib/console';
import type { RecordedEvent } from '../lib/types';
import { Button, Select } from './ui';

/** Nobody wants to wait while nothing happens. */
const LONGEST_PAUSE_MS = 2000;
const mmss = (ms: number) => {
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
};

/** A recorded terminal, played back in a real terminal emulator (full-screen programs look as they did). */
export default function TerminalReplay({ events, live = false }: { events: RecordedEvent[]; live?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const shown = useRef(0);
  const steps = useMemo(() => events.filter((e) => ['start', 'out', 'err', 'resize'].includes(e.k)), [events]);
  const [at, setAt] = useState(steps.length);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState('1');

  useEffect(() => {
    // Read-only, and nothing in a recording can open a link or change the page.
    const t = new Terminal({
      disableStdin: true,
      scrollback: 10_000,
      fontSize: 12,
      fontFamily: TERMINAL_FONT,
      linkHandler: { activate: () => undefined },
    });
    t.open(box.current!);
    term.current = t;
    shown.current = 0;
    return () => {
      t.dispose();
      term.current = null;
    };
  }, []);
  useEffect(() => {
    const t = term.current;
    if (!t) return;
    // In the terminal's own order: what was written before is still being drawn, and a reset or another size at once would mix with it.
    const then = (fn: () => void) =>
      t.write('', () => {
        if (term.current === t) fn();
      });
    if (at < shown.current) {
      t.write('\u001bc');
      then(() => t.clear());
      shown.current = 0;
    }
    for (const e of steps.slice(shown.current, at)) {
      if (e.d !== undefined) t.write(e.d);
      else if (e.cols && e.rows) {
        const [c, r] = [Math.min(e.cols, 500), Math.min(e.rows, 200)];
        then(() => t.resize(c, r));
      }
    }
    shown.current = at;
  }, [at, steps]);
  useEffect(() => {
    if (!playing) return;
    if (at >= steps.length) {
      setPlaying(false);
      return;
    }
    const wait = Math.min(steps[at]!.t - (steps[at - 1]?.t ?? steps[at]!.t), LONGEST_PAUSE_MS) / Number(speed);
    const timer = setTimeout(() => setAt((n) => n + 1), wait);
    return () => clearTimeout(timer);
  }, [playing, at, steps, speed]);

  // A running session: what is new shows at once, unless someone looks at an earlier moment.
  const length = useRef(steps.length);
  useEffect(() => {
    const before = length.current;
    length.current = steps.length;
    if (live) setAt((n) => (n >= before ? steps.length : n));
  }, [live, steps.length]);
  const first = steps[0]?.t ?? 0;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button
          size="sm"
          variant="secondary"
          onClick={() => {
            if (!playing && at >= steps.length) setAt(0);
            setPlaying(!playing);
          }}
          icon={playing ? <Pause className="h-4 w-4" aria-hidden /> : <Play className="h-4 w-4" aria-hidden />}
        >
          {playing ? 'Pause' : 'Play'}
        </Button>
        <input
          type="range"
          min={0}
          max={steps.length}
          value={at}
          onChange={(e) => {
            setPlaying(false);
            setAt(Number(e.target.value));
          }}
          aria-label="Position"
          className="min-w-40 flex-1"
        />
        <span className="font-mono text-xs text-slate-500">
          {mmss((steps[Math.max(0, at - 1)]?.t ?? first) - first)} / {mmss((steps.at(-1)?.t ?? first) - first)}
        </span>
        <Select
          aria-label="Speed"
          value={speed}
          onChange={(e) => setSpeed(e.target.value)}
          className="w-24"
          options={['1', '2', '5'].map((v) => ({ value: v, label: `${v}×` }))}
        />
      </div>
      <div ref={box} className="overflow-auto rounded-lg bg-black p-2" />
    </div>
  );
}
