import { useState } from 'react';
import { Play, Square } from 'lucide-react';
import { useConsoleLine, type Said, type SqlResult } from '../lib/console';
import { Button, Card, CardBody, Field, Table, TBody, TD, TH, THead, TR, Textarea } from './ui';
import { ConsoleState } from './ConsoleState';
import { Notice } from './common';

/** Statements against a database that DNB signs in to. */
export default function SqlPage({
  ticket,
  database,
  onAgain,
  sql,
  setSql,
}: {
  ticket: string;
  database: string;
  onAgain: () => void;
  sql: string;
  setSql: (v: string) => void;
}) {
  const [running, setRunning] = useState(false);
  const [answer, setAnswer] = useState<Said | null>(null);
  const line = useConsoleLine(
    { ticket, database },
    {
      said: (m) => {
        if ((m.t === 'done' || m.t === 'error') && !('busy' in m && m.busy)) {
          setAnswer(m);
          setRunning(false);
        }
      },
    },
  );
  const ready = line.state === 'ready';
  const busy = running && ready;
  const run = () => {
    if (!ready || running || !sql.trim()) return;
    setRunning(true);
    setAnswer(null);
    line.say({ t: 'query', sql });
  };
  return (
    <div className="space-y-4">
      <ConsoleState line={line} onAgain={onAgain} />
      <Field label={`SQL for ${database}`} hint="Ctrl+Enter runs it. Each result shows its first 1000 rows.">
        <Textarea
          value={sql}
          onChange={(e) => setSql(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              run();
            }
          }}
          rows={6}
          spellCheck={false}
          className="font-mono"
        />
      </Field>
      <div className="flex gap-2">
        <Button
          onClick={run}
          loading={busy}
          disabled={!ready || !sql.trim()}
          icon={<Play className="h-4 w-4" aria-hidden />}
        >
          Run
        </Button>
        {busy && (
          <Button
            variant="secondary"
            onClick={() => line.say({ t: 'cancel' })}
            icon={<Square className="h-4 w-4" aria-hidden />}
          >
            Stop
          </Button>
        )}
      </div>
      {answer?.t === 'error' && (
        <Notice tone="danger" title={answer.message}>
          {answer.hint}
        </Notice>
      )}
      {answer?.t === 'done' && answer.results.map((r, i) => <Result key={i} r={r} />)}
    </div>
  );
}

function Result({ r }: { r: SqlResult }) {
  const count = r.count === null ? 'Done' : `${r.count} ${r.count === 1 ? 'row' : 'rows'}`;
  return (
    <Card>
      <CardBody className="text-sm text-slate-600 dark:text-slate-400">
        {r.command || 'Nothing to run'}: {count}
        {r.more ? `, the first ${r.rows.length} are shown` : ''}
      </CardBody>
      {r.columns.length > 0 && (
        <div className="max-h-[60vh] overflow-auto">
          <Table caption={`Result of ${r.command}`}>
            <THead>
              <tr>
                {r.columns.map((c, i) => (
                  <TH key={i}>{c}</TH>
                ))}
              </tr>
            </THead>
            <TBody>
              {r.rows.map((row, i) => (
                <TR key={i}>
                  {row.map((v, j) => (
                    <TD key={j} className="whitespace-pre-wrap break-words font-mono text-xs">
                      {v ?? <span className="italic text-slate-500">null</span>}
                    </TD>
                  ))}
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      )}
    </Card>
  );
}
