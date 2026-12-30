import type { ConsoleLine } from '../lib/console';
import { Badge, Button } from './ui';
import { Notice } from './common';

/** Connecting, connected, or why it ended and how to go on. */
export function ConsoleState({ line, onAgain }: { line: ConsoleLine; onAgain: () => void }) {
  if (line.state === 'ended')
    return (
      <Notice tone="warning" title="Not connected">
        {line.reason}{' '}
        <Button size="sm" variant="secondary" className="ml-2" onClick={onAgain}>
          Connect again
        </Button>
      </Notice>
    );
  return (
    <div role="status">
      {line.state === 'ready' ? (
        <Badge tone="success" dot>
          Connected
        </Badge>
      ) : (
        <Badge dot>Connecting…</Badge>
      )}
    </div>
  );
}
