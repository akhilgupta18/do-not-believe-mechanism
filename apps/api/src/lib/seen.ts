import { z } from 'zod';
import { canonical } from './audit.ts';
import { sha256 } from './crypto.ts';
import { AppError } from './errors.ts';

/**
 * Two administrators have the same settings open: whoever saves later must not undo what the other one just saved.
 * A page gets a fingerprint of what it shows (`seen`) and sends it back; if the settings are others by now, nothing is saved.
 */
export const fingerprint = (...shown: unknown[]) => sha256(canonical(shown)).slice(0, 32);
export const seen = z
  .string()
  .max(64)
  .optional()
  .describe('`seen` of the settings as the page showed them: if they were changed since, nothing is saved (409)');
export function assertSeen(was: string | undefined, now: string): void {
  if (was !== undefined && was !== now)
    throw new AppError(
      'CONFLICT',
      'Someone else changed this meanwhile. Nothing was saved: look at it again, then make your change.',
      { reason: 'CHANGED_MEANWHILE' },
    );
}
