import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { migrationFiles } from '../../apps/api/src/db/index.ts';

/**
 * During an upgrade the previous version keeps running on the migrated database, and an operator may go back to it.
 * So a migration may only add. To remove or rename something: stop using it in one release, remove it in the next
 * (docs/development/README.md, "Migrations"). `make upgrade-drill` tests the real thing; this names the mistake early.
 */
const RELEASED_BEFORE_THIS_RULE = '027';
const UNSAFE: [RegExp, string][] = [
  [/\bDROP\s+(TABLE|COLUMN|VIEW|TYPE|FUNCTION|SCHEMA|ROLE)\b/i, 'removes something the previous version may use'],
  [/\bRENAME\b/i, 'the previous version knows only the old name'],
  [/\bALTER\s+(COLUMN\s+)?\w+\s+(SET\s+DATA\s+)?TYPE\b/i, 'changes a type under the previous version, and rewrites the table while people wait'],
  [/\bSET\s+NOT\s+NULL\b/i, 'the previous version may not fill the column'],
  [/\bADD\s+COLUMN\s+(IF\s+NOT\s+EXISTS\s+)?\w+\s+(?!.*\bDEFAULT\b)[^,;]*\bNOT\s+NULL\b/i, 'a new required column without a default breaks the inserts of the previous version'],
  [/\b(TRUNCATE|DELETE\s+FROM)\b/i, 'deletes data that going back would need'],
  [/\bCREATE\s+(UNIQUE\s+)?INDEX\s+(IF\s+NOT\s+EXISTS\s+)?\w+\s+ON\s+(audit_events|access_sessions)\b/i, 'blocks writes to a large table while it is built'],
];
/** Checked by hand: file → why it is safe all the same. */
const REVIEWED: Record<string, string> = {};
const problems = (sql: string) => { const t = sql.replace(/--.*$/gm, ''); return UNSAFE.filter(([re]) => t.split(';').some((s) => re.test(s.replace(/\s+/g, ' ')))).map(([, why]) => why); };

describe('migrations keep the previous version working', () => {
  it.each(migrationFiles().filter((f) => f.slice(0, 3) > RELEASED_BEFORE_THIS_RULE && !REVIEWED[f]))('%s only adds', (f) => {
    expect(problems(readFileSync(`apps/api/src/db/migrations/${f}`, 'utf8'))).toEqual([]);
  });
  it('recognises what breaks it', () => {
    for (const sql of ['ALTER TABLE a DROP COLUMN b;', 'DROP TABLE a;', 'ALTER TABLE a RENAME COLUMN b TO c;', 'ALTER TABLE a ALTER COLUMN b TYPE bigint;', 'ALTER TABLE a ALTER COLUMN b SET NOT NULL;', 'ALTER TABLE a ADD COLUMN b TEXT NOT NULL;', 'DELETE FROM a;']) expect(problems(sql), sql).not.toEqual([]);
    for (const sql of ["ALTER TABLE a ADD COLUMN b TEXT NOT NULL DEFAULT 'x';", 'CREATE TABLE a (b TEXT NOT NULL);', '-- DROP TABLE a', 'ALTER TABLE a DROP CONSTRAINT c;', 'ALTER TABLE a ADD COLUMN b TEXT;']) expect(problems(sql), sql).toEqual([]);
  });
});
