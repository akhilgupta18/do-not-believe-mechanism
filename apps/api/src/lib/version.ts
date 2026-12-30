import { readFileSync } from 'node:fs';

/** The running version: apps/api/package.json, the only place it is written for the API. */
export const VERSION = (
  JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string }
).version;
