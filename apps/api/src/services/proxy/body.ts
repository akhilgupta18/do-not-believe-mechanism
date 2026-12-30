/** What the body of a request to an app may be: how much of it is read, and that it does not name another method than the one decided on. */
import { envNumber } from '../../config.ts';
import { Readable } from 'node:stream';

/** Bodies up to this size are buffered so the identity signature covers their hash. */
export const SIGNED_BODY_LIMIT = 1024 * 1024;

export const METHOD_OVERRIDE_REFUSED =
  'Method overrides (X-HTTP-Method-Override, _method) are not allowed for agents. Use the HTTP method itself.';

export const MAX_UPLOAD = envNumber('DNB_MAX_UPLOAD_MB', 1024, { min: 1 }) * 1024 * 1024;

/** Read from `src` until it ends or more than `limit` bytes arrived (then pause it, untouched). */
export function readUpTo(src: Readable, limit: number): Promise<{ chunks: Buffer[]; ended: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let n = 0;
    const done = (ended: boolean) => {
      src.off('data', onData);
      src.off('end', onEnd);
      src.off('error', onErr);
      resolve({ chunks, ended });
    };
    const onData = (c: Buffer) => {
      chunks.push(c);
      n += c.length;
      if (n > limit) {
        src.pause();
        done(false);
      }
    };
    const onEnd = () => done(true);
    const onErr = (e: Error) => {
      src.off('data', onData);
      src.off('end', onEnd);
      reject(e);
    };
    src.on('data', onData);
    src.once('end', onEnd);
    src.once('error', onErr);
  });
}

/** Re-emit the already-read head, then the rest of `src`, failing once `max` bytes are exceeded. */
export async function* limitBytes(head: Buffer[], src: Readable, max: number) {
  let n = 0;
  for (const c of head) {
    n += c.length;
    yield c;
  }
  for await (const c of src as AsyncIterable<Buffer>) {
    n += c.length;
    if (n > max) throw Object.assign(new Error('upload too large'), { code: 'DNB_UPLOAD_TOO_LARGE' });
    yield c;
  }
}

/**
 * A body field that asks the app to run another HTTP method (`_method=DELETE`, as Rails, Laravel, Symfony and Express's
 * method-override read it). Agents' rules name methods, so for them such a field is refused like the header form.
 */
export type BodyCheck = { test(text: string): boolean };

/** The letters of a field name, however they are written; anything that separates fields stays encoded. */
export const nameChars = (text: string, escape: RegExp) =>
  text.replace(escape, (m, hex: string) => {
    const c = String.fromCharCode(Number.parseInt(hex, 16));
    return /[a-z_.[ ]/i.test(c) ? c : m;
  });

// PHP also takes `.method` and `[method`, and ignores spaces before a name.
export const FORM: BodyCheck = {
  test: (t) => /(?:^|[&;])[+ ]*[_.[]method(?:=|%00)/i.test(nameChars(t, /%([2-7][0-9a-f])/gi).replaceAll('\0', '=')),
};

// A name ends for PHP at a NUL, single quotes count, and some readers drop backslashes.
export const MULTIPART: BodyCheck = {
  test: (t) =>
    /[="' ][_.[]method["'\s;]/i.test(
      nameChars(t, /%([2-7][0-9a-f])/gi)
        .replaceAll('\\', '')
        .replaceAll('\0', ';'),
    ),
};

export const JSON_FIELD: BodyCheck = { test: (t) => /"_method"\s*:/i.test(nameChars(t, /\\u00([2-7][0-9a-f])/gi)) };

export const BODY_OVERRIDE: [RegExp, BodyCheck][] = [
  [/^application\/x-www-form-urlencoded/i, FORM],
  [/^multipart\//i, MULTIPART], // Rails reads `mixed` and `related` as forms, too
  [/json/i, JSON_FIELD], // Laravel: any type with "/json" or "+json" in it, wherever
  // No type, or none that can be read: some servers then take it for a form.
  [/^(?![\w.+-]+\/[\w.+-]+)/, { test: (t) => FORM.test(t) || MULTIPART.test(t) || JSON_FIELD.test(t) }],
];

export const bodyOverridePattern = (contentType: unknown): BodyCheck | null => {
  const checks = BODY_OVERRIDE.filter(([t]) => t.test(String(contentType ?? '').trim())).map(([, c]) => c);
  return checks.length ? { test: (t) => checks.some((c) => c.test(t)) } : null;
};

/** A body whose text the check above can't read as the app will: compressed, or in a character set such as UTF-16. */
export const hiddenBody = (h: Record<string, unknown>) =>
  !/^(identity)?$/i.test(String(h['content-encoding'] ?? '').trim()) ||
  !/^(utf-?8|us-ascii|iso-8859-1|windows-1252)?$/i.test(
    /;\s*charset\s*=\s*"?([^";\s]*)/i.exec(String(h['content-type'] ?? ''))?.[1] ?? '',
  );

/** The same check over a streamed body, chunk by chunk (with an overlap, so a field split across chunks is still seen). */
export async function* refuseBodyOverride(src: AsyncIterable<Buffer>, pattern: BodyCheck) {
  let tail = '';
  for await (const c of src) {
    const text = tail + c.toString('latin1');
    if (pattern.test(text))
      throw Object.assign(new Error('method override in the body'), { code: 'DNB_METHOD_OVERRIDE' });
    tail = `\u0000${text.slice(-256)}`; // not the start of the body: `^` must not match here
    yield c;
  }
}

/** A header name as CGI-style servers compare it (`X_DNB_Groups` = `x.dnb.groups` = `x-dnb-groups`). */
export const headerKey = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, '-');

export const METHOD_OVERRIDE = new Set(['x-http-method-override', 'x-http-method', 'x-method-override']);

/** Does the request ask the app to act as if it had another HTTP method (Rails, Laravel, Symfony, Express, Spring...)? */
export function overridesMethod(headers: Record<string, unknown>, target: string): boolean {
  if (Object.keys(headers).some((k) => METHOD_OVERRIDE.has(headerKey(k)))) return true;
  const i = target.indexOf('?');
  return (
    i >= 0 &&
    [...new URLSearchParams(target.slice(i + 1)).keys()].some((k) => /^ *[_.[]method$/i.test(k.split('\0')[0]!))
  ); // PHP takes `.method` and `[method` for it too
}
