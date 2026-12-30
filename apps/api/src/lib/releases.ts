import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { AppError } from './errors.ts';

/**
 * The release file: which versions exist, which are supported, and which have known vulnerabilities. Published with
 * every release (releases/releases.json, signed by scripts/releases.ts), imported by hand or fetched. It is signed
 * because it decides what administrators are told: a forged one could hide a vulnerability or send people elsewhere.
 * What is signed is the exact text of `payload`, so nothing depends on how JSON is formatted.
 */
export const RELEASE_KEYS = [
  // Public half of the maintainer's release key (Ed25519). To rotate: add the new key, release, then sign with it.
  'MCowBQYDK2VwAyEAPl4UGcNxliV0FpIIePv7J2iRAAILynKhm89BxM+SM68=',
];
const CONTEXT = 'dnb-releases-v1\n'; // a signature for anything else can't be reused here
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;
const version = z.string().regex(VERSION, 'Use X.Y.Z');
const line = z.string().min(1).max(500);

export const sourceSchema = z.object({
  format: z.literal(1),
  /** Older versions get no fixes any more. */
  minimumSupported: version,
  releases: z
    .array(z.object({ version, date: z.iso.date(), notes: z.array(line).max(50) }))
    .min(1)
    .max(500),
  advisories: z
    .array(
      z.object({
        id: z.string().regex(/^DNB-\d{4}-\d{1,4}$/),
        severity: z.enum(['low', 'medium', 'high', 'critical']),
        summary: line,
        /** First affected version (default: all), and the first fixed one (none yet: leave it out and say what to do). */
        introduced: version.optional(),
        fixed: version.optional(),
        action: line.optional(),
      }),
    )
    .max(500),
});
const payloadSchema = sourceSchema.extend({ generatedAt: z.iso.datetime() });
export type ReleaseSource = z.infer<typeof sourceSchema>;
export type ReleaseInfo = z.infer<typeof payloadSchema>;
export type Advisory = ReleaseInfo['advisories'][number];

export function signReleases(source: unknown, privateKeyPem: string | KeyObject, now = new Date()): string {
  const payload = JSON.stringify({ ...sourceSchema.parse(source), generatedAt: now.toISOString() });
  const key = typeof privateKeyPem === 'string' ? createPrivateKey(privateKeyPem) : privateKeyPem;
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('The release key must be an Ed25519 key');
  return (
    JSON.stringify(
      { payload, signature: sign(null, Buffer.from(CONTEXT + payload), key).toString('base64') },
      null,
      1,
    ) + '\n'
  );
}

/** Throws a readable error unless the file is complete, signed by one of `keys` (base64 DER public keys) and understood. */
export function openReleases(file: string, keys: string[] = RELEASE_KEYS): ReleaseInfo {
  const bad = (m: string) => new AppError('VALIDATION_FAILED', m);
  let f: { payload?: unknown; signature?: unknown };
  try {
    f = JSON.parse(file);
  } catch {
    throw bad('This is not a release file (dnb-releases.json).');
  }
  if (typeof f?.payload !== 'string' || typeof f.signature !== 'string')
    throw bad('This is not a release file (dnb-releases.json).');
  const data = Buffer.from(CONTEXT + f.payload);
  const signature = Buffer.from(f.signature, 'base64');
  if (
    !keys.some((k) =>
      verify(null, data, createPublicKey({ key: Buffer.from(k, 'base64'), format: 'der', type: 'spki' }), signature),
    )
  )
    throw bad('The signature of this release file is not valid. Download it again from the official release page.');
  const r = payloadSchema.safeParse(JSON.parse(f.payload));
  if (!r.success) throw bad('This release file has a newer format. Upgrade DNB to read it.');
  return r.data;
}

/** Negative: a is older. Versions are X.Y.Z; anything after that (a build suffix) is ignored. */
export function compareVersions(a: string, b: string): number {
  const p = (v: string) =>
    v
      .split(/[.+-]/)
      .slice(0, 3)
      .map((x) => Number.parseInt(x, 10) || 0);
  const [x, y] = [p(a), p(b)];
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

export const affects = (a: Advisory, v: string) =>
  (!a.introduced || compareVersions(v, a.introduced) >= 0) && (!a.fixed || compareVersions(v, a.fixed) < 0);

/** What this release information says about one version. */
export function assess(v: string, info: ReleaseInfo) {
  const newer = info.releases
    .filter((r) => compareVersions(r.version, v) > 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  return {
    latest: newer[0]?.version ?? v,
    newer,
    supported: compareVersions(v, info.minimumSupported) >= 0,
    advisories: info.advisories.filter((a) => affects(a, v)),
  };
}
