import { createHash, createPublicKey, verify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { KeyStore } from './keyStore.ts';

/**
 * A device key that never leaves the TPM 2.0 chip of a Linux computer, through the `tpm2` commands (package tpm2-tools).
 *
 * The chip makes the key and hands out two pieces: the public half, and the private half encrypted for this chip alone. Both are
 * kept in the agent's state. A copy of that file is useless on another computer, and nobody can read the key on this one either,
 * root included: they can only ask the chip to sign while they are on this computer.
 * Node can't use such a key for TLS, so the agent signs each request instead (agent.ts, `proof`).
 */
const PREFIX = 'tpm2:';
/** Fixed to this chip, made in it, only for signing, and not counted as a wrong password when used. */
const ATTRIBUTES = 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign';
export type TpmRunner = (
  cmd: string,
  args: string[],
  cwd: string,
) => { status: number | null; stderr: string; error?: Error };
/** Other than the computer's own chip only for tests (a software TPM). */
const tcti = () => process.env.DNB_AGENT_TPM ?? 'device:/dev/tpmrm0';
export const tpmRunner: TpmRunner = (cmd, args, cwd) => {
  const r = spawnSync(cmd, args, {
    cwd,
    env: { ...process.env, TPM2TOOLS_TCTI: tcti() },
    encoding: 'utf8',
    timeout: 60_000,
    stdio: ['ignore', 'ignore', 'pipe'],
    shell: false,
  });
  return { status: r.status, stderr: r.stderr ?? '', error: r.error };
};

// ---- What a certificate request needs of DER ----
const len = (n: number) => {
  if (n < 0x80) return Buffer.from([n]);
  const b: number[] = [];
  for (let x = n; x; x >>= 8) b.unshift(x & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
};
const tlv = (tag: number, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const COMMON_NAME = Buffer.from('0603550403', 'hex');
const ECDSA_SHA256 = Buffer.from('300a06082a8648ce3d040302', 'hex');
/** PKCS#10: the name, the public key, and a signature over both. */
function request(commonName: string, spki: Buffer, sign: (data: Buffer) => Buffer): string {
  const name = tlv(0x30, tlv(0x31, tlv(0x30, COMMON_NAME, tlv(0x0c, Buffer.from(commonName)))));
  const info = tlv(0x30, Buffer.from([0x02, 0x01, 0x00]), name, spki, Buffer.from([0xa0, 0x00]));
  const der = tlv(0x30, info, ECDSA_SHA256, tlv(0x03, Buffer.from([0]), sign(info)));
  return `-----BEGIN CERTIFICATE REQUEST-----\n${der
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
}

/** A public key on P-256, from its point (4, x, y). */
export const spkiOf = (point: Buffer) =>
  Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), point]);
/** The request for a key that only signs; the signature is checked before anything is done with it. */
export const provenRequest = (commonName: string, spki: Buffer, sign: (data: Buffer) => Buffer) =>
  request(commonName, spki, (data) => {
    const sig = sign(data);
    if (!verify('sha256', data, createPublicKey({ key: spki, format: 'der', type: 'spki' }), sig))
      throw new Error("the chip's signature does not fit its key");
    return sig;
  });

export function tpmKeyStore(run: TpmRunner = tpmRunner): KeyStore {
  /** A private folder for the commands' files (none of them holds a readable key), gone afterwards. */
  const inFolder = <T>(f: (t: (cmd: string, ...args: string[]) => void, dir: string) => T): T => {
    const dir = mkdtempSync(join(tmpdir(), 'dnb-tpm-'));
    const tpm = (cmd: string, ...args: string[]) => {
      const r = run(cmd, args, dir);
      if ((r.error as NodeJS.ErrnoException | undefined)?.code === 'ENOENT')
        throw new Error(`${cmd} not found: install the package tpm2-tools`);
      if (r.status !== 0)
        throw new Error(
          `the TPM refused (${cmd}): ${(r.stderr || r.error?.message || 'no reason given').trim().split('\n')[0]!.slice(0, 300)}`,
        );
      // Without a resource manager in front of the chip, what was loaded would stay and fill it up.
      run('tpm2_flushcontext', ['-t'], dir);
    };
    try {
      return f(tpm, dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  /** The parent is made anew from the chip's own seed each time: always the same, and never stored. */
  const parent = (tpm: (cmd: string, ...args: string[]) => void) =>
    tpm('tpm2_createprimary', '-Q', '-C', 'o', '-g', 'sha256', '-G', 'ecc', '-c', 'parent.ctx');
  const signIn = (tpm: (cmd: string, ...args: string[]) => void, dir: string, data: Buffer) => {
    writeFileSync(join(dir, 'digest'), createHash('sha256').update(data).digest());
    tpm('tpm2_sign', '-Q', '-c', 'key.ctx', '-g', 'sha256', '-s', 'ecdsa', '-d', '-f', 'plain', '-o', 'sig', 'digest');
    return readFileSync(join(dir, 'sig'));
  };
  return {
    kind: 'tpm',
    owns: (ref) => ref.startsWith(PREFIX),
    async newKey(commonName) {
      return inFolder((tpm, dir) => {
        parent(tpm);
        tpm(
          'tpm2_create',
          '-Q',
          '-C',
          'parent.ctx',
          '-g',
          'sha256',
          '-G',
          'ecc256:ecdsa-sha256',
          '-a',
          ATTRIBUTES,
          '-u',
          'key.pub',
          '-r',
          'key.priv',
        );
        tpm('tpm2_load', '-Q', '-C', 'parent.ctx', '-u', 'key.pub', '-r', 'key.priv', '-c', 'key.ctx');
        tpm('tpm2_readpublic', '-Q', '-c', 'key.ctx', '-f', 'pem', '-o', 'key.pem');
        const pub = createPublicKey(readFileSync(join(dir, 'key.pem')));
        const csr = request(commonName, pub.export({ format: 'der', type: 'spki' }), (data) => {
          const sig = signIn(tpm, dir, data);
          if (!verify('sha256', data, pub, sig)) throw new Error("the TPM's signature does not fit its key");
          return sig;
        });
        const piece = (f: string) => readFileSync(join(dir, f)).toString('base64');
        return { csr, ref: `${PREFIX}${piece('key.pub')}.${piece('key.priv')}` };
      });
    },
    tls: () => undefined,
    sign: (ref, data) =>
      inFolder((tpm, dir) => {
        const [pub, priv] = ref.slice(PREFIX.length).split('.');
        if (!pub || !priv) throw new Error('the saved key is damaged');
        writeFileSync(join(dir, 'key.pub'), Buffer.from(pub, 'base64'));
        writeFileSync(join(dir, 'key.priv'), Buffer.from(priv, 'base64'));
        parent(tpm);
        tpm('tpm2_load', '-Q', '-C', 'parent.ctx', '-u', 'key.pub', '-r', 'key.priv', '-c', 'key.ctx');
        return signIn(tpm, dir, data);
      }),
  };
}
/** Why the chip can't be used here, or undefined. Said before a one-time code is spent. */
export function tpmProblem(
  os: string = process.platform,
  there: (path: string) => boolean = existsSync,
): string | undefined {
  if (os !== 'linux') return 'Keys in the security chip are not supported on this system.';
  if (!process.env.DNB_AGENT_TPM && !there('/dev/tpmrm0'))
    return 'This computer has no TPM 2.0 that Linux can use (/dev/tpmrm0 is missing; look in the firmware settings).';
  return undefined;
}
