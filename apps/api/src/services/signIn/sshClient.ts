import { createRequire } from 'node:module';
import type { KeyObject } from 'node:crypto';
import type { Duplex } from 'node:stream';
import ssh2, { type AnyAuthMethod, type Client, type ParsedKey } from 'ssh2';
import {
  CERT_ALGO,
  fingerprint,
  newSshKey,
  opensshPrivateKey,
  signatureBlob,
  signUserCertificate,
  sshString,
} from './sshCert.ts';

const { sendPacket } = createRequire(import.meta.url)('ssh2/lib/protocol/utils.js') as {
  sendPacket: (proto: object, packet: Buffer) => void;
};

/** The parts of ssh2's protocol object used below. ssh2 is pinned to one version, and tests/api/sign-in-ssh.test.ts signs in to a real sshd. */
interface Protocol {
  authPK: (user: string, key: ParsedKey, algo?: unknown, sign?: unknown) => void;
  _kex: { sessionID: Buffer };
  _packetRW: { write: { alloc: (n: number) => Buffer; allocStart: number; finalize: (p: Buffer) => Buffer } };
  _authsQueue: string[];
}
const USERAUTH_REQUEST = 50;

export class SshSignInError extends Error {
  readonly kind: 'host_key' | 'refused' | 'connection';
  readonly seen?: string;
  constructor(kind: 'host_key' | 'refused' | 'connection', message: string, seen?: string) {
    super(message);
    this.kind = kind;
    this.seen = seen;
  }
}

/**
 * ssh2 can't sign in with a certificate: it would put the certificate's type into the signature, where the server wants the
 * key's. So the signed request is written here.
 */
function signWithCertificate(client: Client, key: KeyObject, certificate: Buffer) {
  const proto = (client as unknown as { _protocol: Protocol })._protocol;
  const ask = proto.authPK;
  proto.authPK = function (this: Protocol, user, parsed, algo, sign) {
    if (typeof (sign ?? algo) !== 'function') {
      ask.call(this, user, parsed, algo);
      return;
    } // "would you accept this key?"
    const request = Buffer.concat([
      Buffer.from([USERAUTH_REQUEST]),
      sshString(user),
      sshString('ssh-connection'),
      sshString('publickey'),
      Buffer.from([1]),
      sshString(CERT_ALGO),
      sshString(certificate),
    ]);
    const signed = Buffer.concat([
      request,
      sshString(signatureBlob(key, Buffer.concat([sshString(this._kex.sessionID), request]))),
    ]);
    const packet = this._packetRW.write.alloc(signed.length);
    packet.set(signed, this._packetRW.write.allocStart);
    this._authsQueue.push('publickey');
    sendPacket(this, this._packetRW.write.finalize(packet));
  };
}

export const SIGN_IN_TIMEOUT_MS = 15_000;

/** Signed in to the server as `login`, with a certificate made for this connection. The server must show `hostKey`. */
export function sshSignIn(
  sock: Duplex,
  o: { ca: KeyObject; login: string; keyId: string; hostKey: string },
): Promise<Client> {
  const key = newSshKey();
  const certificate = signUserCertificate(o.ca, key, { keyId: o.keyId, login: o.login });
  const parsed = ssh2.utils.parseKey(opensshPrivateKey(key)) as ParsedKey;
  const certKey = Object.create(parsed, {
    type: { value: CERT_ALGO },
    getPublicSSH: { value: () => certificate },
  }) as ParsedKey;
  const client = new ssh2.Client();
  let seen = '';
  return new Promise((resolve, reject) => {
    client.once('ready', () => resolve(client));
    // Stays: an error after the sign-in must not end the process; 'close' follows it.
    client.on('error', (e: Error & { level?: string }) => {
      if (seen && seen !== o.hostKey)
        reject(
          new SshSignInError(
            'host_key',
            `the server showed another host key (${seen}) than the one saved for this app`,
            seen,
          ),
        );
      else if (e.level === 'client-authentication')
        reject(
          new SshSignInError(
            'refused',
            `the server refused DNB's certificate for "${o.login}" (is the app's key in TrustedUserCAKeys, and does the login exist?)`,
          ),
        );
      else reject(new SshSignInError('connection', `no SSH connection to the server: ${e.message}`));
    });
    client.once('close', () => reject(new SshSignInError('connection', 'the server closed the connection')));
    client.connect({
      sock,
      username: o.login,
      readyTimeout: SIGN_IN_TIMEOUT_MS,
      keepaliveInterval: 30_000,
      hostVerifier: (blob: Buffer) => {
        seen = fingerprint(blob);
        return seen === o.hostKey;
      },
      authHandler: [{ type: 'publickey', username: o.login, key: certKey as unknown as Buffer } as AnyAuthMethod],
    });
    signWithCertificate(client, key, certificate);
  });
}

/** The fingerprint of the host key a server shows, without signing in. */
export async function readHostKey(sock: Duplex): Promise<string> {
  const e = await sshSignIn(sock, { ca: newSshKey(), login: 'dnb', keyId: 'dnb', hostKey: '' }).then(
    (c) => {
      c.end();
      return undefined;
    },
    (x: SshSignInError) => x,
  );
  if (!e?.seen) throw e ?? new Error('no host key');
  return e.seen;
}
