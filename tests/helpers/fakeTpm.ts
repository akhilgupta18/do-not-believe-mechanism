import { spawnSync } from 'node:child_process';
import { createPrivateKey, sign } from 'node:crypto';
import { fileKeyStore, type KeyStore } from '../../apps/agent/src/keyStore.ts';
import { tpmRunner, type TpmRunner } from '../../apps/agent/src/tpmKeyStore.ts';

/** Behaves like the TPM store: hands out no key, only signatures. `broken`: the chip refuses. */
export function fakeTpm() {
  const keys = new Map<string, string>();
  const tpm = { broken: false };
  const store: KeyStore = {
    kind: 'tpm',
    owns: (ref) => ref.startsWith('tpm2:'),
    tls: () => undefined,
    async newKey(cn) {
      const k = await fileKeyStore.newKey(cn);
      const ref = `tpm2:k${keys.size}.x`;
      keys.set(ref, k.ref);
      return { csr: k.csr, ref };
    },
    sign: (ref, data) => {
      if (tpm.broken) throw new Error('the TPM refused (tpm2_sign): integrity check failed');
      return sign('sha256', data, createPrivateKey(keys.get(ref)!));
    },
  };
  return { store, tpm };
}

/**
 * The real `tpm2` commands against a software TPM (swtpm): DNB_AGENT_TPM=swtpm:host=127.0.0.1,port=2321. They may be in a container
 * that has the temporary folder at the same place: DNB_TEST_TPM_CONTAINER=<name>.
 */
const container = process.env.DNB_TEST_TPM_CONTAINER;
export const softwareTpm: TpmRunner = container
  ? (cmd, args, cwd) => {
      const r = spawnSync(
        'docker',
        [
          'exec',
          '-u',
          `${process.getuid!()}:${process.getgid!()}`,
          '-e',
          `TPM2TOOLS_TCTI=${process.env.DNB_AGENT_TPM}`,
          '-w',
          cwd,
          container,
          cmd,
          ...args,
        ],
        { encoding: 'utf8' },
      );
      return { status: r.status, stderr: r.stderr, error: r.error };
    }
  : tpmRunner;
