# Design: device keys that stay in hardware

Status: **design only.** The agent has the hook for it (`KeyStore` in `apps/agent/src/keyStore.ts`); the only implementation today is the file store. Nothing here has been built or tested on real hardware.

## Why

Today the device key is a software key in the agent's state file (0600, or the ProgramData ACL on Windows). The certificate binds a session to that key. Anyone who can read the file, such as an administrator of the device, malware running as root, or a stolen disk image, can copy the key and the agent token together and act as the device from somewhere else. A key that cannot leave the TPM or the Secure Enclave stops that: the device can use it, but nobody can copy it.

The same applies to the copy that the agent puts into the browser store (`browserCert.ts`): with a hardware key, the browser has to use the platform key directly, because there is nothing to copy.

## The obstacle

Node's TLS needs the private key in memory (`key: <PEM>`). It can't sign the TLS handshake with a key that lives in a TPM or Secure Enclave without one of these:

- an OpenSSL engine (`privateKeyEngine`, `privateKeyIdentifier`), which is deprecated in OpenSSL 3 and may not be built into Node's bundled OpenSSL;
- an OpenSSL 3 provider (for example `tpm2-openssl`), which Node can't select per connection;
- a native add-on, or a helper program that does the TLS.

## Proposal

**1. Prove possession of the key in the application layer, not in TLS.** For the agent's own calls (check-in, renewal), sign a fresh server challenge, or a digest of the request with a timestamp, with the device key. The server checks the signature against the public key of the device's pinned certificate. This works through any proxy, and it needs only one operation from the hardware: *sign these bytes*. The `KeyStore` interface gains `sign(ref, data)`, and `tls()` becomes optional.

**2. Browsers use the platform store directly.** The key is created inside the store that browsers read, so binding a browser needs no copy:

| System | Key created in | How | Browsers |
|---|---|---|---|
| Windows | CNG, *Microsoft Platform Crypto Provider* (TPM 2.0), not exportable | `certreq -new` with an INF (`ProviderName = "Microsoft Platform Crypto Provider"`, `KeyAlgorithm = ECDSA_P256`, `Exportable = FALSE`), then `certreq -accept` with the issued certificate. Signing for step 1: .NET `GetECDsaPrivateKey().SignData` from a small signed helper. | Edge and Chrome use the user's store, so it works as is. |
| macOS | Secure Enclave (Apple silicon or T2), through the keychain | Only a **signed** program with a keychain access group can create Secure Enclave keys (CryptoKit / `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`). This needs a small Swift helper, signed with a Developer ID and notarized. | Safari and Chrome use keychain identities, Secure Enclave ones included. |
| Linux | TPM 2.0 through `tpm2-pkcs11` | `tpm2_ptool` creates the token and key; the CSR is signed through PKCS#11 (or `tpm2-openssl`). | Chrome and Firefox load the PKCS#11 module into NSS (`modutil -add`), and the key is used in place. |

**3. Later: attestation.** The server could check that the key really is in hardware: TPM key attestation on Windows and Linux (an attestation statement with the CSR), and on macOS managed device attestation through MDM (ACME). Without attestation, the server has to trust the agent's claim about where the key is. That is still much better than a file, but a modified agent could lie.

## Fallback and migration

- No TPM or Secure Enclave, or the helper is missing: use the file store as today, and report `keyStore: file` in the check-in so that a policy can require hardware keys.
- Existing devices move over at their next renewal: create the new key in hardware, request the certificate, and drop the file key.
- The server needs no change for steps 1 and 2 except the signature check. It already pins one certificate per device, plus the previous one for 7 days.

## What testing needs

- Windows 10/11 with TPM 2.0, signed with a code-signing certificate (SmartScreen).
- A Mac with Apple silicon or T2, an Apple Developer ID (signing and notarization).
- Linux: works in CI with `swtpm` (a software TPM), then once on a real TPM.

Order of work: Linux with swtpm (testable in CI) → Windows → macOS (needs the Apple account).
