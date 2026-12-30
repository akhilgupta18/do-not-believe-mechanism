# How a release is protected

For whoever installs Do Not Believe (DNB) and wants to know what a version number is worth, and for maintainers. It says what is **enforced**, what is only **prepared**, and what is **missing**.

## The way from the code to a release

| Step | Where | What is checked |
|---|---|---|
| 1. A maintainer makes a signed tag `vX.Y.Z` | Their computer | Only administrators can create such a tag |
| 2. Build, test, draft | [`release.yml`](../.github/workflows/release.yml) runs the files **of the tag**. It has no key. | The unit, API, security and web tests, the agent on real Windows and macOS computers, scans of the images, installation and restore from the images as published. The programs get a signed record of their build. The tests on real PostgreSQL, MySQL and Kubernetes and in the browser run for every push to `main`; the maintainer waits for them before the tag, the release itself doesn't check that |
| 3. Check | [`release-sign.yml`](../.github/workflows/release-sign.yml) runs the files **of `main`**, whatever the tag contains | The tag is signed by somebody in [`release-signers`](../.github/release-signers), for exactly this version, and its commit is on `main`. Each program was built from that commit by step 2. The draft holds nothing else |
| 4. Sign | The same, in the environment `release` | A maintainer approves it. Only then is the signing key there, and only for code from `main` |
| 5. Publish | The same | The files are still those of step 3 |

**A tag alone is never trusted**, whoever made it. Steps 3 to 5 are the same for a tag of an administrator.

## Keys

| Key | What for | Where it is |
|---|---|---|
| Release key (Ed25519) | Signs the list of versions and known vulnerabilities. Installations accept no other | GitHub environment `release`: only `main`, only after an approval, not even administrators skip that. A copy with the maintainer |
| Tag keys (SSH, Ed25519) | Sign the tags | With each maintainer; the public half is in `release-signers` |
| Build records | Say which workflow built a program from which commit | No key of ours: GitHub signs them for the running job ([Sigstore](https://www.sigstore.dev)) |
| Windows and macOS signatures | **Missing**, see below | |

## What administrators can do

| | Rule | Administrators |
|---|---|---|
| Create a `v*` tag | [`release-tags`](../.github/rulesets/release-tags.json): nobody else | may (role *Repository admin*, always). Somebody must be able to |
| Move or delete a `v*` tag | [`release-tags-stay`](../.github/rulesets/release-tags-stay.json): nobody | may not, as long as this rule is on: it has no exception |
| Use the release key without an approval | Environment `release` | may not |
| Change these rules, `main`, or who is in `release-signers` | – | may. GitHub's audit log shows it |

**What follows:** somebody who takes over an administrator's GitHub account can make a tag, but not a release: the tag's signature is missing. They could first add a key of their own to `release-signers` on `main`, and then approve the release themselves. That is visible in the history, and it is the reason for a second maintainer and a protected `main`. In an emergency an administrator can switch a rule off for a moment; GitHub records that as well.

## Rules for `main`

[`protect-main`](../.github/rulesets/protect-main.json) is **prepared, not switched on**: DNB has one maintainer, and nobody can approve their own pull request. (Administrators may merge a pull request without the review.) It requires a pull request with a review by a code owner, no open security finding of the code scanner from *medium* up, and these checks:

| Required check | Workflow |
|---|---|
| `Lint, unit, API, security and web tests (backend on real PostgreSQL)` | CI |
| `Backend suite in memory (PGlite)` | CI |
| `Device agent on Linux (the packaged program, as the person and as a service)` | CI |
| `Browser end-to-end (headless Chromium)` | CI |
| `Secrets, dangerous code and settings, known holes` | CI |
| `Dependency audit and image scan` | CI |
| `Device agent on Windows and macOS` | The agent's own. It always gives a result: the real computers are used only where the change concerns them ([which](../scripts/agent-os-needed.mjs)) |

Pull requests from forks run the same checks without secrets and without any right to write.

## Official programs and others

| | Official (from the [releases](https://github.com/akhilgupta18/do-not-believe-mechanism/releases)) | Built yourself (`node scripts/build-clients.mjs`), or by a pull request |
|---|---|---|
| Build record | Yes: [check it](guides/devices.md#1-get-the-programs) before you install | No |
| `SHA256SUMS` | Yes. Finds broken downloads only | No |
| Windows: Authenticode | **No** | No |
| macOS: Developer ID, notarized | **No.** The program has an ad-hoc signature, without which it wouldn't start on Apple silicon. It says nothing about who made it | The same |

**So Windows and macOS can't tell you yet who made the programs; only the build record can.** Signing them needs a certificate for Windows and membership in Apple's developer program, which the project doesn't have. If you sign them with a certificate of your own, `install-windows.ps1 -Publisher "<name>"` refuses everything else.

## Cryptography

Everything that is used, and for what, is in [Checked against OWASP ASVS](asvs.md#which-cryptography-is-used-where). Older methods stay in two places, because a protocol asks for them:

| Method | Where | Why that is no weakness here |
|---|---|---|
| HMAC-SHA-1 | Codes of authenticator apps (RFC 6238) | Most apps know nothing else. What is broken in SHA-1 (two texts with one value) doesn't help against an HMAC. Passkeys do without it |
| SHA-1 | The handshake of WebSockets (RFC 6455) | It protects nothing, and isn't meant to |

Names for certificates in the stores of Windows and macOS are SHA-1 fingerprints, as their own tools want them: to find one, never to trust one. Certificates and requests signed with SHA-1 are refused. [`crypto-rules.test.ts`](../tests/security/crypto-rules.test.ts) fails when an older method turns up anywhere else.
