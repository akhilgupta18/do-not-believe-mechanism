# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue:

1. Open the [Security tab](https://github.com/akhilgupta18/do-not-believe-mechanism/security) of this repository.
2. Choose **Report a vulnerability**.
3. Describe what you found, the version, and how to reproduce it.

Please don't test on an installation that isn't yours. The [demo](README.md#try-it-on-your-computer) runs on your own computer.

## Supported versions

Fixes are made in the newest release. Your installation can tell you when its version has a known vulnerability or is no longer supported (**Settings → Version and updates**), but by default it contacts nobody: import the release file regularly, or allow it to fetch the file itself ([how it works](docs/operations.md#updates)). You can also watch this repository's releases.

## More

- [Threat model](docs/threat-model.md): the attacks we considered, what stops each one, and which test proves it
- [Residual risks](docs/threat-model.md#6-residual-risks-and-planned-work): what is not solved
- [How a release is protected](docs/release-security.md): keys, rules, and what is still missing
- [Checked against OWASP ASVS](docs/asvs.md): our own judgment, requirement by requirement
- [Hardening checklist](docs/operations.md#security-hardening-checklist-production) for your installation
