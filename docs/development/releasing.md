# Releasing

For maintainers: how a version is published.

1. Bump `version` in every `package.json` (then `npm install --package-lock-only --ignore-scripts`), `AGENT_VERSION` in `apps/agent/src/agent.ts`, `VERSION` in `apps/connector/src/connector.ts`, `version` and `appVersion` in `infra/helm/dnb-platform/Chart.yaml` and `infra/helm/dnb-connector/Chart.yaml`, and the default `DNB_VERSION`/image tags in `infra/single-server/.env.example`, `infra/single-server/docker-compose.yml`, `infra/connector-docker/docker-compose.yml`, `infra/kubernetes/*.yaml` `DNB_CONNECTOR_IMAGE`'s default, and the version in `docs/install.md`.
2. Add the version to `releases/releases.json` with its date and notes (a test fails until you do). Put fixed vulnerabilities under `advisories` (`id` `DNB-YYYY-N`, `severity`, `summary`, `introduced`, `fixed`), and raise `minimumSupported` when an old version gets no fixes any more.
3. Run `make verify SONAR=1`. Commit, wait until CI is green, then tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
4. The **Release images** workflow (`.github/workflows/release.yml`):
   - checks that the tag matches the charts' `appVersion`;
   - runs the test suites;
   - builds the three images for amd64 and arm64 and scans them (Trivy, HIGH/CRITICAL);
   - pushes `X.Y.Z`, `X.Y` and `latest` with provenance and an SBOM;
   - creates the GitHub release with the notes and the signed `dnb-releases.json`.
5. The first time, open each package on GitHub (`dnb-api`, `dnb-connector`, `dnb-backup`) → *Package settings* and make it **public**. New GHCR packages from a private repository are private, so outside users can't pull them until you do.

**The signing key.** Installations accept only a `dnb-releases.json` signed with the private key that belongs to `RELEASE_KEYS` in `apps/api/src/lib/releases.ts`. Keep the private key in a password manager and as the secret `DNB_RELEASE_SIGNING_KEY` of the GitHub environment `release` (repository settings → Environments; under *Deployment branches and tags* allow only the tag pattern `v*`), nowhere else. A repository secret works too, but any workflow on any branch could read it. Without the secret the release workflow stops at its first step. To replace the key: `node --import tsx scripts/releases.ts keygen <file>`, add the public key next to the old one, release that version (still signed with the old key), then change the secret. If the key is lost, installations need a new version to trust a new one.

**An advisory between two releases:** add it to `releases/releases.json` on `main`, then sign and replace the file of the latest release:

```bash
DNB_RELEASE_SIGNING_KEY="$(cat release-signing-key.pem)" node --import tsx scripts/releases.ts sign dnb-releases.json
gh release upload v0.2.0 dnb-releases.json --clobber
```
