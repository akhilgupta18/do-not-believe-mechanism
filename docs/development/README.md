# Developer guide

How to work on the code. Start with [Contributing](../../CONTRIBUTING.md), and see [Architecture](../architecture.md) for how the parts fit.

## Prerequisites
- Node.js **≥ 22.18** (Node runs the TypeScript sources directly; CI and images use Node 26). Use the version in `.nvmrc` (`nvm use`): `make verify` says so when yours is another one. The Makefile takes the Node on your `PATH`, or the one in `NODE_BIN=<folder>`.
- Nothing else. The API uses embedded PostgreSQL (PGlite) when `DATABASE_URL` is unset. Docker is optional (`make docker-up` for real Postgres).

## Commands
```bash
make install     # npm install
make dev         # API :8080 + console :5173 + connector simulator + demo data
make test        # all tests (policy, API, integration, security, connector, web)
make verify      # everything before a commit, side by side, with one table of results (ONLY=backend,console runs some steps)
make lint        # tsc type-check (API/packages/connector) + web build
make sonar       # SonarQube Cloud on the files as they are now (needs Docker and a token)
make e2e         # browser end-to-end tests (headless Chromium, full stack)
make test-keycloak      # single sign-on against a real Keycloak in Docker (OIDC and SAML)
make demo-keycloak      # the same Keycloak to click through by hand, with and without a second factor
make diagnostics-drill  # support bundle of a healthy and a broken installation, in Docker
make stack-drill        # the release images as installed: HTTPS over ACME, two connectors, an app through them (Docker)
make k8s-drill          # by hand: both Helm charts on minikube (Envoy Gateway, network policies, client certificates, expired ones, backups)
make reset       # wipe .data/ (embedded DB, dev key, connector credential)
```

To try email locally, run a mail catcher and allow it: `docker run -d -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit:v1.34.1`, then `DNB_SMTP_ALLOWED_HOSTS=localhost:1025 make dev`. In Settings → Email enter `localhost`, port `1025`, encryption *None*. Messages appear at <http://localhost:8025>. For Slack and Teams too, with everything set up and events to look at: `make demo-notifications`.

## Repository layout
```
apps/api          Control plane, broker, auth, audit (Fastify)
  src/routes/     One file per resource; each route declares summary/permission/zod schema
  src/services/   access (PDP glue + audit), tunnel hub, OIDC, posture, email, alerts, jobs, context
  src/db/         the schema (migrations/001_schema.sql) and its runner, seed, bootstrap
  src/lib/        http helpers (route(), requirePerm, parse), audit, crypto, metrics, ssrf
apps/web          React console + portal (Vite, Tailwind)
apps/connector    Outbound-only connector + demo private apps
apps/gateway      HTTPS for the single server (Go; its tests run when the image is built)
packages/policy   Policy engine, posture engine, NL translator, templates (pure TS)
packages/shared   Domain types, RBAC matrix, error codes
tests/            api/, security/, e2e/ (browser), agent-os/, windows/, macos/ (device agent on real systems),
                  helpers/harness.ts (in-memory DB + cookie client + fake connector)
infra/            single-server/, connector-docker/, backup/, docker/, kubernetes/, helm/, terraform/ (placeholder), observability/
docs/             README.md (by task), guides/ (by role), reference pages, development/ (you are here)
```

## Conventions (enforced in review)
- **Every route** goes through `route(app, { method, url, summary, tag, permission, body, query }, handler)`. That gives zod validation, OpenAPI docs (`/api/docs`) and a consistent error envelope.
- **Authorisation first line:** `const a = requirePerm(req, 'apps:write')`. Then scope **every** query by `a.tenantId`, and by `a.userId` for portal resources. Return 404 (not 403) for resources in another tenant.
- **SQL:** parameters only (`$1…`). Never interpolate user input. Use `likeParam()` for search. Dynamic column lists may only come from hard-coded maps (see `routes/apps.ts`).
- **Inside `db.tx(async (t) => …)`** use `t`, never the outer `db`. With PGlite that would deadlock.
- **Audit** every security-relevant change with `audit.record({...auditBase(req), action, result, target, details})`. When there is a transaction, pass `t` so the audit write commits atomically with the change. Use dotted actions: `resource.verb`.
- **Errors:** throw `AppError(code, plainLanguageMessage, details?)`. Messages are shown to users, so explain what to do.
- **Secrets:** never log them, never return them after creation (show once), and store them hashed (bearer tokens) or encrypted under the tenant's data key (`keys.encrypt()`).
- **Policy semantics** live only in `packages/policy`. The API builds the context; the UI uses `describePolicy()` for previews.

## Adding a feature (checklist)
1. Tables and columns in the [schema](#database-schema).
2. Route(s) with permission and zod schemas; audit events.
3. Tests in `tests/api` (happy path plus RBAC) and `tests/security` if it adds an entry point.
4. UI page with empty, loading and error states.
5. Docs: the guide of the people it is for (`docs/guides/`), [Configuration](../configuration.md) for a new setting, [Architecture](../architecture.md) if the design changed, the [threat model](../threat-model.md) if it adds an entry point, and `npm run docs:api`.

## Database schema
The whole schema is one file, `apps/api/src/db/migrations/001_schema.sql`: tables, then functions and triggers, then row-level security and the app role's privileges. `migrate()` applies it when the API starts. Until the first release, change that file. After it, each change is a new file with the next number (`002_short_name.sql`), so installed databases are updated in place.

## Testing
- `tests/helpers/harness.ts` gives you `createHarness()` (fresh in-memory Postgres + seeded demo tenant), `Client` (cookie jar + CSRF + `login('alice')` including TOTP via the demo helper) and `FakeConnector` (registers, heartbeats and serves tunnel jobs in-process).
- Connector tests start the API on a real port and run the real connector against it.
- Web tests live in `apps/web/src/**/*.test.tsx` (vitest + Testing Library, jsdom).
- **New code needs tests:** `scripts/new-code-coverage.mjs` fails when fewer than 80 % of the lines added or changed since `origin/main` were run by the tests (`make verify` and CI run it after the coverage runs). The overall floors in `vitest.config.ts` and `apps/web/vite.config.ts` only catch a large drop.
- **Real PostgreSQL:** `DNB_TEST_PG_URL=postgres://user@host:port/postgres make test-pg` runs the whole backend suite on the production `pg` driver, with a fresh database per test file (dropped afterwards). CI does this against a Postgres service container.
- **Browser E2E:** `make e2e` runs Playwright (headless Chromium) in `tests/e2e/` against the real stack: API with fresh demo data in `.data-e2e/`, the connector simulator, and the Vite console. Stop `make dev` first, because it uses the same ports. The first run calls `scripts/setup-e2e.sh`, which downloads Chromium and unpacks its shared libraries into `~/.local/pwlibs` without root. Screenshots are written to `test-results/screens/`.

## Code quality and security checks
[SonarQube Cloud](https://sonarcloud.io/project/overview?id=akhilgupta18_do-not-believe-mechanism) analyses every push to main: bugs, security (it follows request data across files into SQL, commands, redirects, paths and pages), duplicated code, and coverage of new code. A red quality gate fails CI. The settings are in `sonar-project.properties`.
- **Maintainers** check before they commit: `make sonar`, separate from `make verify` (right after it, `SONAR_SKIP_COVERAGE=1 make sonar` uses its coverage). It analyses the files as they are on your computer (the project's page shows that result until the next push) and needs a token (SonarQube Cloud → My Account → Security) in `.sonar-token`, which git ignores, or in `SONAR_TOKEN`.
- **Contributors** need no account. GitHub gives pull requests from forks no sign-in, so SonarQube Cloud sees them after the merge; the tests and the coverage of new lines run on every pull request.
- **A finding that is safe:** first look for a real fix. Otherwise put `// eslint-disable-next-line sonarjs/<rule> -- <why>` before the line (SonarQube Cloud reads these comments itself, for that rule only), `// NOSONAR: <why>` on it for its security rules, or an exception with its reason in `sonar-project.properties`.

## Continuous integration
`.github/workflows/ci.yml` runs on every push and pull request:
- **test:** type-check, vitest (policy, API, security, connector) on a real PostgreSQL with coverage, web tests and build, and a check that `docs/api.md` is regenerated
- **memory:** the backend suite again, on the in-memory database (PGlite), as in development
- **agent-linux:** the packaged `dnb-agent`, built as the release builds it, enrolling and going through everything a person does on Linux (`tests/agent-os/flows.mjs`, with the NSS certificate store)
- **e2e:** Playwright against the full stack, and single sign-on against a real Keycloak
- **supply-chain:** `npm audit --omit=dev --audit-level=high`; Docker builds with Trivy scans (high and critical fail the build); the backup, diagnostics and packaged-stack drills with those images (the stack drill: HTTPS with certificates from Pebble, Let's Encrypt's test server, two connectors in a private network, signing in, opening an app through them with signed identity headers, the metadata address refused, every container hardened); and checks of the Compose files, the gateway's settings, Kubernetes manifests, Helm charts and Prometheus rules
- **sonar:** SonarQube Cloud, with the coverage of the *test* job. A red quality gate fails the pipeline. The *test* job itself also checks that 80 % of the new lines are covered

`.github/workflows/agent-os.yml` runs the device agent on real Windows and macOS machines (GitHub's runners), against the real API on an in-memory database. It runs by hand only (Actions → *Device agent on Windows and macOS* → Run workflow). Run it after changing `apps/agent` or its tests, and before a release.
- **As the person** (`tests/agent-os/flows.mjs`, both systems): unit tests, what the agent reports, enrolling, the device certificate in their store (Windows user store, macOS login keychain) with its key, linking a browser, check-ins, certificate renewal (the store follows), opting out and in, the device reported lost (`run` exits 0), enrolling again. Also: the state folder closed to others (Windows), disk encryption compared with what the system itself says, a server that cuts its answer off, a very long interval, and the certificate tests (expired, lost renewals, TLS sessions).
- **As a service:** Windows (`tests/windows/install.ps1`): SYSTEM scheduled task, private state folder, reinstall, crash, the person's store, reported lost, what a standard user is told, and BitLocker's values on a test disk where Windows has BitLocker. macOS (`tests/macos/install.sh`): launchd daemon from the shipped plist, root-only state, crash, the person's keychain through `sudo`, reinstall, reported lost (launchd doesn't restart it).
- Not possible there: real MDM and EDR products, FileVault or BitLocker switched on for the system disk, hardware-backed keys, and a browser presenting the certificate through ingress mutual TLS.

`make verify` runs almost all of this on your computer before you push.

**Dependencies are upgraded for security, not on every release** (`.github/dependabot.yml`):
- Dependabot *security* updates (repository Settings → Code security) open a PR only when a dependency has a known vulnerability. CI also fails on its own on high or critical findings (`npm audit`, Trivy image scans).
- Routine version-bump PRs are off. Instead, a quarterly upgrade pass on a branch: `npm outdated`, upgrade what is worth it (majors one at a time, reading the changelog), run every suite including `make e2e` and `make backup-drill`.
- Base images (`node`, `golang`, `postgres`, `prom/prometheus`) are pinned by digest (`name:tag@sha256:…`), like the GitHub Actions, so a tag pushed again upstream can't change what we build or ship. When Trivy reports a fixed vulnerability in a base image, and in the quarterly pass, refresh them: `docker buildx imagetools inspect node:26-alpine` prints the new digest; replace it everywhere (`git grep node:26-alpine@`).
- PostgreSQL major versions are never bumped automatically: the backup image's `pg_dump` must match the server, and a major upgrade needs a dump and restore.

## Demo mode
On when `PUBLIC_URL` is this computer, unless `NODE_ENV=production` or `DNB_DEMO_MODE=false`. It enables:
- seed data
- `GET /api/dev/mfa-code` (TOTP codes for `*@demo.dnb.local` users)
- device self-attestation of "managed" in the device simulator
- `use-demo` device binding
- simulated location and simulated security-key step-up

**None of these routes exist in production builds.** A test verifies this.

## Tracing
The service propagates W3C trace context and logs `trace_id`. To export spans to an OTLP collector from a checkout, install the OpenTelemetry auto-instrumentation and preload it (the published image doesn't contain it; build your own from `infra/docker/api.Dockerfile` for that):

```bash
npm i @opentelemetry/auto-instrumentations-node
OTEL_SERVICE_NAME=dnb-api OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  node --import @opentelemetry/auto-instrumentations-node/register --import tsx apps/api/src/server.ts
```

This auto-instruments HTTP, Fastify and pg.

## Documentation
Written for the person who reads it, not for us:
- **One page, one reader, one purpose.** Guides say what to do, reference pages list everything, `architecture.md` says why. Link instead of repeating.
- **Plain words first**, technical terms in brackets or in [the word list](../how-it-works.md#words-you-will-meet).
- **Steps that were really tried**, each with how to see that it worked.
- Names of buttons and pages exactly as in the console, in bold.
- What was built when, reviews and plans belong in `development/`.

`tests/docs.test.ts` checks links, that every setting is in [Configuration](../configuration.md), and runs the code samples for app owners. `make docs-screenshots` takes the pictures again.
