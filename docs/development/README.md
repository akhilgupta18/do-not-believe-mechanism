# Developer guide

How to work on the code. Start with [Contributing](../../CONTRIBUTING.md), and see [Architecture](../architecture.md) for how the parts fit.

More: [Releasing](releasing.md) · [Task tracker and roadmap](TASKS.md) · [External dependencies and future work](future-work-and-dependencies.md)

## Prerequisites
- Node.js **≥ 22.18** (Node runs the TypeScript sources directly; CI and images use Node 26). The Makefile adds `$HOME/.local/node/bin` to `PATH`; override with `NODE_BIN=…`.
- Nothing else. The API uses embedded PostgreSQL (PGlite) when `DATABASE_URL` is unset. Docker is optional (`make docker-up` for real Postgres).

## Commands
```bash
make install     # npm install
make dev         # API :8080 + console :5173 + connector simulator + demo data
make test        # all tests (policy, API, integration, security, connector, web)
make verify      # everything before a commit, side by side, with one table of results (SONAR=1 adds Sonar, ONLY=backend,console runs some steps)
make lint        # tsc type-check (API/packages/connector) + web build
make e2e         # browser end-to-end tests (headless Chromium, full stack)
make test-keycloak      # single sign-on against a real Keycloak in Docker (OIDC and SAML)
make upgrade-drill      # the previous release and your code side by side on one database, then back
make diagnostics-drill  # support bundle of a healthy and a broken installation, in Docker
make reset       # wipe .data/ (embedded DB, dev key, connector credential)
```

To try email locally, run a mail catcher and allow it: `docker run -d -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit:v1.34.1`, then `DNB_SMTP_ALLOWED_HOSTS=localhost:1025 make dev`. In Settings → Email enter `localhost`, port `1025`, encryption *None*. Messages appear at <http://localhost:8025>. For Slack and Teams too, with everything set up and events to look at: `make demo-notifications`.

## Repository layout
```
apps/api          Control plane, broker, auth, audit (Fastify)
  src/routes/     One file per resource; each route declares summary/permission/zod schema
  src/services/   access (PDP glue + audit), tunnel hub, OIDC, posture, email, alerts, jobs, context
  src/db/         migrations/*.sql, migrate runner, seed, bootstrap
  src/lib/        http helpers (route(), requirePerm, parse), audit, crypto, metrics, ssrf
apps/web          React console + portal (Vite, Tailwind)
apps/connector    Outbound-only connector + demo private apps
packages/policy   Policy engine, posture engine, NL translator, templates (pure TS)
packages/shared   Domain types, RBAC matrix, error codes
tests/            api/, security/, helpers/harness.ts (in-memory DB + cookie client + fake connector)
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
- **Secrets:** never log them, never return them after creation (show once), and store them hashed (bearer tokens) or encrypted (`encrypt()`).
- **Policy semantics** live only in `packages/policy`. The API builds the context; the UI uses `describePolicy()` for previews.

## Adding a feature (checklist)
1. Migration (additive, see [Migrations](#migrations)) in `apps/api/src/db/migrations/00N_*.sql`.
2. Route(s) with permission and zod schemas; audit events.
3. Tests in `tests/api` (happy path plus RBAC) and `tests/security` if it adds an entry point.
4. UI page with empty, loading and error states.
5. Docs: the guide of the people it is for (`docs/guides/`), [Configuration](../configuration.md) for a new setting, [Architecture](../architecture.md) if the design changed, the [threat model](../threat-model.md) if it adds an entry point, the [task tracker](TASKS.md), and `npm run docs:api`.

## Migrations
During an upgrade the previous version keeps running on the migrated database, and an operator may go back to it. So a migration only adds: tables, columns that are nullable or have a default, indexes, looser checks. To remove or rename something, stop using it in one release and remove it in the next.
- `tests/api/migration-safety.test.ts` refuses the usual mistakes. If one is safe after all, name the file and the reason in `REVIEWED`.
- `make upgrade-drill` (and CI) runs the previous release and your code side by side on one PostgreSQL, with people working and connectors attached, then goes back. It also finds incompatible changes outside migrations: sessions, messages between replicas, the connector protocol, the audit chain.

## Testing
- `tests/helpers/harness.ts` gives you `createHarness()` (fresh in-memory Postgres + seeded demo tenant), `Client` (cookie jar + CSRF + `login('alice')` including TOTP via the demo helper) and `FakeConnector` (registers, heartbeats and serves tunnel jobs in-process).
- Connector tests start the API on a real port and run the real connector against it.
- Web tests live in `apps/web/src/**/*.test.tsx` (vitest + Testing Library, jsdom).
- **Real PostgreSQL:** `DNB_TEST_PG_URL=postgres://user@host:port/postgres make test-pg` runs the whole backend suite on the production `pg` driver, with a fresh database per test file (dropped afterwards). CI does this against a Postgres service container.
- **Browser E2E:** `make e2e` runs Playwright (headless Chromium) in `tests/e2e/` against the real stack: API with fresh demo data in `.data-e2e/`, the connector simulator, and the Vite console. Stop `make dev` first, because it uses the same ports. The first run calls `scripts/setup-e2e.sh`, which downloads Chromium and unpacks its shared libraries into `~/.local/pwlibs` without root. Screenshots are written to `test-results/screens/`.

## Continuous integration
`.github/workflows/ci.yml` runs on every push and pull request:
- **test:** type-check, vitest (policy, API, security, connector), web tests and build, and a check that `docs/api.md` is regenerated
- **e2e:** Playwright against the full stack
- **supply-chain:** `npm audit --omit=dev --audit-level=high`, Docker builds with Trivy scans (high and critical fail the build), and Helm template rendering

**Dependencies are upgraded for security, not on every release** (`.github/dependabot.yml`):
- Dependabot *security* updates (repository Settings → Code security) open a PR only when a dependency has a known vulnerability. CI also fails on its own on high or critical findings (`npm audit`, Trivy image scans).
- Routine version-bump PRs are off. Instead, a quarterly upgrade pass on a branch: `npm outdated`, upgrade what is worth it (majors one at a time, reading the changelog), run every suite including `make e2e` and `make backup-drill`.
- PostgreSQL major versions are never bumped automatically: the backup image's `pg_dump` must match the server, and a major upgrade needs a dump and restore.

## Demo mode
On unless `NODE_ENV=production` or `DNB_DEMO_MODE=false`. It enables:
- seed data
- `GET /api/dev/mfa-code` (TOTP codes for `*@demo.dnb.local` users)
- device self-attestation of "managed" in the device simulator
- `use-demo` device binding
- simulated location and simulated security-key step-up

**None of these routes exist in production builds.** A test verifies this.

## Documentation
Written for the person who reads it, not for us:
- **One page, one reader, one purpose.** Guides say what to do, reference pages list everything, `architecture.md` says why. Link instead of repeating.
- **Plain words first**, technical terms in brackets or in [the word list](../how-it-works.md#words-you-will-meet).
- **Steps that were really tried**, each with how to see that it worked.
- Names of buttons and pages exactly as in the console, in bold.
- What was built when, reviews and plans belong in `development/`.

`tests/docs.test.ts` checks links, that every setting is in [Configuration](../configuration.md), and runs the code samples for app owners. `make docs-screenshots` takes the pictures again.
