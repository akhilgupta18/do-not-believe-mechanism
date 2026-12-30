# Do Not Believe Access Platform — developer entrypoints.
# Node >= 22.18 is required (built-in TypeScript type stripping; images and CI run Node 26, see .nvmrc; @types/node tracks the minimum). The node on PATH is used; set NODE_BIN for another one, e.g. NODE_BIN=$HOME/.local/node/bin
ifneq ($(NODE_BIN),)
export PATH := $(NODE_BIN):$(PATH)
endif

.PHONY: security-scan pooler-drill help install dev api web connector verify test test-pg test-web e2e e2e-setup lint build seed reset docker-up docker-down audit-deps backup-drill stack-drill offline-drill fuzz k8s-drill demo-notifications demo-outage demo-mcp docs-screenshots clients diagnostics-drill test-keycloak demo-keycloak sonar

help: ## Show targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

install: ## Install dependencies
	npm install --no-fund

dev: install ## Run API (:8080) + web console (:5173) + connector simulator with demo data (Ctrl-C stops all)
	node scripts/dev.mjs

api: ## Run only the API
	npm run dev:api
web: ## Run only the web console
	npm run dev:web
connector: ## Run only the connector simulator (+ demo private apps)
	npm run dev:connector

verify: ## Everything before a commit: suites, browser tests, drills and demos, side by side (ONLY=backend,console for some steps)
	node scripts/verify.mjs $(if $(ONLY),--only=$(ONLY))

test: ## Run every test suite (unit, API, integration, security, connector, web)
	npx vitest run
	npm test -w @dnb/web --if-present

test-pg: ## Run the backend suite against a real PostgreSQL (set DNB_TEST_PG_URL=postgres://user@host:port/postgres)
	@[ -n "$$DNB_TEST_PG_URL" ] || (echo 'Set DNB_TEST_PG_URL (a role allowed to CREATE DATABASE)'; exit 1)
	npx vitest run

e2e-setup: ## Download headless Chromium + its libraries into ~/.local (no root needed)
	./scripts/setup-e2e.sh

e2e: ## Browser end-to-end tests against the full stack (stop `make dev` first; uses ports 8080/5173/9101-9104)
	@[ -f $(HOME)/.local/pwlibs/env.sh ] || ./scripts/setup-e2e.sh
	. $(HOME)/.local/pwlibs/env.sh && npx playwright test

lint: ## Check the layout and the types of everything
	npm run -s lint
	npm run build -w @dnb/web --if-present

build: ## Production build of the web console
	npm run build -w @dnb/web

seed: ## Apply migrations and seed demo data into the local database
	npm run seed -w @dnb/api

reset: ## Delete local dev data (embedded database, dev key, connector credential)
	rm -rf .data apps/api/.data apps/connector/.data

docker-up: ## Full stack in containers (Postgres + API + web + connector simulator)
	docker compose up --build

docker-down:
	docker compose down -v

sonar: ## SonarQube Cloud check of the files as they are now, before you commit (same rules and gate as CI; needs Docker and a token in .sonar-token)
	scripts/sonar-check.sh

demo-notifications: ## Demo of email, Slack and Teams alerts with a local mail catcher (needs Docker; Ctrl-C stops it)
	npm run -s build -w @dnb/web
	node --import tsx tools/demo/notifications.ts $(DEMO_ARGS)

demo-mcp: ## Demo of an AI agent using an MCP server through DNB: tool rules, filtered tool list, audit (Ctrl-C stops it)
	node --import tsx tools/demo/mcp.ts $(DEMO_ARGS)

demo-outage: ## Demo of an identity provider outage: emergency account, alert, emergency mode (Ctrl-C stops it)
	npm run -s build -w @dnb/web
	node --import tsx tools/demo/outage.ts $(DEMO_ARGS)

backup-drill: ## Backup and restore drill in Docker: back up, destroy the database, restore from S3, sign in
	docker build -q -f infra/docker/api.Dockerfile -t dnb-api:local .
	docker build -q -f infra/docker/backup.Dockerfile -t dnb-backup:local .
	scripts/backup-drill.sh

fuzz: ## Attack the parts that read messages of strangers with random broken ones: SECONDS_EACH=60 for each target, new numbers every time
	FUZZ_MS=$$(( $(or $(SECONDS_EACH),60) * 1000 )) FUZZ_SEED=$(or $(SEED),$$(date +%s)) npx vitest run tests/fuzz --testTimeout $$(( $(or $(SECONDS_EACH),60) * 1000 + 60000 ))

offline-drill: ## Install from the bundle on a server without any network, with a certificate of an own authority (needs Docker)
	scripts/offline-drill.sh

pooler-drill: ## DNB refuses a connection pooler that hands connections around (needs Docker)
	scripts/pooler-drill.sh

security-scan: ## Secrets, dangerous code and settings, known holes in packages (needs Docker and the internet)
	scripts/security-scan.sh

stack-drill: ## The release images as installed: HTTPS with certificates over ACME, two connectors in a private network, sign-in, an app through them
	for i in api connector backup gateway; do docker build -q -f infra/docker/$$i.Dockerfile -t dnb-$$i:local . >/dev/null || exit 1; done
	scripts/stack-drill.sh

k8s-drill: ## The Helm charts on a real Kubernetes (needs a running minikube, see scripts/k8s-drill.sh)
	scripts/k8s-drill.sh

docs-screenshots: ## Take the pictures in docs/images again, from the real console with demo data
	npm run -s build -w @dnb/web
	. $(HOME)/.local/pwlibs/env.sh && node --import tsx tools/docs/screenshots.ts

clients: ## Build dnb-agent and dnb as standalone programs for this computer: dist/clients (Node.js 26)
	node scripts/build-clients.mjs

diagnostics-drill: ## Support bundle drill in Docker: healthy, broken API, database down; nothing secret may be in it
	docker build -q -f infra/docker/api.Dockerfile -t dnb-api:local .
	docker build -q -f infra/docker/backup.Dockerfile -t dnb-backup:local .
	scripts/diagnostics-drill.sh

test-keycloak: ## Single sign-on against a real identity provider (Keycloak in Docker): OpenID Connect and SAML
	npm run -s build -w @dnb/web
	. $(HOME)/.local/pwlibs/env.sh && node --import tsx tools/keycloak/check.ts

demo-keycloak: ## Click through single sign-on with a real Keycloak, with and without a second factor (Docker; Ctrl-C ends it)
	npm run -s build -w @dnb/web
	. $(HOME)/.local/pwlibs/env.sh && node --import tsx tools/keycloak/check.ts --keep

audit-deps: ## Dependency vulnerability scan
	npm audit --omit=dev
