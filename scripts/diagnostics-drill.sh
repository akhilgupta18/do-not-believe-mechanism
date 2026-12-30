#!/usr/bin/env bash
# Diagnostics drill (CI and `make diagnostics-drill`): infra/single-server/diagnostics.sh on the real Compose stack.
#
#   1. Healthy: the bundle has the report, the server, the containers and all logs, and says nothing is broken.
#   2. No secret of the installation, no planted token and no address of a person is in any file.
#   3. A .env from an old template: a comment in it never works as the operator token.
#   4. The API cannot start (wrong encryption key): the bundle is still made and names the cause.
#   5. The database is down: the same.
#
# Uses the image DNB_API_IMAGE (default: dnb-api:local).
set -euo pipefail
API_IMAGE="${DNB_API_IMAGE:-dnb-api:local}"; BACKUP_IMAGE="${DNB_BACKUP_IMAGE:-dnb-backup:local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; DIR="$(mktemp -d)"
TAG=diagnostics-drill; REPO=ghcr.io/akhilgupta18
export COMPOSE_PROJECT_NAME="dnb-diag-$$"
step() { printf '\n==> %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
cleanup() { (cd "$DIR" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true; docker rmi "$REPO/dnb-api:$TAG" "$REPO/dnb-backup:$TAG" >/dev/null 2>&1 || true; rm -rf "$DIR"; }
trap cleanup EXIT

step "The single-server stack (without the gateway: no public address here)"
cp "$ROOT"/infra/single-server/{docker-compose.yml,postgres-init.sh,diagnostics.sh} "$DIR/"; cd "$DIR"
docker tag "$API_IMAGE" "$REPO/dnb-api:$TAG"; docker tag "$BACKUP_IMAGE" "$REPO/dnb-backup:$TAG"
KEY="$(head -c 32 /dev/urandom | base64)"; PGPW="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"; DBPW="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
METRICS="metrics-drill-token"; S3="s3 drill/secret+value"
cp "$ROOT/infra/single-server/.env.example" .env        # what customers start from
set_env() { grep -q "^$1=" .env || { echo "$1 is not in .env.example" >&2; exit 1; }; sed -i "s|^$1=.*|$1=$2|" .env; }
set_env CONSOLE_HOST access.drill.example.com; set_env APPS_DOMAIN apps.drill.example.com
set_env ACME_EMAIL it.person@drill.example.com; set_env ADMIN_EMAIL ada.lovelace@drill.example.com
set_env DNB_ENCRYPTION_KEY "$KEY"; set_env POSTGRES_PASSWORD "$PGPW"; set_env DNB_DB_PASSWORD "$DBPW"
set_env BACKUP_S3_SECRET_ACCESS_KEY "\"$S3\""; set_env DNB_VERSION "$TAG"
docker compose config | grep -E "^ +[A-Z_]+: ['\"]?#" && die "Docker Compose reads a comment in .env.example as a value"
set_env DNB_METRICS_TOKEN "$METRICS                    # a comment"
chmod 600 .env
docker compose up -d postgres api >/dev/null 2>&1
ready() { for _ in $(seq 60); do docker compose exec -T api wget -qO- http://127.0.0.1:8080/readyz >/dev/null 2>&1 && return; sleep 1; done; docker compose logs api | tail -20; die "the API did not become ready"; }
ready
# Things that must not leave: a link with a token (the API logs one itself on first start), a password in a statement, an address.
docker compose exec -T api wget -qO- "http://127.0.0.1:8080/api/auth/oidc/callback?code=planted-code-123&state=planted-state-456" >/dev/null 2>&1 || true
docker compose exec -T postgres psql -U postgres -d dnb -qc "SELECT * FROM nothing WHERE a = 'password=planted-pass-789' AND b = 'bob.builder@corp.example' AND c = '203.0.113.77'" >/dev/null 2>&1 || true

bundle() { # $1: where to unpack
  rm -rf "$1" ./*.tar.gz; ./diagnostics.sh > "$DIR/out.txt" 2>&1 || { cat "$DIR/out.txt"; die "diagnostics.sh failed"; }
  mkdir -p "$1"; tar -xzf ./*.tar.gz -C "$1" --strip-components 1
  [[ "$(stat -c %a ./*.tar.gz)" = 600 ]] || die "the bundle is readable by others"
  local v
  for v in "$KEY" "$PGPW" "$DBPW" "$METRICS" "$S3" planted-code-123 planted-state-456 planted-pass-789 ada.lovelace it.person bob.builder 203.0.113.77; do
    ! grep -rqF -- "$v" "$1" "$DIR/out.txt" || { grep -rnF -- "$v" "$1" "$DIR/out.txt" | cut -c1-300; die "the bundle contains: $v"; }
  done
  ! grep -rqE 'accept-invite#token=' "$1" || die "the bundle contains an invitation link"
}
has() { grep -qF -- "$2" "$1" || { head -40 "$1"; die "$1 does not say: $2"; }; }

step "Healthy: a complete bundle, nothing secret in it"
bundle healthy
for f in report.txt server.txt containers.txt logs/api.log logs/postgres.log; do [[ -s "healthy/$f" ]] || die "$f is missing or empty"; done
others="$(sed -n '/^PROBLEMS$/,/^$/p' healthy/report.txt | grep '^  - ' | grep -v 'No good database backup' || true)"   # no backup service here
[[ -z "$others" ]] || die "a healthy installation has problems: $others"
has healthy/report.txt '/readyz: 200'; has healthy/report.txt 'tenant isolation: enforced'; has healthy/report.txt '0 unreadable'; has healthy/report.txt 'DNB_ENCRYPTION_KEY is set (44 characters)'
has healthy/report.txt 'HOST: 0.0.0.0'; has healthy/report.txt 'PUBLIC_URL: https://access.drill.example.com'; has healthy/logs/api.log 'control plane ready'; has healthy/logs/api.log 'accept-invite?[removed]'; has healthy/logs/postgres.log '@corp.example'
has healthy/containers.txt 'NOT RUNNING: gateway'
echo "report, server, containers and logs; no secrets, people or public addresses"

step "A .env with comments after empty settings: a comment never works as the operator token"
OLD='# operator API (admin recovery, more organizations): openssl rand -hex 32; unset = disabled'
cp .env .env.good; set_env DNB_PLATFORM_TOKEN "                   $OLD"; set_env UPDATE_URL "                           # check twice a day"
docker compose up -d api >/dev/null 2>&1; ready
[[ "$(docker compose exec -T api printenv DNB_PLATFORM_TOKEN)" = "$OLD" ]] || die "this Docker Compose reads the line differently: adjust the drill"
answer="$(docker compose exec -T api wget -qO- --header "Authorization: Bearer $OLD" http://127.0.0.1:8080/platform/v1/tenants 2>/dev/null || true)"
if grep -q '"slug"' <<<"$answer"; then die "the published operator token works"; fi      # off, the address shows the console's start page
echo "refused, and the API starts"
cp .env.good .env; rm .env.good; docker compose up -d api >/dev/null 2>&1; ready

step "The API cannot start: the bundle names the cause"
sed -i "s|^DNB_ENCRYPTION_KEY=.*|DNB_ENCRYPTION_KEY=$(head -c 32 /dev/urandom | base64)|" .env
docker compose stop api traffic >/dev/null 2>&1
bundle wrongkey
has wrongkey/report.txt 'DNB_ENCRYPTION_KEY is not the key this database was encrypted with'
sed -i "s|^DNB_ENCRYPTION_KEY=.*|DNB_ENCRYPTION_KEY=too-short-key|" .env
bundle badkey
has badkey/report.txt 'The API cannot start with these settings: DNB_ENCRYPTION_KEY must be 32 bytes'
sed -i "s|^DNB_ENCRYPTION_KEY=.*|DNB_ENCRYPTION_KEY=$KEY|" .env
echo "wrong key and invalid key are both named"

step "The database is down"
docker compose stop postgres >/dev/null 2>&1
bundle nodb
has nodb/report.txt 'The database is not reachable'; has nodb/containers.txt 'NOT RUNNING: postgres'
echo "named, and the logs are there"

step "Diagnostics drill PASSED"
