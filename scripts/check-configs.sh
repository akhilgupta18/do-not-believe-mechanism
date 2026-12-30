#!/usr/bin/env bash
# The installation files are valid: YAML, Compose, the gateway's settings, alert rules, Helm charts. The same check in CI and in
# `make verify`, so that a mistake shows before a push.
set -euo pipefail
cd "$(dirname "$0")/.."
PATH="$PATH:$HOME/.local/bin"
command -v helm >/dev/null || { echo "helm is needed (https://helm.sh)" >&2; exit 2; }
env="$(mktemp)"; trap 'rm -f "$env"' EXIT
step() { printf '==> %s\n' "$*"; }

step "YAML parses"
python3 -c "import yaml,glob; [list(yaml.safe_load_all(open(f))) for f in glob.glob('infra/kubernetes/*.yaml') + glob.glob('infra/observability/*.yaml') + ['docker-compose.yml', 'infra/single-server/docker-compose.yml', 'infra/connector-docker/docker-compose.yml']]"

step "Compose files resolve"
cat > "$env" <<EOF
CONSOLE_HOST=access.example.com
APPS_DOMAIN=apps.example.com
ACME_EMAIL=ci@example.com
ADMIN_EMAIL=admin@example.com
DNB_ENCRYPTION_KEY=$(openssl rand -base64 32)
POSTGRES_PASSWORD=$(openssl rand -hex 16)
DNB_DB_PASSWORD=$(openssl rand -hex 16)
DNB_CONTROL_PLANE_URL=https://access.example.com
EOF
docker compose -f infra/single-server/docker-compose.yml --env-file "$env" config -q
docker compose -f infra/connector-docker/docker-compose.yml --env-file "$env" config -q

step "The gateway accepts the settings Compose gives it"
# Read from Compose, not written here again: a setting the gateway needs and Compose doesn't pass must fail.
config="$(docker compose -f infra/single-server/docker-compose.yml --env-file "$env" config --format json)"
mapfile -t vars < <(python3 -c 'import json,sys
for k, v in json.load(sys.stdin)["services"]["gateway"]["environment"].items(): print("-e"); print(f"{k}={v}")' <<<"$config")
image="${DNB_GATEWAY_IMAGE:-dnb-gateway:local}"
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -f infra/docker/gateway.Dockerfile -t "$image" . >/dev/null
out="$(docker run --rm "${vars[@]}" "$image" check 2>&1)" || { echo "$out" >&2; exit 1; }

step "Prometheus rules are valid"
docker run --rm -v "$PWD/infra/observability:/r:ro" --entrypoint promtool prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3 check rules /r/prometheus-alerts.yaml

step "Helm charts render, with the defaults and with the options turned on"
helm template dnb infra/helm/dnb-platform >/dev/null
helm template dnb infra/helm/dnb-platform --set replicas=1 --set backup.enabled=true --set deviceMtls.enabled=true --set extraCaCerts=ca >/dev/null
helm template dnb-connector infra/helm/dnb-connector --set enrollmentToken=ci-placeholder --set extraCaCerts=ca >/dev/null
helm template dnb-connector infra/helm/dnb-connector --set enrollmentToken=ci-placeholder --set 'allowedTargets={10.20.0.0/16:443,*.corp.internal:443}' | grep -qF 'value: "10.20.0.0/16:443,*.corp.internal:443"' || { echo 'the connector chart drops allowedTargets'; exit 1; }
echo "All installation files are valid"
