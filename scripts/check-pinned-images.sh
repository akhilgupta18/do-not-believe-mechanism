#!/usr/bin/env bash
# PostgreSQL of the single server is pinned to a digest, so nobody gets its security fixes until the pin is changed. And our own
# gateway, which faces the internet, contains the Go version it was built with. This looks for known holes in both:
#   - fixed in a newer build of the same tag: fails, because there is something to do (change the pin, here and in the other files);
#   - no newer build yet: a warning;
#   - any in the gateway, built from here: fails (raise Go in infra/docker/gateway.Dockerfile, or the modules in apps/gateway).
# Runs every week in CI (.github/workflows/pinned-images.yml). Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
TRIVY="${TRIVY_IMAGE:-aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c}"
cache="$(mktemp -d)"; trap 'docker run --rm -v "$cache:/c" --entrypoint sh "$TRIVY" -c "rm -rf /c/*" >/dev/null 2>&1 || true; rm -rf "$cache"' EXIT
todo=0
while read -r pinned; do
  tag="${pinned%@*}"; now="$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')"
  holes() { docker run --rm -v "$cache:/root/.cache" "$TRIVY" image -q --severity CRITICAL,HIGH --ignore-unfixed --format json "$1" > "$cache/scan.json"      # a scan that fails ends the script
    grep -q '"Target"' "$cache/scan.json" || { echo "::error::the scan of $1 looked at nothing" >&2; return 1; }
    { grep -o '"VulnerabilityID": *"[^"]*"' "$cache/scan.json" || true; } | cut -d'"' -f4 | sort -u; }
  have="$(holes "$pinned")"
  if [[ -z "$have" ]]; then echo "ok: $pinned"; continue; fi
  if [[ "$now" = "${pinned#*@}" ]]; then
    echo "::warning::$tag has known holes, and there is no newer build yet: $(tr '\n' ' ' <<<"$have")"; continue
  fi
  newer="$(holes "$tag@$now")"
  fixed="$(comm -23 <(echo "$have") <(echo "$newer") | tr '\n' ' ')"
  if [[ -n "$fixed" ]]; then echo "::error::$tag@$now fixes: $fixed. Change the pin (now ${pinned#*@})."; todo=1
  else echo "::warning::$tag has known holes that its newest build has, too"; fi
done < <(grep -hoE '[a-z][a-z0-9./-]*:[^" @]+@sha256:[0-9a-f]{64}' infra/single-server/docker-compose.yml | sort -u)
docker build -q -f infra/docker/gateway.Dockerfile -t dnb-gateway:check . >/dev/null
docker save dnb-gateway:check -o "$cache/gateway.tar"; chmod a+r "$cache/gateway.tar"; docker rmi dnb-gateway:check >/dev/null
docker run --rm -v "$cache:/root/.cache" "$TRIVY" image -q --input /root/.cache/gateway.tar --format json > "$cache/gateway.json"      # a scan that fails ends the script
grep -q '"Target"' "$cache/gateway.json" || { echo "::error::the scan of the gateway looked at nothing"; exit 1; }
found="$(grep -o '"VulnerabilityID": *"[^"]*"' "$cache/gateway.json" | cut -d'"' -f4 | sort -u | tr '\n' ' ' || true)"
if [[ -n "$found" ]]; then echo "::error::the gateway has known holes: $found"; todo=1; else echo "ok: the gateway"; fi
exit "$todo"
