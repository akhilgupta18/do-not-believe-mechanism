#!/usr/bin/env bash
# Pull images, waiting out short registry outages (Docker Hub has refused CI's anonymous pulls for minutes at a time).
# Images already here are not pulled again. Retries for about four minutes per image, then gives up.
#   scripts/docker-pull.sh postgres:16-alpine node:26-alpine …
set -uo pipefail
for img in "$@"; do
  docker image inspect "$img" >/dev/null 2>&1 && continue
  ok=0
  for wait in 0 10 20 30 45 60 75; do
    sleep "$wait"
    if docker pull -q "$img" >/dev/null; then ok=1; break; fi
    echo "Pulling $img failed; trying again in a moment." >&2
  done
  [[ $ok = 1 ]] || { echo "Could not pull $img." >&2; exit 1; }
done
