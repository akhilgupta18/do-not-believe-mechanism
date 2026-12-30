#!/usr/bin/env bash
# The Terraform modules: format, validity, and their tests with made-up providers (nothing is created; no account needed).
# TF: the program to use, else OpenTofu in a container. The providers are downloaded.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
IMAGE=ghcr.io/opentofu/opentofu:1.11.2@sha256:961d56f3d7e89a954de7ba63947285740424ba7c494c11ed234acd6b064b20a5
# A copy: the downloads and lock files don't belong in the repository.
mkdir -p "$WORK/infra" "$WORK/cache"; cp -r "$ROOT/infra/terraform" "$ROOT/infra/helm" "$WORK/infra/"
tf() { local dir="$1"; shift; if [[ -n "${TF:-}" ]]; then (cd "$WORK/$dir" && TF_PLUGIN_CACHE_DIR="$WORK/cache" "$TF" "$@"); else docker run --rm --user "$(id -u):$(id -g)" -e HOME=/w -e TF_PLUGIN_CACHE_DIR=/w/cache -v "$WORK:/w" -w "/w/$dir" "$IMAGE" "$@"; fi; }
tf infra/terraform fmt -check -recursive -diff
for m in modules/control-plane modules/connector modules/aws-postgres examples/aws; do
  echo "==> $m"
  tf "infra/terraform/$m" init -backend=false -input=false >"$WORK/log" 2>&1 || { cat "$WORK/log"; exit 1; }
  tf "infra/terraform/$m" validate
  [[ ! -d "$WORK/infra/terraform/$m/tests" ]] || tf "infra/terraform/$m" test
done
echo "Terraform modules: ok"
