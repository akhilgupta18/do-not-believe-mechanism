#!/usr/bin/env bash
# An installation without internet access, for real: the bundle, a Docker of its own with no network at all, setup.sh --offline, and a
# certificate of an own authority. Uses the images dnb-*:local (or DNB_API_IMAGE and the others).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; DIR="$(mktemp -d)"; C="dnb-offline-$$"; V=0.0.0-offline
cleanup() { rc=$?; [[ $rc = 0 ]] || docker exec "$C" sh -c 'cd /server/infra/single-server 2>/dev/null && docker compose logs --no-color --tail 25' 2>/dev/null || true
  docker rm -fv "$C" >/dev/null 2>&1 || true; for i in api backup gateway connector; do docker rmi "ghcr.io/akhilgupta18/dnb-$i:$V" >/dev/null 2>&1 || true; done; docker rmi "$C-tools" >/dev/null 2>&1 || true; rm -rf "$DIR"; exit "$rc"; }
trap cleanup EXIT
step() { printf '\n==> %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
inside() { docker exec -w /server/infra/single-server "$C" "$@"; }

step "The bundle"
for i in api backup gateway connector; do u="DNB_$(echo "$i" | tr '[:lower:]' '[:upper:]')_IMAGE"; docker tag "${!u:-dnb-$i:local}" "ghcr.io/akhilgupta18/dnb-$i:$V"; done
DNB_VERSION="$V" "$ROOT/scripts/offline-bundle.sh" --local --out "$DIR"

step "A server without any network"
printf 'FROM %s\nRUN apk add --no-cache bash coreutils openssl curl\n' \
  docker:29-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c > "$DIR/Dockerfile"
docker build -q -t "$C-tools" - < "$DIR/Dockerfile" >/dev/null
docker run -d --privileged --network none --name "$C" "$C-tools" >/dev/null
for _ in $(seq 60); do docker exec "$C" docker info >/dev/null 2>&1 && break; sleep 1; done
docker exec "$C" sh -c '! ip route | grep -q default' || die "this server has a way out"
docker cp -q "$DIR"/dnb-offline-*.tar "$C:/bundle.tar"
docker exec "$C" sh -ec 'mkdir /server && tar xf /bundle.tar -C /server --strip-components 1 && rm /bundle.tar && cd /server && sha256sum -c --quiet SHA256SUMS'

step "A certificate of the company's own authority"
inside sh -ec 'mkdir -p /ca && cd /ca && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Corp CA" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout key.pem -out req.pem -subj "/CN=access.corp.test" 2>/dev/null
  printf "subjectAltName=DNS:access.corp.test,DNS:*.apps.corp.test\n" > ext && openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -days 1 -extfile ext -out cert.pem 2>/dev/null'
answers=(-e SETUP_CONSOLE_HOST=access.corp.test -e SETUP_APPS_DOMAIN=apps.corp.test -e SETUP_ADMIN_EMAIL=it@corp.test -e SETUP_ORG_NAME=Corp -e SETUP_SAVED=yes)
if docker exec -w /server/infra/single-server "${answers[@]}" "$C" ./setup.sh --offline > "$DIR/early.txt" 2>&1; then die "it started without a certificate"; fi
grep -q "certs/fullchain.pem" "$DIR/early.txt" || { cat "$DIR/early.txt"; die "a missing certificate is not explained"; }
inside sh -ec 'mkdir -p certs && cat /ca/cert.pem /ca/ca.pem > certs/fullchain.pem && cp /ca/key.pem certs/privkey.pem && chown -R 10001 certs && chmod 400 certs/privkey.pem'

step "setup.sh --offline"
docker exec -w /server/infra/single-server "${answers[@]}" "$C" ./setup.sh --offline > "$DIR/setup.txt" 2>&1 || { grep -v "SECRET-KEY\|ENCRYPTION_KEY" "$DIR/setup.txt"; die "the setup failed"; }
link="$(grep -o 'https://access.corp.test[^ ]*' "$DIR/setup.txt" | head -1)"; [[ -n "$link" ]] || die "no sign-in link"
ask() { inside curl -sS --max-time 10 --cacert /ca/ca.pem --resolve access.corp.test:443:127.0.0.1 --resolve wiki.apps.corp.test:443:127.0.0.1 "$@"; }
# The gateway answers before the parts behind it do: only a real answer counts.
says() { ask -o /dev/null -w '%{http_code}' "https://access.corp.test$1" 2>/dev/null || true; }
for _ in $(seq 60); do [[ "$(says /readyz)" = 200 && "$(says /connector/v1/poll)" = 401 ]] && break; sleep 1; done
[[ "$(says /connector/v1/poll)" = 401 ]] || die "the part for connectors and apps does not answer"
[[ "$(ask https://access.corp.test/readyz)" == *ready* ]] || die "the console does not answer"
[[ "$(ask -o /dev/null -w '%{http_code}' https://access.corp.test/login)" = 200 ]] || die "no sign-in page"
ask -o /dev/null https://wiki.apps.corp.test/ || die "the certificate is not used for the apps"
if inside curl -sS --max-time 5 --resolve access.corp.test:443:127.0.0.1 https://access.corp.test/ >/dev/null 2>&1; then die "the certificate is not the company's"; fi
inside docker compose run --rm backup backup >/dev/null 2>&1 || die "no backup"
inside docker compose logs --no-color > "$DIR/logs.txt" 2>/dev/null && [[ -s "$DIR/logs.txt" ]] || die "the logs can't be read"
# As Node says it, and as Go does (the gateway).
if grep -iE "ENOTFOUND|EAI_AGAIN|ENETUNREACH|no such host|server misbehaving|network is unreachable|dial tcp.*i/o timeout" "$DIR/logs.txt"; then die "something looks for the internet"; fi
echo; echo "==> Offline drill PASSED"
