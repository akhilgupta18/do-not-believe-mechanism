#!/usr/bin/env bash
# Collects what support needs into one file: ./diagnostics.sh   (docs/operations.md#diagnostics)
#
#   report.txt      version, settings (secrets only as "set"), database, keys, connectors, backups, and what is wrong
#   server.txt      operating system, disk, memory, Docker
#   containers.txt  state, restarts and images of the containers
#   logs/*.log      the last lines of each service's log
#
# Works when the API does not start, and changes nothing. Secrets, people's email addresses (only the part before the
# @) and public IP addresses are removed before anything is written to disk. Nothing is sent: look at the file first,
# then send it yourself.
#
#   LINES_PER_LOG=5000 ./diagnostics.sh   more log lines (default 2000 per service)
set -euo pipefail
cd "$(dirname "$0")"
umask 077

LINES_PER_LOG="${LINES_PER_LOG:-2000}"
CLI=apps/api/src/db/diagnose-cli.ts
NAME="dnb-diagnostics-$(date -u +%Y%m%dT%H%M%SZ)"
DNB_DIAGNOSTICS_SALT="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"   # the same stand-ins in all files, different in every bundle
export DNB_DIAGNOSTICS_SALT
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dnb-diagnostics.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/$NAME"
mkdir -p "$OUT/logs"

[[ -f .env ]] || { echo "No .env here. Run this in the folder of your installation (with docker-compose.yml and .env)." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker with the compose plugin is needed, and permission to use it (try sudo)." >&2; exit 1; }

# The tools are in the API image. A separate container, so that it works when the API does not start.
api_tool() { docker compose run --rm --no-deps -T -e DNB_DIAGNOSTICS_SALT api node "$CLI" "$@"; }
# stdin -> file, cleaned. The .env goes first, so that the secrets of every service are known.
clean_to() {
  if { cat .env; printf '\n---- log ----\n'; cat; } | api_tool scrub > "$1" 2> "$WORK/err"; then return 0; fi
  rm -f "$1"; echo "  skipped $(basename "$1"): it could not be cleaned ($(tail -n 1 "$WORK/err"))" >&2; return 1
}
section() { printf '\n== %s\n' "$1"; shift; "$@" 2>&1 || true; }

echo "Checking the installation..."
if ! printf 'ok' | api_tool scrub >/dev/null 2> "$WORK/err"; then
  tail -n 5 "$WORK/err" >&2
  echo "The diagnostics tool in the API image does not run (the message is above). It needs DNB 0.1.3 or later." >&2
  exit 1
fi

running="$(docker compose ps --status running --services 2>/dev/null || true)"
if grep -qx api <<<"$running"; then report=(docker compose exec -T -e DNB_DIAGNOSTICS_SALT api node "$CLI" report)
else report=(api_tool report --api-stopped); fi
"${report[@]}" > "$OUT/report.txt" 2> "$WORK/err" || { echo "The report failed:"; tail -n 20 "$WORK/err"; } | clean_to "$OUT/report-error.txt" || true

echo "Collecting the state of the server and the containers..."
{
  section "Operating system" uname -srm
  section "Distribution" sh -c 'grep PRETTY_NAME /etc/os-release'
  section "Uptime and load" uptime
  section "Memory" free -h
  section "Disk" df -h
  section "Clock" sh -c 'date -u; timedatectl show -p NTPSynchronized 2>/dev/null'
  section "Docker" docker version --format 'client {{.Client.Version}}, server {{.Server.Version}}'
  section "Compose" docker compose version
  section "Docker disk use" docker system df
  section "Files" ls -l
} | clean_to "$OUT/server.txt" || true
services="$(docker compose config --services)"
{
  section "Containers" docker compose ps -a
  section "Images" docker compose images
  for id in $(docker compose ps -aq); do
    docker inspect --format '{{.Name}}: {{.State.Status}}, exit code {{.State.ExitCode}}, out of memory {{.State.OOMKilled}}, restarts {{.RestartCount}}, started {{.State.StartedAt}}{{if .State.Health}}, health {{.State.Health.Status}}{{end}}' "$id"
  done
  for s in $services; do grep -qx "$s" <<<"$running" || echo "NOT RUNNING: $s"; done
} 2>&1 | clean_to "$OUT/containers.txt" || true

echo "Collecting logs..."
for s in $services; do
  docker compose logs --no-color --no-log-prefix --timestamps --tail "$LINES_PER_LOG" "$s" 2>&1 | clean_to "$OUT/logs/$s.log" || true
done

tar -czf "$NAME.tar.gz" -C "$WORK" "$NAME"
echo
[[ ! -f "$OUT/report.txt" ]] || sed -n '/^Version$/q;p' "$OUT/report.txt"
for s in $services; do grep -qx "$s" <<<"$running" || echo "Not running: $s"; done
echo "Wrote $PWD/$NAME.tar.gz"
echo "Secrets, email addresses and public IP addresses were removed. Names of apps and servers were not."
echo "Look through it before you send it:  tar -xzf $NAME.tar.gz && less $NAME/report.txt"
