#!/usr/bin/env bash
# A connection pooler between DNB and PostgreSQL (Docker, Node): in transaction mode it hands connections around, the organizations would
# no longer be kept apart, and DNB must refuse to start. In session mode it is harmless, and DNB must start.
set -euo pipefail
cd "$(dirname "$0")/.."
PG="${POSTGRES_IMAGE:-postgres:16-alpine@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585}"
BOUNCER="${PGBOUNCER_IMAGE:-edoburu/pgbouncer@sha256:60da975e9d47dd4785df5f855ee803dd54a185cc9509a6c81497b18756cabc08}"
id="dnb-pooler-$$"; work="$(mktemp -d)"; chmod 755 "$work"; failures=0; server=
clean() { [[ -z "$server" ]] || kill "$server" 2>/dev/null || true; docker rm -fv "$id-pg" "$id-transaction" "$id-session" >/dev/null 2>&1 || true; docker network rm "$id" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap clean EXIT
docker network create "$id" >/dev/null
docker run -d --name "$id-pg" --network "$id" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_PASSWORD=drill "$PG" >/dev/null
for _ in $(seq 60); do docker exec "$id-pg" psql -h 127.0.0.1 -U postgres -qc 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
check() { # mode, what the server must say, title
  local mode="$1" want="$2" title="$3" port; docker exec "$id-pg" psql -U postgres -qc "CREATE DATABASE dnb_$mode"
  # Everybody may in, as the drill's database asks for no passwords: only the handing around matters here.
  printf '[databases]\n* = host=%s port=5432\n[pgbouncer]\nlisten_addr=0.0.0.0\nlisten_port=6432\nauth_type=trust\nauth_file=/etc/pgbouncer/users.txt\npool_mode=%s\nignore_startup_parameters=options,extra_float_digits\n' "$id-pg" "$mode" > "$work/$mode.ini"
  mkdir -p "$work/$mode"; mv "$work/$mode.ini" "$work/$mode/pgbouncer.ini"
  printf '"postgres" "x"\n' > "$work/$mode/users.txt"
  docker run -d --name "$id-$mode" --network "$id" -p 127.0.0.1::6432 -v "$work/$mode:/etc/pgbouncer:ro" --entrypoint pgbouncer "$BOUNCER" /etc/pgbouncer/pgbouncer.ini >/dev/null
  port="$(docker port "$id-$mode" 6432 | head -1 | sed 's/.*://')"; sleep 1
  NODE_ENV=development DATABASE_URL="postgres://postgres:x@127.0.0.1:$port/dnb_$mode" DNB_ENCRYPTION_KEY="$(node -p 'crypto.randomBytes(32).toString("base64")')" PORT=0 HOST=127.0.0.1 \
    node apps/api/src/server.ts > "$work/$mode.log" 2>&1 & server=$!
  for _ in $(seq 60); do grep -qE '"level":"fatal"|control plane ready' "$work/$mode.log" && break; kill -0 "$server" 2>/dev/null || break; sleep 1; done
  if grep -q "$want" "$work/$mode.log"; then echo "ok   $title"; else echo "FAILED: $title"; tail -5 "$work/$mode.log"; failures=$((failures + 1)); fi
  kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; server=
}
check transaction 'refusing to start: a connection pooler' 'transaction mode: DNB refuses to start and says why'
check session 'control plane ready' 'session mode: DNB starts'
[[ "$failures" = 0 ]] || exit 1
echo '==> Pooler drill PASSED'
