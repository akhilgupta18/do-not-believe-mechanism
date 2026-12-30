#!/usr/bin/env bash
# Backup and restore drill (CI and `make backup-drill`): a real disaster, end to end.
#
#   1. PostgreSQL (initialised like infra/single-server) + the API; the bootstrap admin sets a password.
#   2. dnb-backup takes an encrypted backup to a local volume AND an S3-compatible bucket.
#   3. Disaster: the database container, its volume and the local backup copy are all deleted.
#   4. A brand-new empty PostgreSQL; `dnb-backup restore latest` from the bucket; the API starts.
#   5. The admin signs in with the password set before the backup; the backup run was recorded.
#   6. An audit checkpoint kept outside the database still proves the restored log; a changed one is noticed.
#
# Uses images DNB_API_IMAGE and DNB_BACKUP_IMAGE (default: dnb-api:local, dnb-backup:local).
set -euo pipefail

API_IMAGE="${DNB_API_IMAGE:-dnb-api:local}"
BACKUP_IMAGE="${DNB_BACKUP_IMAGE:-dnb-backup:local}"
P=dnb-drill-$$
NET=$P-net
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGPW="drill-only-superuser"; DBPW="drill-only-app"
S3KEY="drillkey"; S3SECRET="drill-only-secret"
ENC_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="   # throwaway key, this drill only
ADMIN="admin@drill.example.com"; PASSWORD="Drill-Passw0rd-$RANDOM-ok"
KEYDIR="$(mktemp -d)"

# Is this text in a container's log? Not `docker logs | grep -q`: grep stops reading at the first match, docker logs may then
# die of SIGPIPE, and with pipefail a match counts as "not found".
logged() { local out; out="$(docker logs "$P-$1" 2>&1)"; grep -q "$2" <<<"$out"; }
step() { printf '\n==> %s\n' "$*"; }
cleanup() {
  docker rm -f "$P-pg" "$P-api" "$P-s3" "$P-run" >/dev/null 2>&1 || true
  docker volume rm "$P-pgdata" "$P-backups" "$P-restore" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$KEYDIR"
}
trap cleanup EXIT

start_pg() {
  docker run -d --name "$P-pg" --network "$NET" -v "$P-pgdata:/var/lib/postgresql/data" \
    -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_DB=postgres -e DNB_DB_PASSWORD="$DBPW" \
    -v "$ROOT/infra/single-server/postgres-init.sh:/docker-entrypoint-initdb.d/10-dnb.sh:ro" "${DNB_DRILL_PG_IMAGE:-postgres:16-alpine@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585}" >/dev/null
  for _ in $(seq 60); do docker exec "$P-pg" pg_isready -U postgres -d dnb -h 127.0.0.1 >/dev/null 2>&1 && return; sleep 1; done
  docker logs "$P-pg" | tail -20; echo "PostgreSQL did not start"; exit 1
}
start_api() {
  docker run -d --name "$P-api" --network "$NET" \
    -e DATABASE_URL="postgres://dnb:$DBPW@$P-pg:5432/dnb" -e DNB_ENCRYPTION_KEY="$ENC_KEY" \
    -e PUBLIC_URL=https://access.drill.example.com -e DNB_APPS_DOMAIN=apps.drill.example.com \
    -e DNB_BOOTSTRAP_ADMIN_EMAIL="$ADMIN" -e DNB_BOOTSTRAP_ORG_NAME="Drill" "$API_IMAGE" >/dev/null
  for _ in $(seq 60); do
    case "$(api GET /readyz 2>/dev/null)" in 200*) return ;; esac
    sleep 1
  done
  docker logs "$P-api" | tail -20; echo "API did not become ready"; exit 1
}
# HTTP from inside the API container (no published ports needed). api METHOD PATH [JSON]
api() {
  docker exec "$P-api" node -e '
    const [m, p, b] = process.argv.slice(1);
    fetch("http://127.0.0.1:8080" + p, { method: m, headers: b ? { "content-type": "application/json", "x-forwarded-proto": "https" } : {}, body: b || undefined })
      .then(async (r) => { process.stdout.write(r.status + " " + await r.text()); });' "$1" "$2" "${3:-}"
}
backup_tool() { # extra docker args..., -- tool args...
  local args=(); while [[ "$1" != -- ]]; do args+=("$1"); shift; done; shift
  # Read-only root filesystem and scratch space on the backup volume, exactly as in the Compose stack.
  # Per-step arguments come last: with repeated -e, docker keeps the last value, so a step can override.
  docker run --rm --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges:true -e TMPDIR=/backups/.tmp \
    -e PGHOST="$P-pg" -e PGUSER=postgres -e PGPASSWORD="$PGPW" -e DNB_BACKUP_AGE_RECIPIENTS="$PUBKEY" \
    -e DNB_BACKUP_S3_BUCKET=drill -e DNB_BACKUP_S3_ENDPOINT="http://$P-s3:8080" \
    -e AWS_ACCESS_KEY_ID="$S3KEY" -e AWS_SECRET_ACCESS_KEY="$S3SECRET" "${args[@]}" "$BACKUP_IMAGE" "$@"
}

step "Network, S3-compatible bucket (rclone serve s3), PostgreSQL, API"
docker network create "$NET" >/dev/null
docker run -d --name "$P-s3" --network "$NET" --entrypoint sh "$BACKUP_IMAGE" \
  -c "mkdir -p /tmp/s3/drill && exec rclone serve s3 --config /dev/null --addr :8080 --auth-key $S3KEY,$S3SECRET /tmp/s3" >/dev/null
start_pg
start_api

step "Bootstrap admin accepts the invitation and sets a password"
TOKEN="$(docker logs "$P-api" 2>&1 | grep -o '"inviteUrl":"[^"]*"' | head -1 | sed -E 's/.*[#=]([A-Za-z0-9_-]{20,})".*/\1/')"
[[ -n "$TOKEN" ]] || { docker logs "$P-api" | tail -20; echo "no invite link in the API log"; exit 1; }
r="$(api POST /api/auth/accept-invite "{\"token\":\"$TOKEN\",\"password\":\"$PASSWORD\"}")"
case "$r" in 200*) echo "invitation accepted" ;; *) echo "accept-invite failed: $r"; exit 1 ;; esac

# As a log system outside keeps it (audit.anchor): the number and hash of the newest event.
ANCHOR="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT json_build_object('seq', seq, 'hash', hash) FROM audit_events WHERE tenant_id = (SELECT id FROM tenants LIMIT 1) ORDER BY seq DESC LIMIT 1")"
[[ "$ANCHOR" = *hash* ]] || { echo "no audit event to anchor"; exit 1; }

step "Key pair; check; backup to the local volume and the bucket"
docker run --rm "$BACKUP_IMAGE" keygen > "$KEYDIR/key.txt" 2>/dev/null
chmod 600 "$KEYDIR/key.txt"     # as an operator would keep it: the restore reads it on stdin, never mounted
PUBKEY="$(grep -o 'age1[0-9a-z]*' "$KEYDIR/key.txt" | head -1)"
[[ -n "$PUBKEY" ]] || { echo "keygen produced no public key"; exit 1; }
# As the Kubernetes guide has it: a role of its own for backups, which the new server won't know.
docker exec "$P-pg" psql -U postgres -d dnb -qc "CREATE ROLE dnb_backup LOGIN; GRANT INSERT, SELECT ON backup_runs TO dnb_backup"
# What a backup that was killed leaves behind: an unencrypted dump. The next one takes it away.
docker run --rm -v "$P-backups:/backups" --entrypoint sh "$BACKUP_IMAGE" -c 'mkdir -p /backups/.tmp/dnb-backup.killed && echo secret > /backups/.tmp/dnb-backup.killed/db.dump'
backup_tool -v "$P-backups:/backups" -- check
backup_tool -v "$P-backups:/backups" -- backup
backup_tool -v "$P-backups:/backups" -- list
echo "the private key never left this script: the backup tool only had the public key"
runs="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT count(*) FROM backup_runs WHERE ok AND size_bytes > 0")"
[[ "$runs" = 1 ]] || { echo "expected 1 successful run in backup_runs, found $runs"; exit 1; }
echo "recorded in backup_runs (the console and /metrics read this)"
left="$(docker run --rm -v "$P-backups:/backups" --entrypoint sh "$BACKUP_IMAGE" -c 'find /backups/.tmp -type f ! -name dnb-backup.lock 2>/dev/null | wc -l')"
[[ "$left" = 0 ]] || { echo "$left scratch file(s) left behind in /backups/.tmp"; exit 1; }
echo "no scratch files left behind"

step "Another command next to a running backup leaves its files alone; two backups wait for each other"
backup_tool -v "$P-backups:/backups" -- backup 2>"$KEYDIR/one" & one=$!
backup_tool -v "$P-backups:/backups" -- backup 2>"$KEYDIR/two" & two=$!
for _ in 1 2 3; do backup_tool -v "$P-backups:/backups" -- list >/dev/null; done
wait "$one" || { cat "$KEYDIR/one"; exit 1; }
wait "$two" || { cat "$KEYDIR/two"; exit 1; }
echo "both backups finished while \`list\` ran"

step "A failed backup is recorded with its reason and leaves nothing behind"
if backup_tool -v "$P-backups:/backups" -e DNB_BACKUP_S3_ENDPOINT="http://$P-nowhere:9" -- backup 2>/dev/null; then
  echo "backup to an unreachable bucket SUCCEEDED"; exit 1
fi
err="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT error FROM backup_runs WHERE NOT ok ORDER BY id DESC LIMIT 1")"
case "$err" in *"upload to bucket drill failed"*) echo "recorded: ...${err: -60}" ;; *) echo "unexpected recorded error: $err"; exit 1 ;; esac
left="$(docker run --rm -v "$P-backups:/backups" --entrypoint sh "$BACKUP_IMAGE" -c 'find /backups/.tmp -type f ! -name dnb-backup.lock 2>/dev/null | wc -l')"
[[ "$left" = 0 ]] || { echo "$left scratch file(s) (possibly an unencrypted dump) left after a failure"; exit 1; }
echo "no scratch files left behind"

step "Bad retention settings are refused (they must never prune every backup)"
before="$(backup_tool -v "$P-backups:/backups" -- list | grep -c '^local')"
if backup_tool -v "$P-backups:/backups" -e DNB_BACKUP_KEEP_DAILY=0 -e DNB_BACKUP_KEEP_WEEKLY=0 -- backup 2>"$KEYDIR/err"; then
  echo "backup ran with KEEP_DAILY=0"; exit 1
fi
grep -q "must be at least 1" "$KEYDIR/err" || { cat "$KEYDIR/err"; exit 1; }
echo "refused: $(tail -1 "$KEYDIR/err" | cut -c22-)"
n="$(backup_tool -v "$P-backups:/backups" -- list | grep -c '^local')"
[[ "$n" = "$before" ]] || { echo "local backups went from $before to $n"; exit 1; }
echo "all $n local backups kept"

step "Scheduled mode backs up at once when the last good backup is over 24 hours old"
docker exec "$P-pg" psql -U postgres -d dnb -qc "UPDATE backup_runs SET finished_at = finished_at - interval '2 days'"
docker exec "$P-pg" psql -U postgres -d dnb -qc "ALTER TABLE backup_runs RENAME TO backup_runs_later"   # as on a new install: the API has not created it yet
docker run -d --name "$P-run" --network "$NET" --read-only -e TMPDIR=/backups/.tmp -v "$P-backups:/backups" \
  -e PGHOST="$P-pg" -e PGUSER=postgres -e PGPASSWORD="$PGPW" -e DNB_BACKUP_AGE_RECIPIENTS="$PUBKEY" "$BACKUP_IMAGE" run >/dev/null
for _ in $(seq 30); do logged run "waiting for the API" && break; sleep 1; done
logged run "waiting for the API" || { echo "did not wait for the API's tables"; exit 1; }
docker exec "$P-pg" psql -U postgres -d dnb -qc "ALTER TABLE backup_runs_later RENAME TO backup_runs"
for _ in $(seq 30); do logged run "scheduled daily" && break; sleep 1; done
docker logs "$P-run" 2>&1 | grep -E "backing up now|backup OK|scheduled daily" | cut -c22-
logged run "backup OK" || { echo "no catch-up backup"; exit 1; }
logged run "could not record" && { echo "the catch-up backup was not recorded"; exit 1; }
docker stop "$P-run" >/dev/null && docker rm "$P-run" >/dev/null

step "A second backup on the same day does not remove the first (the one made before an upgrade)"
have="$(backup_tool -v "$P-backups:/backups" -- list)"; first="$(sed -n 's/^local *\([^ ]*\).*/\1/p' <<<"$have" | tail -1)"
sleep 1; backup_tool -v "$P-backups:/backups" -- backup 2>/dev/null
have="$(backup_tool -v "$P-backups:/backups" -- list)"; grep -q "$first" <<<"$have" || { echo "$first was pruned"; exit 1; }
echo "$first is still there"

step "Retention: 60 days of daily backups keep 7 daily + 4 weekly"
kept="$(docker run --rm --entrypoint sh "$BACKUP_IMAGE" -c '
  for i in $(seq 0 59); do date -u -d "@$(( $(date -u -d 2026-12-01 +%s) - i*86400 ))" +dnb-%Y%m%dT023000Z.dump.age; done > /tmp/all
  dnb-backup expired < /tmp/all > /tmp/exp; grep -vxF -f /tmp/exp /tmp/all | cut -c5-12 | tr "\n" " "')"
[[ "$kept" = "20261201 20261130 20261129 20261128 20261127 20261126 20261125 20261122 20261115 " ]] || { echo "unexpected retention: $kept"; exit 1; }
echo "kept: $kept"

step "Wrong key cannot read the backup"
docker run --rm "$BACKUP_IMAGE" keygen > "$KEYDIR/wrong.txt" 2>/dev/null
chmod 644 "$KEYDIR/wrong.txt"   # this one is mounted as a file, the other way to supply the key
if backup_tool -v "$P-backups:/backups" -v "$KEYDIR/wrong.txt:/run/secrets/dnb-backup-key:ro" -- restore latest --yes 2>"$KEYDIR/err"; then
  echo "restore with the wrong key SUCCEEDED"; exit 1
fi
grep -q "decryption failed" "$KEYDIR/err" || { cat "$KEYDIR/err"; exit 1; }
echo "refused: $(tail -1 "$KEYDIR/err")"

step "Restore refuses while the API is still connected"
if backup_tool -i -v "$P-backups:/backups" -- restore latest --yes < "$KEYDIR/key.txt" 2>"$KEYDIR/err"; then
  echo "restore ran while the API was connected"; exit 1
fi
grep -q "stop the API first" "$KEYDIR/err" || { cat "$KEYDIR/err"; exit 1; }
echo "refused: $(tail -1 "$KEYDIR/err" | cut -c22-)"

step "Disaster: delete the database container, its volume and the local backup copy"
docker rm -f "$P-api" "$P-pg" >/dev/null
docker volume rm "$P-pgdata" "$P-backups" >/dev/null
start_pg
r="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")"
echo "fresh database has $r tables"

step "Restore the latest backup from the bucket (no local copy left)"
# Whoever can write to the bucket could plant a "newer" backup: a name from the future is not taken for the latest.
docker exec "$P-s3" sh -c 'echo forged > /tmp/s3/drill/dnb/dnb-99991231T235959Z.dump.age'
backup_tool -i -e DNB_BACKUP_DIR= -v "$P-restore:/backups" -- restore latest --yes < "$KEYDIR/key.txt"

n="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT count(*) || ' ' || count(*) FILTER (WHERE revoked_at IS NULL) FROM user_sessions")"
[[ "$n" != "0 "* && "$n" = *" 0" ]] || { echo "sessions after the restore (all, still valid): $n"; exit 1; }
echo "sessions from the backup are ended"

step "API starts on the restored database; the admin signs in with the old password"
start_api
logged api '"inviteUrl"' && { echo "API bootstrapped a NEW tenant: the restore was not used"; exit 1; }
ORG="$(docker exec "$P-pg" psql -U postgres -d dnb -Atc "SELECT slug FROM tenants LIMIT 1")"
r="$(api POST /api/auth/login "{\"email\":\"$ADMIN\",\"password\":\"$PASSWORD\",\"organization\":\"$ORG\"}")"
case "$r" in 200*) echo "signed in: ${r:0:120}" ;; *) echo "sign-in after restore failed: $r"; exit 1 ;; esac

step "The audit log is still proven by the checkpoint kept outside; a rewrite is noticed"
# Signs in, and asks for one check. verify_anchor JSON
verify_anchor() {
  docker exec "$P-api" node -e '
    const [login, anchor] = process.argv.slice(1);
    const post = (p, b, cookie) => fetch("http://127.0.0.1:8080" + p, { method: "POST", body: b,
      headers: { "content-type": "application/json", "x-forwarded-proto": "https", origin: "https://access.drill.example.com", ...(cookie ? { cookie, "x-csrf-token": decodeURIComponent(/csrf=([^;]*)/.exec(cookie)?.[1] ?? "") } : {}) } });
    post("/api/auth/login", login).then(async (r) => {
      const cookie = r.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
      const v = await post("/api/audit/verify-anchor", anchor, cookie);
      process.stdout.write(v.status + " " + await v.text());
    });' "{\"email\":\"$ADMIN\",\"password\":\"$PASSWORD\",\"organization\":\"$ORG\"}" "$1"
}
r="$(verify_anchor "$ANCHOR")"
[[ "$r" = 200*'"ok":true'* ]] || { echo "the checkpoint does not match the restored log: $r"; exit 1; }
echo "matches: $r"
# The database's owner rewrites an event, past the trigger that forbids it.
docker exec "$P-pg" psql -U postgres -d dnb -qc "SET session_replication_role = replica; UPDATE audit_events SET hash = repeat('0', 64) WHERE seq = ($(grep -o '"seq" *: *[0-9]*' <<<"$ANCHOR" | grep -o '[0-9]*$')) AND tenant_id = (SELECT id FROM tenants LIMIT 1)"
r="$(verify_anchor "$ANCHOR")"
[[ "$r" = 200*'"ok":false'* && "$r" = *'"anchorMatches":false'* ]] || { echo "a rewritten event was not noticed: $r"; exit 1; }
echo "a rewritten event is noticed"

step "Backup and restore drill PASSED"
