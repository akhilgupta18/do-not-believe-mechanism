#!/bin/sh
# dnb-backup: encrypted PostgreSQL backups for Do Not Believe, and a one-command restore.
#
#   dnb-backup keygen                 create an age key pair (keep the private key OFFLINE)
#   dnb-backup check                  validate configuration and reach the database and destinations
#   dnb-backup backup                 take one backup now
#   dnb-backup run                    stay running: back up every day at DNB_BACKUP_SCHEDULE_UTC
#   dnb-backup list                   list backups (newest first)
#   dnb-backup restore <name|latest> --yes [--force]
#                                     replace the database with a backup (stop the API first)
#
# Backups are `pg_dump -Fc` archives encrypted to an age PUBLIC key: this server can write backups
# but cannot read them. Restoring needs the matching private key (DNB_BACKUP_AGE_IDENTITY_FILE).
# The database encryption key (DNB_ENCRYPTION_KEY) is NOT in the backup: keep a copy of it too.
#
# Configuration (environment):
#   PGHOST PGPORT PGUSER PGPASSWORD   a PostgreSQL superuser (row-level security must not filter the dump)
#   DNB_BACKUP_DATABASE               database to back up (default: dnb)
#   DNB_BACKUP_OWNER                  role that owns it, recreated on restore (default: dnb)
#   DNB_BACKUP_AGE_RECIPIENTS         one or more age public keys (age1...), space or comma separated
#   DNB_BACKUP_AGE_IDENTITY_FILE      private key file, only for restore (default: /run/secrets/dnb-backup-key)
#   DNB_BACKUP_DIR                    local destination directory (default: /backups; "" = no local copy)
#   DNB_BACKUP_S3_BUCKET              S3-compatible bucket ("" = no S3 copy), with AWS_ACCESS_KEY_ID,
#   DNB_BACKUP_S3_PREFIX              AWS_SECRET_ACCESS_KEY and optionally DNB_BACKUP_S3_ENDPOINT
#   DNB_BACKUP_S3_ENDPOINT            (MinIO, R2, Backblaze...) and DNB_BACKUP_S3_REGION
#   DNB_BACKUP_SCHEDULE_UTC           daily time for `run` (default: 02:30)
#   DNB_BACKUP_KEEP_DAILY             newest backups kept, one per day (default: 7)
#   DNB_BACKUP_KEEP_WEEKLY            plus the newest backup of each of this many weeks (default: 4)
set -eu
umask 077   # dumps (unencrypted until age has run) and backups are readable by this user only

DB="${DNB_BACKUP_DATABASE:-dnb}"
OWNER="${DNB_BACKUP_OWNER:-dnb}"
DIR="${DNB_BACKUP_DIR-/backups}"
BUCKET="${DNB_BACKUP_S3_BUCKET:-}"
PREFIX="${DNB_BACKUP_S3_PREFIX:-dnb}"
SCHEDULE="${DNB_BACKUP_SCHEDULE_UTC:-02:30}"
KEEP_DAILY="${DNB_BACKUP_KEEP_DAILY:-7}"
KEEP_WEEKLY="${DNB_BACKUP_KEEP_WEEKLY:-4}"
# `NAME=   # a comment` in .env: Docker Compose passes the comment as the value. Such a setting counts as not set.
case "${DNB_BACKUP_S3_ENDPOINT:-}" in '#'*) unset DNB_BACKUP_S3_ENDPOINT ;; esac
case "${AWS_ACCESS_KEY_ID:-}" in '#'*) unset AWS_ACCESS_KEY_ID ;; esac
IDENTITY="${DNB_BACKUP_AGE_IDENTITY_FILE:-/run/secrets/dnb-backup-key}"
NAME_RE='^dnb-[0-9]{8}T[0-9]{6}Z\.dump\.age$'
WORK="${TMPDIR:-/tmp}/dnb-backup.$$"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# rclone remote for the bucket, configured entirely from the environment (no config file).
s3() {
  remote=":s3,provider=Other,env_auth=true"
  [ -n "${DNB_BACKUP_S3_ENDPOINT:-}" ] && remote="$remote,endpoint='$DNB_BACKUP_S3_ENDPOINT'"
  [ -n "${DNB_BACKUP_S3_REGION:-}" ] && remote="$remote,region='$DNB_BACKUP_S3_REGION'"
  printf '%s:%s/%s' "$remote" "$BUCKET" "$PREFIX"
}
rc() { rclone --config /dev/null --retries 3 --low-level-retries 5 "$@"; }

recipients() {
  [ -n "${DNB_BACKUP_AGE_RECIPIENTS:-}" ] || die "DNB_BACKUP_AGE_RECIPIENTS is not set (create a key pair with: dnb-backup keygen)"
  args=""
  for r in $(printf '%s' "$DNB_BACKUP_AGE_RECIPIENTS" | tr ',' ' '); do
    case "$r" in age1*) args="$args -r $r" ;; *) die "not an age public key: $r" ;; esac
  done
  printf '%s' "$args"
}
# Bad retention values must never make pruning delete everything (including the backup just taken).
retention() {
  case "$KEEP_DAILY" in ''|*[!0-9]*) die "DNB_BACKUP_KEEP_DAILY must be a whole number" ;; esac
  case "$KEEP_WEEKLY" in ''|*[!0-9]*) die "DNB_BACKUP_KEEP_WEEKLY must be a whole number" ;; esac
  [ "$KEEP_DAILY" -ge 1 ] || die "DNB_BACKUP_KEEP_DAILY must be at least 1"
}
destinations() {
  [ -n "$DIR" ] || [ -n "$BUCKET" ] || die "no destination: set DNB_BACKUP_DIR and/or DNB_BACKUP_S3_BUCKET"
}

# Record the outcome in the database (table backup_runs, created by the API's migrations) so the console
# and /metrics can show it. Best effort: a missing table (API never started) must not fail the backup.
record() { # ok started size file destinations error
  psql -X -q -v ON_ERROR_STOP=1 -d "$DB" \
    -v ok="$1" -v started="$2" -v size="$3" -v file="$4" -v dest="$5" -v err="$6" >/dev/null 2>&1 <<'SQL' || log "warning: could not record the result in backup_runs"
INSERT INTO backup_runs (started_at, finished_at, ok, size_bytes, file_name, destinations, error)
VALUES (:'started', now(), :'ok', NULLIF(:'size', '')::bigint, NULLIF(:'file', ''), NULLIF(:'dest', ''), NULLIF(:'err', ''));
SQL
}

backup() {
  destinations; retention
  r="$(recipients)"
  rm -rf "$WORK"; mkdir -p "$WORK"
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  name="dnb-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
  log "backing up database $DB to $name"
  if ! err="$(do_backup "$r" "$name" 2>&1 >/dev/null)"; then
    log "backup FAILED: $err"
    record false "$started" "" "$name" "" "$(printf '%s' "$err" | tail -c 900)"
    rm -rf "$WORK"                         # never leave a (possibly unencrypted) dump behind
    return 1
  fi
  size="$(wc -c < "$WORK/$name" | tr -d ' ')"
  rm -rf "$WORK"                           # `run` keeps going: scratch must not pile up between days
  dest=""; [ -n "$DIR" ] && dest="local"; [ -n "$BUCKET" ] && dest="${dest:+$dest,}s3"
  record true "$started" "$size" "$name" "$dest" ""
  log "backup OK: $name ($size bytes) -> $dest"
  prune || log "warning: pruning old backups failed (the new backup is safe)"
}
# Runs as an `if` condition, where `set -e` does not apply: every step returns on failure explicitly.
do_backup() {
  pg_dump -Fc --no-password -d "$DB" -f "$WORK/db.dump" || return 1
  pg_restore --list "$WORK/db.dump" >/dev/null || { echo "pg_dump produced an unreadable archive" >&2; return 1; }
  # shellcheck disable=SC2086 # $1 is a list of "-r key" arguments
  age $1 -o "$WORK/$2" "$WORK/db.dump" || return 1
  rm -f "$WORK/db.dump"
  if [ -n "$DIR" ]; then
    mkdir -p "$DIR" && cp "$WORK/$2" "$DIR/.$2.part" && mv "$DIR/.$2.part" "$DIR/$2" || { echo "could not write to $DIR" >&2; return 1; }
  fi
  if [ -n "$BUCKET" ]; then rc copyto "$WORK/$2" "$(s3)/$2" || { echo "upload to bucket $BUCKET failed" >&2; return 1; }; fi
}

# Names of backups in a destination, newest first.
# shellcheck disable=SC2010 # only names matching the strict backup pattern are used
names_local() { [ -d "$DIR" ] && ls -1 "$DIR" | grep -E "$NAME_RE" | sort -r || true; }
names_s3() { rc lsf --files-only "$(s3)/" | grep -E "$NAME_RE" | sort -r || true; }

# Which names to delete: keep the newest per day for KEEP_DAILY days, plus the newest per ISO week for
# KEEP_WEEKLY weeks. Input and output: names, newest first.
expired() {
  days=0; weeks=0; lastday=""; lastweek=""
  while read -r n; do
    d="$(printf '%s' "$n" | cut -c5-12)"
    w="$(date -u -d "$(printf '%s' "$d" | sed -E 's/(....)(..)(..)/\1-\2-\3/')" +%G%V)"
    keep=no
    if [ "$d" != "$lastday" ]; then lastday="$d"; days=$((days + 1)); [ "$days" -le "$KEEP_DAILY" ] && keep=yes; fi
    if [ "$w" != "$lastweek" ]; then lastweek="$w"; weeks=$((weeks + 1)); [ "$weeks" -le "$KEEP_WEEKLY" ] && keep=yes; fi
    [ "$keep" = no ] && printf '%s\n' "$n"
  done
  return 0
}
prune() {
  retention
  if [ -n "$DIR" ]; then names_local | expired | while read -r n; do log "pruning $DIR/$n"; rm -f "$DIR/$n"; done; fi
  if [ -n "$BUCKET" ]; then names_s3 | expired | while read -r n; do log "pruning s3 $n"; rc deletefile "$(s3)/$n"; done; fi
}

list() {
  destinations
  if [ -n "$DIR" ]; then names_local | while read -r n; do printf 'local  %s  %s bytes\n' "$n" "$(wc -c < "$DIR/$n" | tr -d ' ')"; done; fi
  if [ -n "$BUCKET" ]; then names_s3 | sed 's/^/s3     /'; fi
}

fetch() { # name|latest -> path of the encrypted file in $WORK
  want="$1"; mkdir -p "$WORK"
  if [ "$want" = latest ]; then
    want="$( { names_local; [ -n "$BUCKET" ] && names_s3; } | sort -r | head -1)"
    [ -n "$want" ] || die "no backups found"
    log "latest backup: $want"
  fi
  printf '%s' "$want" | grep -Eq "$NAME_RE" || die "not a backup name: $want (see 'dnb-backup list')"
  if [ -n "$DIR" ] && [ -f "$DIR/$want" ]; then cp "$DIR/$want" "$WORK/$want"
  elif [ -n "$BUCKET" ]; then rc copyto "$(s3)/$want" "$WORK/$want" || die "could not download $want"
  else die "backup not found: $want"; fi
  printf '%s' "$WORK/$want"
}

restore() {
  name=""; yes=no; force=no
  for a in "$@"; do case "$a" in --yes) yes=yes ;; --force) force=yes ;; -*) die "unknown option $a" ;; *) name="$a" ;; esac; done
  [ -n "$name" ] || die "usage: dnb-backup restore <name|latest> --yes [--force]"
  # The private key: a mounted file, or else standard input (docker compose run -T ... < key.txt), so it is
  # never copied onto the server and a host file readable only by its owner still works.
  if [ -r "$IDENTITY" ]; then key="$IDENTITY"
  elif [ ! -t 0 ]; then key=-
  else die "no private key: pipe it in (... restore latest --yes < key.txt, with docker compose run -T) or mount it at $IDENTITY"; fi
  enc="$(fetch "$name")" || exit 1
  log "decrypting and checking $(basename "$enc")"
  age -d -i "$key" -o "$WORK/db.dump" "$enc" || die "decryption failed (wrong private key?)"
  pg_restore --list "$WORK/db.dump" >/dev/null || die "the backup archive is damaged"
  [ "$yes" = yes ] || die "this REPLACES database $DB with the backup. Re-run with --yes to proceed"
  others="$(psql -X -At -d postgres -v db="$DB" <<'SQL'
SELECT count(*) FROM pg_stat_activity WHERE datname = :'db' AND pid <> pg_backend_pid();
SQL
)"
  if [ "$others" != 0 ] && [ "$force" = no ]; then
    die "$others connection(s) to $DB are open: stop the API first (docker compose stop api), or add --force"
  fi
  # Into a second database first: a restore that fails half-way (disk full, damaged archive) must leave the
  # current one as it was. Needs free space for both until the swap.
  log "restoring into ${DB}_restoring"
  psql -X -q -v ON_ERROR_STOP=1 -d postgres -v db="${DB}_restoring" -v owner="$OWNER" <<'SQL'
-- Roles and memberships live outside the database dump. On a brand-new server recreate what migration 011
-- set up: the NOLOGIN role row-level security runs under, granted to the owner (the API refuses to start
-- without it).
SELECT 'CREATE ROLE dnb_app NOLOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dnb_app') \gexec
SELECT format('GRANT dnb_app TO %I', :'owner') \gexec
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
CREATE DATABASE :"db" OWNER :"owner";
SQL
  if ! pg_restore --exit-on-error --no-password -d "${DB}_restoring" "$WORK/db.dump"; then
    psql -X -q -d postgres -v db="${DB}_restoring" <<'SQL' || true
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
SQL
    die "restore failed; database $DB was NOT changed"
  fi
  log "replacing database $DB"
  psql -X -q -v ON_ERROR_STOP=1 -d postgres -v db="$DB" -v new="${DB}_restoring" <<'SQL'
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
ALTER DATABASE :"new" RENAME TO :"db";
SQL
  log "restore OK. Start the API (docker compose start api): it applies any newer migrations on start."
  log "Sessions created after this backup are gone; users sign in again. Connectors reconnect on their own."
}

check() {
  destinations; retention; recipients >/dev/null
  psql -X -At -d "$DB" -c 'SELECT 1' >/dev/null || die "cannot connect to database $DB"
  log "database $DB: reachable"
  if [ -n "$DIR" ]; then mkdir -p "$DIR" && [ -w "$DIR" ] || die "$DIR is not writable"; log "local: $DIR writable"; fi
  if [ -n "$BUCKET" ]; then rc lsf --max-depth 1 "$(s3)/" >/dev/null || die "cannot list bucket $BUCKET"; log "s3: bucket $BUCKET reachable"; fi
  log "configuration OK"
}

keygen() {
  k="$(age-keygen 2>/dev/null)"            # kept in memory only: the private key never touches this server's disk
  pub="$(printf '%s\n' "$k" | grep -o 'age1[0-9a-z]*')"
  cat >&2 <<EOF
Public key (single server: BACKUP_AGE_RECIPIENTS in .env; elsewhere: DNB_BACKUP_AGE_RECIPIENTS):

    $pub

Private key below. Store it OFFLINE (password manager, safe), never on this server: anyone with it can
read every backup. You need it only to restore.
EOF
  printf '%s\n' "$k"
}

run() {
  case "$SCHEDULE" in [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;; *) die "DNB_BACKUP_SCHEDULE_UTC must be HH:MM (UTC, 00:00-23:59)" ;; esac
  # Not configured yet (or the database is still starting): say why and retry, instead of a restart loop.
  until (check); do log "backups are NOT running: fix the configuration above (retrying in 10 minutes)"; sleep 600 & wait $!; done
  # New install or upgrade: the API is still creating the tables. A backup now could not be recorded, and the
  # console would warn about a missing backup until tomorrow. Back up anyway if the API never gets there.
  n=0
  while [ "$(psql -X -At -d "$DB" -c "SELECT to_regclass('public.backup_runs') IS NOT NULL" 2>/dev/null)" != t ] && [ "$n" -lt 60 ]; do
    [ "$n" -gt 0 ] || log "waiting for the API to prepare the database (up to 5 minutes)"
    n=$((n + 1)); sleep 5 & wait $!
  done
  # New install, or the container was down at the scheduled time: don't wait up to a day for the first backup.
  recent="$(psql -X -At -d "$DB" -c "SELECT count(*) FROM backup_runs WHERE ok AND finished_at > now() - interval '24 hours'" 2>/dev/null || echo 0)"
  if [ "$recent" = 0 ]; then log "no successful backup in the last 24 hours: backing up now"; backup || true; fi
  log "scheduled daily at $SCHEDULE UTC"
  while :; do
    now="$(date -u +%s)"; next="$(date -u -d "$(date -u +%Y-%m-%d) $SCHEDULE" +%s)"
    [ "$next" -le "$now" ] && next=$((next + 86400))
    sleep $((next - now)) & wait $!       # in the background so `docker stop` (TERM) is handled at once
    backup || true                        # recorded as failed; the console and alerts pick it up
  done
}

cmd="${1:-help}"; [ $# -gt 0 ] && shift
case "$cmd" in
  backup) backup ;;
  run) run ;;
  list) list ;;
  restore) restore "$@" ;;
  check) check ;;
  keygen) keygen ;;
  expired) expired ;;                    # for tests: names on stdin, expired names out
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; [ "$cmd" = help ] ;;
esac
