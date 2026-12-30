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
WORK=""   # scratch folder of this run (see scratch)

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
cleanup() { [ -z "$WORK" ] || rm -rf "$WORK"; WORK=""; }
# A folder of its own for every run: in containers every command is process 1, and `list` next to a running backup must not
# share (and delete) its files.
scratch() { cleanup; mkdir -p "${TMPDIR:-/tmp}"; WORK="$(mktemp -d "${TMPDIR:-/tmp}/dnb-backup.XXXXXX")" || die "cannot create a scratch folder in ${TMPDIR:-/tmp}"; }
# One backup or restore at a time on this server: a backup of a half-restored database is worth nothing. Waits, up to an hour.
exclusive() {
  mkdir -p "${TMPDIR:-/tmp}"; exec 9>"${TMPDIR:-/tmp}/dnb-backup.lock"; waited=0
  until flock -n 9; do   # busybox's flock knows no time limit
    [ "$waited" -gt 0 ] || log "waiting for another backup or restore to finish"
    waited=$((waited + 1)); [ "$waited" -le 720 ] || die "another backup or restore has been running for an hour"
    sleep 5 & wait $!
  done
  # Nobody else is at work now: what a killed run left here (an unencrypted dump!) goes at once.
  find "${TMPDIR:-/tmp}" -maxdepth 1 -type d -name 'dnb-backup.*' -exec rm -rf {} + 2>/dev/null || true
}
JOB=""   # the dump runs in the background, so that TERM (docker stop) is handled at once and not after hours
stop() { [ -z "$JOB" ] || kill "$JOB" 2>/dev/null || true; cleanup; exit "$1"; }
trap cleanup EXIT
trap 'stop 130' INT
trap 'stop 143' TERM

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
    case "$r" in age1*) args="$args -r $r" ;; AGE-SECRET-KEY*) die "DNB_BACKUP_AGE_RECIPIENTS holds the PRIVATE key. Put the public key (age1...) there, and make a new pair: this one was on the server" ;; *) die "not an age public key: $r" ;; esac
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

# Record the outcome in the database (table backup_runs, part of the API's schema) so the console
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
  exclusive; scratch
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  name="dnb-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
  log "backing up database $DB to $name"
  do_backup "$r" "$name" >/dev/null 2>"$WORK/err" & JOB=$!
  if ! wait "$JOB"; then
    JOB=""; err="$(cat "$WORK/err")"
    log "backup FAILED: $err"
    record false "$started" "" "$name" "" "$(printf '%s' "$err" | tail -c 900)"
    cleanup; flock -u 9                    # never leave a (possibly unencrypted) dump behind
    # Only the upload failed: the local copy is good, and the old ones must go all the same, or every try fills the disk further.
    if [ -n "$DIR" ] && [ -f "$DIR/$name" ]; then retention; prune_local; fi
    return 1
  fi
  JOB=""; size="$(wc -c < "$WORK/$name" | tr -d ' ')"
  sum="$(sha256sum "$WORK/$name" | cut -d" " -f1)"
  cleanup; flock -u 9                      # `run` keeps going: scratch must not pile up between days
  dest=""; [ -n "$DIR" ] && dest="local"; [ -n "$BUCKET" ] && dest="${dest:+$dest,}s3"
  record true "$started" "$size" "$name" "$dest" ""
  log "backup OK: $name ($size bytes, sha256 $sum) -> $dest"
  prune || log "warning: pruning old backups failed (the new backup is safe)"
}
# Runs as an `if` condition, where `set -e` does not apply: every step returns on failure explicitly.
# pg_dump refuses a server newer than itself, and an older server can't read a newer dump: use the client of the server's version.
client() {
  v="$(psql -X -At -d "${1:-$DB}" -c 'SHOW server_version_num' | cut -c1-2)" || return 1
  own="$(/usr/local/bin/pg_dump --version | sed -E 's/[^0-9]*([0-9]+).*/\1/')"
  [ "$v" = "$own" ] && return 0
  [ -x "/usr/libexec/postgresql$v/pg_dump" ] || { echo "this backup image has no client for PostgreSQL $v (it has $own$(ls -d /usr/libexec/postgresql[0-9]* 2>/dev/null | sed 's/.*postgresql/, /' | tr -d '\n')): use the image of a newer release" >&2; return 1; }
  # Its own library too: the image has the one of PostgreSQL 16 in /usr/local/lib, which comes first otherwise.
  export PATH="/usr/libexec/postgresql$v:$PATH" LD_LIBRARY_PATH=/usr/lib
}
do_backup() {
  client || return 1
  pg_dump -Fc --no-password -d "$DB" -f "$WORK/db.dump" || return 1
  pg_restore --list "$WORK/db.dump" >/dev/null || { echo "pg_dump produced an unreadable archive" >&2; return 1; }
  # shellcheck disable=SC2086 # $1 is a list of "-r key" arguments
  age $1 -o "$WORK/$2" "$WORK/db.dump" || return 1
  rm -f "$WORK/db.dump"
  if [ -n "$DIR" ]; then
    rm -f "$DIR"/.dnb-*.part              # of a run that was cut off: only one runs at a time
    mkdir -p "$DIR" && cp "$WORK/$2" "$DIR/.$2.part" && mv "$DIR/.$2.part" "$DIR/$2" || { rm -f "$DIR/.$2.part"; echo "could not write to $DIR" >&2; return 1; }
  fi
  if [ -n "$BUCKET" ]; then rc copyto "$WORK/$2" "$(s3)/$2" || { echo "upload to bucket $BUCKET failed" >&2; return 1; }; fi
}

# Names of backups in a destination, newest first.
# shellcheck disable=SC2010 # only names matching the strict backup pattern are used
names_local() { [ -d "$DIR" ] && ls -1 "$DIR" | grep -E "$NAME_RE" | sort -r || true; }
names_s3() { # fails if the bucket cannot be listed: "no backups there" and "no access" are different things
  found="$(rc lsf --files-only "$(s3)/")" || { echo "cannot list bucket $BUCKET" >&2; return 1; }
  printf '%s\n' "$found" | grep -E "$NAME_RE" | sort -r || true
}

# Which names to delete: keep the newest per day for KEEP_DAILY days, plus the newest per ISO week for
# KEEP_WEEKLY weeks. Never one of the last 48 hours: that may be the backup made just before an upgrade, which the nightly run of
# the same day would otherwise replace by one of the new version. Input and output: names, newest first.
expired() {
  young="dnb-$(date -u -d "@$(( $(date -u +%s) - 172800 ))" +%Y%m%dT%H%M%SZ).dump.age"
  days=0; weeks=0; lastday=""; lastweek=""
  while read -r n; do
    d="$(printf '%s' "$n" | cut -c5-12)"
    w="$(date -u -d "$(printf '%s' "$d" | sed -E 's/(....)(..)(..)/\1-\2-\3/')" +%G%V)"
    keep=no
    if [ "$d" != "$lastday" ]; then lastday="$d"; days=$((days + 1)); [ "$days" -le "$KEEP_DAILY" ] && keep=yes; fi
    if [ "$w" != "$lastweek" ]; then lastweek="$w"; weeks=$((weeks + 1)); [ "$weeks" -le "$KEEP_WEEKLY" ] && keep=yes; fi
    if [ "$keep" = no ] && expr "$n" \< "$young" >/dev/null; then printf '%s\n' "$n"; fi
  done
  return 0
}
prune_local() { names_local | expired | while read -r n; do log "pruning $DIR/$n"; rm -f "$DIR/$n"; done; }
prune() {
  retention
  if [ -n "$DIR" ]; then prune_local; fi
  if [ -n "$BUCKET" ]; then all="$(names_s3)" || return 1; printf '%s\n' "$all" | grep . | expired | while read -r n; do log "pruning s3 $n"; rc deletefile "$(s3)/$n"; done; fi
}

list() {
  destinations
  if [ -n "$DIR" ]; then names_local | while read -r n; do printf 'local  %s  %s bytes\n' "$n" "$(wc -c < "$DIR/$n" | tr -d ' ')"; done; fi
  if [ -n "$BUCKET" ]; then all="$(names_s3)" || die "cannot list bucket $BUCKET"; printf '%s\n' "$all" | grep . | sed 's/^/s3     /' || true; fi
}

fetch() { # name|latest -> path of the encrypted file in $WORK
  want="$1"
  if [ "$want" = latest ]; then
    remote=""; if [ -n "$BUCKET" ]; then remote="$(names_s3)" || die "cannot list bucket $BUCKET, so the latest backup is unknown. Name one from the local copies, or fix the access"; fi
    # A name from the future was not written by this tool (or by a server with a wrong clock): never the automatic choice.
    limit="dnb-$(date -u -d "@$(( $(date -u +%s) + 3600 ))" +%Y%m%dT%H%M%SZ).dump.age"
    want="$( { names_local; printf '%s\n' "$remote"; } | grep . | sort -r | awk -v limit="$limit" '$0 <= limit { print; exit }')"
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
  exclusive; scratch
  enc="$(fetch "$name")" || exit 1
  client postgres || die "no fitting PostgreSQL client in this image; database $DB was NOT changed"
  log "decrypting and checking $(basename "$enc") ($(wc -c < "$enc" | tr -d ' ') bytes, sha256 $(sha256sum "$enc" | cut -d" " -f1))"
  age -d -i "$key" -o "$WORK/db.dump" "$enc" || die "decryption failed (wrong private key?)"
  pg_restore --list "$WORK/db.dump" >/dev/null || die "the backup archive is damaged"
  if [ "$yes" != yes ]; then log "The backup is readable and nothing was changed. To REPLACE database $DB with it, run this again with --yes"; exit 2; fi
  others="$(psql -X -At -d postgres -v db="$DB" <<'SQL'
SELECT count(*) FROM pg_stat_activity WHERE datname = :'db' AND pid <> pg_backend_pid();
SQL
)"
  if [ "$others" != 0 ] && [ "$force" = no ]; then
    die "$others connection(s) to $DB are open: stop the API first (docker compose stop api traffic), or add --force"
  fi
  # Roles live outside the dump, too, and it names some: the owner, and those the installation guide gives rights to (dnb_backup).
  # They are made without a login here; whoever used one gives it its password again.
  [ "$(psql -X -At -d postgres -v r="$OWNER" <<'SQL'
SELECT count(*) FROM pg_roles WHERE rolname = :'r';
SQL
)" = 1 ] || die "the role $OWNER doesn't exist on this server: create it first, as in the installation guide. Database $DB was NOT changed"
  pg_restore --schema-only -f "$WORK/schema.sql" "$WORK/db.dump" || die "the backup archive is damaged"
  sed -nE 's/^GRANT .* TO "?([^";]+)"?( WITH GRANT OPTION)?;$/\1/p; s/^ALTER .* OWNER TO "?([^";]+)"?;$/\1/p' "$WORK/schema.sql" | sort -u | while read -r role; do
    [ "$role" != PUBLIC ] || continue
    psql -X -q -v ON_ERROR_STOP=1 -d postgres -v r="$role" <<'SQL' || exit 1
SELECT format('CREATE ROLE %I NOLOGIN', :'r') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'r') \gexec
SQL
  done || die "could not create the roles the backup names; database $DB was NOT changed"
  # Into a second database first: a restore that fails half-way (disk full, damaged archive) must leave the
  # current one as it was. Needs free space for both until the swap.
  log "restoring into ${DB}_restoring"
  psql -X -q -v ON_ERROR_STOP=1 -d postgres -v db="${DB}_restoring" -v owner="$OWNER" <<'SQL'
-- Roles and memberships live outside the database dump. On a brand-new server recreate what the schema
-- set up: the NOLOGIN role that holds the app's privileges, which the owner may hand on (WITH ADMIN OPTION): the API
-- creates its own login role in it when it starts, and refuses to start without one.
SELECT 'CREATE ROLE dnb_app NOLOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dnb_app') \gexec
SELECT format('GRANT dnb_app TO %I WITH ADMIN OPTION', :'owner') \gexec
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
CREATE DATABASE :"db" OWNER :"owner";
SQL
  if ! pg_restore --exit-on-error --no-password -d "${DB}_restoring" "$WORK/db.dump"; then
    psql -X -q -d postgres -v db="${DB}_restoring" <<'SQL' || true
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
SQL
    die "restore failed; database $DB was NOT changed"
  fi
  # Whatever was signed in when the backup was taken may have been revoked since (a stolen session, a dismissed colleague).
  psql -X -q -v ON_ERROR_STOP=1 -d "${DB}_restoring" <<'SQL' || die "could not end the old sessions; database $DB was NOT changed"
DO $$ BEGIN
  IF to_regclass('public.user_sessions') IS NOT NULL THEN UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL; END IF;
  IF to_regclass('public.access_sessions') IS NOT NULL THEN UPDATE access_sessions SET terminated_at = now(), termination_reason = 'database restored' WHERE terminated_at IS NULL; END IF;
  IF to_regclass('public.agent_tokens') IS NOT NULL THEN UPDATE agent_tokens SET revoked_at = now() WHERE revoked_at IS NULL; END IF;
END $$;
SQL
  log "replacing database $DB"
  psql -X -q -v ON_ERROR_STOP=1 -d postgres -v db="$DB" -v new="${DB}_restoring" <<'SQL'
DROP DATABASE IF EXISTS :"db" WITH (FORCE);
ALTER DATABASE :"new" RENAME TO :"db";
SQL
  log "restore OK. Start the API (docker compose start api traffic): it updates the schema on start if it is newer."
  log "Everyone signs in again. Connectors reconnect on their own."
  log "What was disabled or revoked after this backup (people, devices, connectors, agents, tokens) is ACTIVE again: repeat it now."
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
  k="$(age-keygen 2>/dev/null)"            # never written to a file by this tool (Docker's log of this container goes with --rm)
  pub="$(printf '%s\n' "$k" | grep -o 'age1[0-9a-z]*')"
  cat >&2 <<EOF
Public key (single server: BACKUP_AGE_RECIPIENTS in .env; elsewhere: DNB_BACKUP_AGE_RECIPIENTS):

    $pub

Private key below. Store it OFFLINE (password manager, safe), never on this server: anyone with it can
read every backup. You need it only to restore.
EOF
  printf '%s\n' "$k"
}

# A database restart or a network failure at 02:30 must not cost a whole day: 5 more tries, an hour apart. Every failure is
# recorded; the console and alerts pick it up.
persistent() {
  tries=0
  until backup; do tries=$((tries + 1)); [ "$tries" -le 5 ] || return 0; log "trying again in an hour ($tries of 5)"; sleep 3600 & wait $!; done
}

run() {
  exclusive; flock -u 9      # clears what a killed run left behind, now and not at the next backup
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
  if [ "$recent" = 0 ]; then log "no successful backup in the last 24 hours: backing up now"; persistent; fi
  log "scheduled daily at $SCHEDULE UTC"
  while :; do
    now="$(date -u +%s)"; next="$(date -u -d "$(date -u +%Y-%m-%d) $SCHEDULE" +%s)"
    [ "$next" -le "$now" ] && next=$((next + 86400))
    sleep $((next - now)) & wait $!       # in the background so `docker stop` (TERM) is handled at once
    persistent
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
