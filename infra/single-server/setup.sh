#!/usr/bin/env bash
# Set up Do Not Believe on this server, in one go: asks for your two names and your email, generates every secret
# and the backup key pair, writes .env (private to you), starts everything and prints your first sign-in link.
#
#   cd infra/single-server && ./setup.sh            published images (the release you checked out)
#   ./setup.sh --build                               build the images from this checkout instead
#   ./setup.sh --offline                             on a server without internet: from the bundle (docs/install-offline.md)
#   ./setup.sh --no-start                            prepare everything, start later with: docker compose up -d
#
# Answers can come from the environment instead of questions (for automation): SETUP_CONSOLE_HOST, SETUP_APPS_DOMAIN,
# SETUP_ADMIN_EMAIL, SETUP_ORG_NAME, SETUP_ACME_EMAIL, and SETUP_SAVED=yes once the two secrets are stored.
set -euo pipefail
cd "$(dirname "$0")"

BUILD=0; START=1; OFFLINE=0
for a in "$@"; do
  case "$a" in
    --build) BUILD=1 ;;
    --offline) OFFLINE=1 ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (see ./setup.sh --help)" >&2; exit 2 ;;
  esac
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
die() { printf '\n\033[31m✖ %s\033[0m\n' "$*" >&2; exit 1; }
ok() { printf '\033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '\033[33m!\033[0m %s\n' "$*"; }

# ---- What this server needs ---------------------------------------------------------------------------------------
command -v docker >/dev/null || die "Docker is not installed. Install Docker Engine 24 or later with the Compose plugin: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is missing: https://docs.docker.com/compose/install/linux/"
docker info >/dev/null 2>&1 || die "Docker is installed but this user can't use it. Run with sudo, or add yourself to the docker group."
command -v openssl >/dev/null || die "openssl is missing (it generates the secrets). Install it, e.g. sudo apt install openssl."
[[ -e .env ]] && die ".env exists already: this server is set up. To set it up again, run: docker compose down && docker volume rm dnb_pgdata   (this deletes the database; backups and certificates stay), and then move .env away. To change an answer only, edit .env and run: docker compose up -d"
# New passwords and a new encryption key can't open the database of an earlier installation.
if docker volume inspect dnb_pgdata >/dev/null 2>&1; then
  die "There is a database of an earlier installation here (Docker volume dnb_pgdata), but no .env. Put its .env back into this folder and run: docker compose up -d. Only if you don't need that data any more, delete it first: docker volume rm dnb_pgdata"
fi
if [[ "$OFFLINE" = 1 ]]; then
  [[ -e ../../images.tar.gz ]] || die "images.tar.gz is missing: run this in the folder infra/single-server of the unpacked bundle (scripts/offline-bundle.sh makes it)."
  # Let's Encrypt can't be asked from here, so the certificate has to be there first.
  if [[ ! -e certs/fullchain.pem || ! -e certs/privkey.pem ]] && ! grep -q '^ACME_DIRECTORY=.' .env.example; then
    die "Put your certificate into certs/fullchain.pem and its key into certs/privkey.pem first. It must be for the console's name and for *.<the apps' name> (docs/install-offline.md, step 3)."
  fi
fi
# Read by other users inside the containers; under a strict umask git makes them private. They hold no secrets.
chmod a+r postgres-init.sh 2>/dev/null || true

# ---- Questions ----------------------------------------------------------------------------------------------------
# ask <variable> <question> <default> <check>: an answer from SETUP_<variable>, or typed; asked again until the check passes.
ask() {
  local var=$1 question=$2 default=$3 check=$4 value from_env="SETUP_$1"
  value="${!from_env:-}"
  while :; do
    if [[ -z "$value" ]]; then
      if [[ -t 0 ]]; then read -r -p "$question${default:+ [$default]}: " value; value="${value:-$default}"
      elif [[ -n "$default" ]]; then value=$default
      else die "No answer for $question (set $from_env when running without a terminal)."; fi
    fi
    if problem=$($check "$value"); then printf -v "$var" '%s' "$value"; return; fi
    warn "$problem"; [[ -n "${!from_env:-}" ]] && die "$from_env: $problem"; value=""
  done
}
host_check() {
  [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo "Enter a name such as access.example.com (lowercase, no https://)."; return 1; }
}
email_check() { [[ "$1" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || { echo "Enter an email address."; return 1; }; }
text_check() { [[ -n "$1" ]] && [[ "${#1}" -le 80 ]] && [[ "$1" != *$'\n'* ]] || { echo "Enter up to 80 characters."; return 1; }; }

bold "Do Not Believe: set up this server"
echo "You need: a domain you control, and two DNS records pointing at this server (docs/install.md, step 2)."
echo
ask CONSOLE_HOST "The console's name (people open it, e.g. access.example.com)" "" host_check
apps_check() {
  host_check "$1" || return 1
  if [[ "$1" = "$CONSOLE_HOST" ]] || [[ "$CONSOLE_HOST" == *".$1" ]] || [[ "$1" == *".$CONSOLE_HOST" ]]; then
    echo "The apps' name must not be the console's name, contain it, or be part of it. Use e.g. apps.example.com, or better a domain of its own (example-apps.com)."; return 1
  fi
}
ask APPS_DOMAIN "The apps' name (each app gets an address below it, e.g. apps.example.com)" "" apps_check
ask ADMIN_EMAIL "Your email (you become the first administrator)" "" email_check
ask ORG_NAME "Your organization's name" "" text_check
if [[ "$OFFLINE" = 1 ]]; then ACME_EMAIL="$ADMIN_EMAIL"; else ask ACME_EMAIL "Contact address for the Let's Encrypt account" "$ADMIN_EMAIL" email_check; fi

# DNS: certificates are created on the first visit, and fail if the names don't point here yet.
if command -v getent >/dev/null; then
  for n in "$CONSOLE_HOST" "wiki.$APPS_DOMAIN"; do
    if getent hosts "$n" >/dev/null; then ok "$n resolves ($(getent hosts "$n" | awk '{print $1; exit}'))"
    else warn "$n doesn't resolve yet. Create the records (docs/install.md, step 2) before you open the console."; fi
  done
fi

# ---- .env ---------------------------------------------------------------------------------------------------------
umask 077
tmp=$(mktemp .env.XXXXXX); trap 'rm -f "$tmp"' EXIT
cp .env.example "$tmp"
quoted() {    # as Docker Compose reads it back: in single quotes nothing is special but the quote itself
  if [[ "$1" =~ ^[A-Za-z0-9@%+=:,./_-]*$ ]]; then printf '%s' "$1"
  elif [[ "$1" != *"'"* && "$1" != *\\* ]]; then printf "'%s'" "$1"
  else local v=${1//\\/\\\\}; v=${v//\"/\\\"}; v=${v//\$/\$\$}; printf '"%s"' "$v"; fi
}
set_var() {   # set_var NAME VALUE: replaces the line NAME=… (any value)
  NAME="$1" VALUE="$(quoted "$2")" awk 'BEGIN { n = ENVIRON["NAME"]; v = ENVIRON["VALUE"] } index($0, n "=") == 1 { print n "=" v; done = 1; next } { print } END { if (!done) print n "=" v }' "$tmp" > "$tmp.new"
  mv "$tmp.new" "$tmp"
}
ENCRYPTION_KEY=$(openssl rand -base64 32)
set_var CONSOLE_HOST "$CONSOLE_HOST"; set_var APPS_DOMAIN "$APPS_DOMAIN"; set_var ACME_EMAIL "$ACME_EMAIL"
set_var ADMIN_EMAIL "$ADMIN_EMAIL"; set_var ORG_NAME "$ORG_NAME"
set_var DNB_ENCRYPTION_KEY "$ENCRYPTION_KEY"
set_var POSTGRES_PASSWORD "$(openssl rand -hex 24)"; set_var DNB_DB_PASSWORD "$(openssl rand -hex 24)"
mv "$tmp" .env; chmod 600 .env
# Until the two secrets are saved, this server isn't set up: whatever ends the script before (a failed step, a lost connection)
# takes .env back, and the next run begins again. Nothing uses it before the start.
SAVED=0
trap 'rm -f "$tmp"; [[ "$SAVED" = 1 ]] || rm -f .env' EXIT
trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
ok ".env written (only you can read it)"

# ---- Images -------------------------------------------------------------------------------------------------------
if [[ "$BUILD" = 1 ]]; then
  bold "Building the images from this checkout (a few minutes)…"
  docker compose build api backup gateway || die "The build failed. See the messages above."
elif [[ "$OFFLINE" = 1 ]]; then
  bold "Loading the images from the bundle (a few minutes)…"
  docker load -q -i ../../images.tar.gz >/dev/null || die "The images could not be loaded. Is there enough space, and is the bundle whole (sha256sum -c SHA256SUMS)?"
  while read -r i; do docker image inspect "$i" >/dev/null 2>&1 || die "$i is not in the bundle. Was it made for this kind of processor ($(uname -m))?"; done < <(docker compose config --images)
else
  bold "Downloading the images…"
  docker compose pull || die "The images could not be downloaded. Run ./setup.sh again, or ./setup.sh --build if this checkout has no release yet."
fi

# ---- Backup key pair: the public key stays here, the private key only with you -------------------------------------
# Not with `docker compose run`: that makes the volumes, the database's too, and a run that ends before "yes" could then never be
# repeated ("There is a database of an earlier installation here").
image=$(docker compose config --images | grep -m1 'dnb-backup' || true)
[[ -n "$image" ]] || die "The backup image is not named in docker-compose.yml."
err=$(mktemp); keys=$(docker run --rm --network none "$image" keygen 2>"$err") || { cat "$err" >&2; rm -f "$err"; die "Could not create the backup key pair."; }
public=$(grep -o 'age1[0-9a-z]*' "$err" | head -1 || true); rm -f "$err"
private=$(printf '%s\n' "$keys" | grep -o 'AGE-SECRET-KEY-[0-9A-Z-]*' | head -1 || true)     # AGE-SECRET-KEY-1… or AGE-SECRET-KEY-PQ-1…
[[ -n "$public" ]] && [[ -n "$private" ]] || die "The backup key pair came out empty."
tmp=$(mktemp .env.XXXXXX); cp .env "$tmp"; set_var BACKUP_AGE_RECIPIENTS "$public"; mv "$tmp" .env; chmod 600 .env
unset keys
ok "backup key pair created (the public key is in .env)"

echo
bold "Save these two in your password manager now. Nobody can get them back for you:"
echo
echo "  1. The encryption key. Without it, the secrets DNB stores can't be read:"
echo "       DNB_ENCRYPTION_KEY=$ENCRYPTION_KEY"
echo "  2. The backup private key. Without it, no backup can be read. Don't keep it on this server:"
echo "       $private"
echo
unset private ENCRYPTION_KEY
if [[ "${SETUP_SAVED:-}" != yes ]]; then
  [[ -t 0 ]] || { SAVED=1; die "Set SETUP_SAVED=yes once the two secrets are stored (no terminal to confirm in). .env is ready; start with: docker compose up -d"; }
  until [[ "${answer:-}" = yes ]]; do read -r -p "Type yes once both are saved: " answer; done
fi
SAVED=1

# ---- Start --------------------------------------------------------------------------------------------------------
if [[ "$START" = 0 ]]; then
  ok "Ready. Start with: docker compose up -d   then find your sign-in link with: docker compose logs api | grep inviteUrl"
  exit 0
fi
bold "Starting…"
docker compose up -d $([[ "$OFFLINE" = 1 ]] && echo --pull never) || die "The setup is complete, but the start failed: see Docker's message above. If a port is in use, stop the other web server (Apache, nginx). Then run: docker compose up -d   and find your sign-in link with: docker compose logs api | grep inviteUrl"
link=""
for _ in $(seq 1 120); do
  link=$(docker compose logs api 2>/dev/null | grep -o '"inviteUrl":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
  [[ -n "$link" ]] && break
  sleep 1
done
echo
if [[ -n "$link" ]]; then
  ok "Do Not Believe is running."
  echo
  bold "Open this link to choose your password (it works once, for 24 hours):"
  echo "  $link"
  echo
  echo "The first visit takes a few seconds while the certificate is created. Then follow docs/guides/administrator.md."
else
  warn "Started, but no sign-in link appeared within 2 minutes. See: docker compose logs api   or run ./diagnostics.sh"
fi
