#!/usr/bin/env bash
# Everything an installation without internet access needs, in one file. Run it on a computer with internet and Docker, from the
# checkout of the release you want, and carry the file over (docs/install-offline.md):
#
#   scripts/offline-bundle.sh                       for this computer's kind of processor
#   scripts/offline-bundle.sh --platform linux/arm64
#   scripts/offline-bundle.sh --programs <folder>   also the programs dnb and dnb-agent, downloaded from the release
#   scripts/offline-bundle.sh --local               the images already here, without downloading (for the drill)
#
# In it: the container images, the files of infra/single-server and infra/connector-docker, the documentation, and checksums.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
LOCAL=0; PROGRAMS=""; OUT="$PWD"
PLATFORM="linux/$(docker version --format '{{.Server.Arch}}')"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform) PLATFORM="$2"; shift 2 ;;
    --programs) PROGRAMS="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --local) LOCAL=1; shift ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done
VERSION="${DNB_VERSION:-$(sed -n 's/^DNB_VERSION=//p' infra/single-server/.env.example)}"
NAME="dnb-offline-$VERSION-${PLATFORM//\//-}"
DIR="$(mktemp -d)"; TAGGED=0; trap '[[ "$TAGGED" = 0 ]] || giveback; rm -rf "$DIR"' EXIT
B="$DIR/$NAME"; mkdir -p "$B/infra" "$B/programs"

# The database is named by its checksum. Docker keeps that only for what it downloaded itself, so the bundle names it by its tag; the
# checksum was checked here, by the download, and SHA256SUMS covers the way from here.
PINNED="$(grep -oE 'postgres:[^" @]+@sha256:[0-9a-f]{64}' infra/single-server/docker-compose.yml | head -1)"
[[ -n "$PINNED" ]] || { echo "The database image is not pinned in docker-compose.yml." >&2; exit 1; }
PLAIN="${PINNED%@*}"
IMAGES=(); for i in api backup gateway connector; do IMAGES+=("ghcr.io/akhilgupta18/dnb-$i:$VERSION"); done

if [[ "$LOCAL" = 0 ]]; then
  for i in "${IMAGES[@]}" "$PINNED"; do echo "Downloading $i ($PLATFORM)"; docker pull -q --platform "$PLATFORM" "$i" >/dev/null; done
fi
# This computer's own postgres:… may be for another processor, or newer: its name is given back at the end.
BEFORE="$(docker image inspect -f '{{.Id}}' "$PLAIN" 2>/dev/null || true)"
giveback() { if [[ -n "$BEFORE" ]]; then docker tag "$BEFORE" "$PLAIN" || true; else docker rmi "$PLAIN" >/dev/null 2>&1 || true; fi; }
docker tag "$PINNED" "$PLAIN"; TAGGED=1
echo "Packing the images (a few minutes)"
docker save --platform "$PLATFORM" "${IMAGES[@]}" "$PLAIN" | gzip -1 > "$B/images.tar.gz"

git ls-files infra/single-server infra/connector-docker infra/helm infra/kubernetes docs LICENSE NOTICE README.md | tar cf - -T - | tar xf - -C "$B"
sed -i "s|$PINNED|$PLAIN|" "$B/infra/single-server/docker-compose.yml"
sed -i "s|^DNB_VERSION=.*|DNB_VERSION=$VERSION|" "$B/infra/single-server/.env.example"
if [[ -n "$PROGRAMS" ]]; then cp "$PROGRAMS"/* "$B/programs/"; else rmdir "$B/programs"; fi
(cd "$B" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
mkdir -p "$OUT"; tar cf "$OUT/$NAME.tar" -C "$DIR" "$NAME"
echo "$OUT/$NAME.tar ($(du -h "$OUT/$NAME.tar" | cut -f1)), sha256 $(sha256sum "$OUT/$NAME.tar" | cut -d' ' -f1)"
echo "Next: docs/install-offline.md, step 2"
