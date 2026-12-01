#!/usr/bin/env bash
# SonarQube check of your changes before committing (`make sonar`): the same rules and quality gate as CI.
#
# Analyses the current files (committed or not) in SonarQube Cloud as the branch `local-check`, so main and
# CI are untouched. A non-main branch is compared with main, so "new code" is exactly what you are about to
# commit. Prints the quality gate and every new issue, and fails if the gate fails.
#
#   SONAR_TOKEN           a SonarQube Cloud token (else read from ./.sonar-token, which git ignores)
#   SONAR_BRANCH          branch name to analyse as (default: local-check)
#   SONAR_SKIP_COVERAGE=1 skip generating coverage (faster; the coverage condition may then fail)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
ORG="${SONAR_ORGANIZATION:-akhilgupta18}"
KEY="${SONAR_PROJECT_KEY:-akhilgupta18_do-not-believe-mechanism}"
BRANCH="${SONAR_BRANCH:-local-check}"
HOST="https://sonarcloud.io"
SCANNER_IMAGE="sonarsource/sonar-scanner-cli:11.5"

if [[ -z "${SONAR_TOKEN:-}" ]]; then
  [[ -r .sonar-token ]] || { echo "Set SONAR_TOKEN or put a token in .sonar-token (SonarQube Cloud → My Account → Security)." >&2; exit 2; }
  SONAR_TOKEN="$(tr -d '\r\n ' < .sonar-token)"
fi
export SONAR_TOKEN
api() { curl -sf -u "$SONAR_TOKEN:" "$HOST/api/$1"; }

if [[ "${SONAR_SKIP_COVERAGE:-}" != 1 ]]; then
  echo "==> Coverage (as in CI)"
  npm test -- --coverage >/dev/null          # root "test" script: vitest from the lockfile, never fetched
  npm test -w @dnb/web -- --coverage >/dev/null
fi

# A short-lived branch only reports issues in files changed in COMMITS relative to main, so uncommitted and
# untracked work would be invisible. Snapshot the working tree into a throwaway worktree at origin/main as ONE
# temporary commit (your branch, index and files are not touched), and analyse that.
SNAP="$(mktemp -d "${TMPDIR:-/tmp}/dnb-sonar-snapshot.XXXXXX")"
cleanup() { git worktree remove --force "$SNAP" >/dev/null 2>&1 || rm -rf "$SNAP"; git worktree prune; }
trap cleanup EXIT
rmdir "$SNAP"; mkdir -p "$ROOT/.scannerwork"
git worktree add --quiet --detach "$SNAP" origin/main
# Everything git would see: tracked files as they are on disk, plus new untracked (not ignored) files.
git ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' f; do
  if [[ -e "$f" ]]; then mkdir -p "$SNAP/$(dirname "$f")"; cp -p "$f" "$SNAP/$f"; else rm -f "$SNAP/$f"; fi
done
# Files deleted in the working tree (or since origin/main) disappear from the snapshot too.
(cd "$SNAP" && git ls-files -z) | while IFS= read -r -d '' f; do [[ -e "$f" ]] || rm -f "$SNAP/$f"; done
for c in coverage/lcov.info apps/web/coverage/lcov.info; do [[ -f "$c" ]] && { mkdir -p "$SNAP/$(dirname "$c")"; cp "$c" "$SNAP/$c"; }; done
git -C "$SNAP" add -A
git -C "$SNAP" -c user.name=local-check -c user.email=local-check@invalid commit --quiet --allow-empty --no-verify -m "local-check snapshot"
echo "==> Analysing your unpushed and uncommitted changes as branch '$BRANCH' (main is not affected)"
echo "    changed vs origin/main: $(git -C "$SNAP" diff --name-only HEAD~1 HEAD | wc -l) file(s)"

# The token reaches the container by name only (-e SONAR_TOKEN), never on a command line. Git records the
# worktree and this repository by absolute path, so both are mounted at the SAME paths as on this machine
# (otherwise the scanner sees every file as git-ignored and silently analyses nothing).
docker run --rm -e SONAR_TOKEN -v "$SNAP:$SNAP" -v "$ROOT/.git:$ROOT/.git" -w "$SNAP" --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e SONAR_USER_HOME=/tmp/sonar-cache "$SCANNER_IMAGE" \
  -Dsonar.host.url="$HOST" -Dsonar.organization="$ORG" -Dsonar.projectKey="$KEY" \
  -Dsonar.projectBaseDir="$SNAP" -Dsonar.working.directory="$SNAP/.scannerwork" \
  -Dsonar.branch.name="$BRANCH" -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=600 \
  > "$ROOT/.scannerwork/local-check.log" 2>&1 || true

grep -q "ANALYSIS SUCCESSFUL\|QUALITY GATE STATUS" "$ROOT/.scannerwork/local-check.log" \
  || { tail -30 "$ROOT/.scannerwork/local-check.log"; echo "The analysis did not complete (log: .scannerwork/local-check.log)." >&2; exit 2; }
indexed="$(grep -oE '[0-9]+ files indexed' "$ROOT/.scannerwork/local-check.log" | head -1 | cut -d' ' -f1)"
[[ "${indexed:-0}" -gt 0 ]] || { echo "The scanner indexed no files, so nothing was checked (log: .scannerwork/local-check.log)." >&2; exit 2; }
echo "    analysed: $indexed files"

q="projectKey=$KEY&branch=$BRANCH"
gate="$(api "qualitygates/project_status?$q")"
issues="$(api "issues/search?componentKeys=$KEY&branch=$BRANCH&resolved=false&inNewCodePeriod=true&ps=500")"
python3 -I - "$gate" "$issues" <<'PY'
import json, sys
gate = json.loads(sys.argv[1])["projectStatus"]; issues = json.loads(sys.argv[2])
print(f"\nQuality gate: {gate['status']}")
for c in gate["conditions"]:
    mark = "  " if c["status"] == "OK" else "✗ "
    print(f"  {mark}{c['metricKey']}: {c.get('actualValue', '-')} (fails if {c['comparator']} {c['errorThreshold']})")
print(f"\nNew issues: {issues['total']}")
for i in issues["issues"]:
    path = i["component"].split(":", 1)[1]
    print(f"  {i['type']:<14} {i['severity']:<8} {path}:{i.get('line', '')}  {i['rule']}\n      {i['message'][:150]}")
PY
[[ "$(printf '%s' "$gate" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["projectStatus"]["status"])')" == OK ]]
