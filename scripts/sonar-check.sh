#!/usr/bin/env bash
# SonarQube Cloud check before committing (`make sonar`): the same rules and quality gate as CI.
#
# Analyses the files as they are now, committed or not (never what git ignores), prints the quality gate and every open
# issue, and fails if the gate fails. The free plan has only the main branch, so the project's page shows this result
# until CI analyses the next push.
#
#   SONAR_TOKEN           a SonarQube Cloud token (else read from ./.sonar-token, which git ignores)
#   SONAR_SKIP_COVERAGE=1 use the coverage reports that are there, e.g. right after `make verify`
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
KEY="$(sed -n 's/^sonar.projectKey=//p' sonar-project.properties)"
HOST="https://sonarcloud.io"
SCANNER_IMAGE="sonarsource/sonar-scanner-cli:11.5@sha256:46341f2c2dc560381414e90347885f5cddc716db080adcbafc1cac13e1473094"
LOG=.scannerwork/check.log

if [[ -z "${SONAR_TOKEN:-}" ]]; then
  [[ -r .sonar-token ]] || { echo "Set SONAR_TOKEN or put a token in .sonar-token (SonarQube Cloud → My Account → Security)." >&2; exit 2; }
  SONAR_TOKEN="$(tr -d '\r\n ' < .sonar-token)"
fi
export SONAR_TOKEN

if [[ "${SONAR_SKIP_COVERAGE:-}" != 1 ]]; then
  echo "==> Coverage"
  npm test -- --coverage >/dev/null
  npm test -w @dnb/web -- --coverage >/dev/null
fi

echo "==> Analysing (about 4 minutes; log: $LOG)"
mkdir -p .scannerwork
# The token reaches the container by name only, never on a command line. Mounted at the same path as here: git and the
# coverage reports name files by it.
docker run --rm -e SONAR_TOKEN -v "$ROOT:$ROOT" -w "$ROOT" --user "$(id -u):$(id -g)" -e HOME=/tmp -e SONAR_USER_HOME=/tmp/sonar-cache "$SCANNER_IMAGE" \
  -Dsonar.host.url="$HOST" -Dsonar.projectBaseDir="$ROOT" -Dsonar.working.directory="$ROOT/.scannerwork/work" \
  -Dsonar.projectVersion="$(node -p "require('./package.json').version")" -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=600 > "$LOG" 2>&1 || true
grep -q "QUALITY GATE STATUS" "$LOG" || { tail -30 "$LOG"; echo "The analysis did not complete (log: $LOG)." >&2; exit 2; }

api() { curl -sf "$HOST/api/$1"; }   # the project is public: no token needed to read
gate="$(api "qualitygates/project_status?projectKey=$KEY")"
issues="$(api "issues/search?componentKeys=$KEY&issueStatuses=OPEN,CONFIRMED&ps=100")"
python3 -I - "$gate" "$issues" <<'PY'
import json, sys
gate = json.loads(sys.argv[1])["projectStatus"]; issues = json.loads(sys.argv[2])
for c in gate["conditions"]:
    mark = "  " if c["status"] == "OK" else "✗ "
    print(f"  {mark}{c['metricKey']}: {c.get('actualValue', '-')} (fails if {c['comparator']} {c['errorThreshold']})")
for i in issues["issues"]:
    print(f"  {i['severity']:<8} {i['component'].split(':', 1)[1]}:{i.get('line', '')}  {i['rule']}\n      {i['message'][:150]}")
print(f"\nOpen issues: {issues['total']}\nQuality gate: {gate['status']}")
sys.exit(gate["status"] != "OK")
PY
