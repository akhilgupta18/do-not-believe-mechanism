#!/bin/bash
# The device agent as a launchd daemon on a real Mac (a disposable one: GitHub's macOS runner), installed the way
# docs/guides/devices.md says, from apps/agent/packaging. Needs sudo without a password; writes to /Library.
# What a person does with the agent is in tests/agent-os/flows.mjs.
#   tests/macos/install.sh <dnb-agent binary>
set -uo pipefail
AGENT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
LABEL=com.donotbelieve.agent
PLIST=/Library/LaunchDaemons/$LABEL.plist
STATE="/Library/Application Support/dnb-agent"
KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
failures=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1  ${3:-}"; failures=$((failures + 1)); fi; }
wait_for() { local end=$((SECONDS + $1)); while (( SECONDS < end )); do eval "$2" && return 0; sleep 1; done; return 1; }
checkins() { grep -c "^/api/device-agent/checkin ${2:-200} ${1: -8}\$" "$WORK/requests.log" 2>/dev/null || true; }
pid() { pgrep -f '^/Library/PrivilegedHelperTools/dnb-agent run' | head -1; }
root_state() { sudo cat "$STATE/state.json" | node tests/agent-os/check.mjs "$@" -; }   # sudo's PATH has no node: read as root, parse as the person
ready() { node -e "console.log(JSON.parse(require('fs').readFileSync('$WORK/ready.json'))$1)"; }
as_root() { sudo env DNB_AGENT_STATE_DIR="$STATE" /Library/PrivilegedHelperTools/dnb-agent "$@"; }
# As the person does it: the agent (as root) prints a link with the hash of its secret, they open it in the portal, and
# type the code it shows into the agent.
enroll_as_root() {
  local user=$1; shift
  local link; link=$(as_root enroll --url "$URL" --begin | grep -Eo 'https?://[^ ]+/portal/device\?enroll=[A-Za-z0-9_-]{43}' | head -1)
  [[ -n "$link" ]] || { echo "FAIL  dnb-agent enroll --begin printed no link"; failures=$((failures + 1)); return 1; }
  local code; code=$(curl -s -X POST "$CONTROL/code" -d "{\"user\":\"$user\",\"link\":\"$link\"}" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>console.log(JSON.parse(s).body.code))")
  as_root enroll --url "$URL" --code "$code" "$@"
}

cleanup() {
  sudo launchctl bootout system "$PLIST" 2>/dev/null
  as_root browser-cert --off >/dev/null 2>&1
  sudo rm -rf "$PLIST" /Library/PrivilegedHelperTools/dnb-agent "$STATE"
  [[ -n "${API:-}" ]] && kill "$API" 2>/dev/null
  echo "--- device-agent requests"; tail -30 "$WORK/requests.log" 2>/dev/null
  echo "--- agent log"; sudo tail -30 /var/log/dnb-agent.log 2>/dev/null
}
trap cleanup EXIT

cd "$REPO"
node --import tsx tests/agent-os/control-plane.ts "$WORK" > "$WORK/api.out" 2> "$WORK/api.err" &
API=$!
wait_for 120 '[[ -f "$WORK/ready.json" ]]' || { echo "The control plane did not start:"; cat "$WORK/api.err"; exit 1; }
URL=$(ready .url); CONTROL=$(ready .control)

echo "== Installed as a launchd daemon from the shipped plist"
sudo install -d -m 0755 -o root -g wheel /Library/PrivilegedHelperTools
sudo install -m 0755 "$AGENT" /Library/PrivilegedHelperTools/dnb-agent
sudo install -m 0644 apps/agent/packaging/$LABEL.plist "$PLIST"
check 'the plist is valid' 'plutil -lint "$PLIST" >/dev/null'
enroll_as_root carol --no-browser-cert
TOKEN=$(root_state field token)
check 'the state folder is root only' '[[ $(stat -f "%Su %Lp" "$STATE") == "root 700" ]]' "$(stat -f "%Su %Lp" "$STATE")"
check 'the state file is root only' '[[ $(sudo stat -f "%Su %Lp" "$STATE/state.json") == "root 600" ]]' "$(sudo stat -f "%Su %Lp" "$STATE/state.json")"
check 'the person cannot read it' '! cat "$STATE/state.json" >/dev/null 2>&1'
OUT=$(DNB_AGENT_STATE_DIR="$STATE" /Library/PrivilegedHelperTools/dnb-agent browser-cert 2>&1); RC=$?
check 'without sudo, the person is told that the key is kept for administrators' '[[ $RC == 1 ]] && grep -q "kept for administrators" <<<"$OUT"' "exit $RC: $OUT"
check 'only root can replace the program the daemon runs' '[[ $(stat -f "%Su %Lp" /Library/PrivilegedHelperTools) == "root 755" && $(stat -f "%Su %Lp" /Library/PrivilegedHelperTools/dnb-agent) == "root 755" ]]' "$(stat -f "%Su %Lp %N" /Library/PrivilegedHelperTools /Library/PrivilegedHelperTools/dnb-agent)"
sudo launchctl bootstrap system "$PLIST"
check 'the daemon checks in' 'wait_for 90 "[[ \$(checkins $TOKEN) -ge 1 ]]"'
FIRST=$(pid)
check 'the daemon runs' '[[ -n "$FIRST" ]]'
check 'as root' '[[ $(ps -o user= -p "$FIRST" | tr -d " ") == root ]]' "$(ps -o user= -p "$FIRST")"
check 'it logs where the plist says' 'sudo test -s /var/log/dnb-agent.log'

echo "== A log that grew too long"
sudo sh -c 'head -c 6000000 /dev/zero | tr "\0" x >> /var/log/dnb-agent.log'
sudo launchctl kickstart -k "system/$LABEL"
check 'the daemon starts it again and keeps one copy' 'wait_for 60 "[[ \$(stat -f %z /var/log/dnb-agent.log.1 2>/dev/null || echo 0) -ge 6000000 ]]"'
check 'and goes on writing at its beginning' 'wait_for 60 "[[ \$(stat -f %z /var/log/dnb-agent.log) -gt 0 && \$(stat -f %z /var/log/dnb-agent.log) -lt 100000 ]]"' "$(stat -f %z /var/log/dnb-agent.log)"
FIRST=$(pid); BEFORE=$(checkins "$TOKEN")
echo "== Crash"
sudo kill -9 "$FIRST"
check 'launchd starts it again after a crash' 'wait_for 60 "[[ -n \$(pid) && \$(pid) != $FIRST ]]"'
check 'and it checks in again' 'wait_for 60 "[[ \$(checkins $TOKEN) -gt $BEFORE ]]"'

echo "== The device certificate for the person signed in, from the root-owned enrollment"
SHA=$(root_state cert)
OUT=$(as_root browser-cert 2>&1) && CERT_RC=0 || CERT_RC=$?; echo "$OUT"
check 'sudo dnb-agent browser-cert installs it' '[[ $CERT_RC -eq 0 ]] && grep -q "login.keychain-db" <<<"$OUT"' "$OUT"
check 'into the login keychain of the person who ran sudo' 'security find-certificate -a -Z "$KEYCHAIN" | grep -q "SHA-1 hash: $SHA"'
check 'with its private key' 'security find-identity "$KEYCHAIN" | grep -q "$SHA"' "$(security find-identity "$KEYCHAIN" | head -5)"   # not -v: the device CA isn't trusted here
check 'the keychain stays theirs' '[[ $(stat -f %Su "$KEYCHAIN") == "$(id -un)" ]]' "$(stat -f %Su "$KEYCHAIN")"
as_root browser-cert --off >/dev/null
check 'sudo dnb-agent browser-cert --off takes it out' '! security find-certificate -a -Z "$KEYCHAIN" | grep -q "SHA-1 hash: $SHA"'

echo "== Installing again (a new enrollment) while the daemon runs"
enroll_as_root erin --no-browser-cert
SECOND=$(root_state field token)
check 'a new credential' '[[ "$SECOND" != "$TOKEN" ]]'
sudo launchctl kickstart -k "system/$LABEL"
check 'the restarted daemon checks in with the new credential' 'wait_for 90 "[[ \$(checkins $SECOND) -ge 1 ]]"'
check 'one daemon runs' '[[ $(pgrep -f "^/Library/PrivilegedHelperTools/dnb-agent run" | wc -l | tr -d " ") == 1 ]]'

echo "== The device is reported lost"
DEVICE=$(root_state field deviceId)
LOST=$(curl -s -X POST "$CONTROL/lost" -d "{\"deviceId\":\"$DEVICE\"}")
check 'an administrator reports it lost' 'grep -q "\"status\":200" <<<"$LOST"' "$LOST"
sudo launchctl kickstart -k "system/$LABEL"      # its next check-in, now
check 'the check-in is refused' 'wait_for 60 "[[ \$(checkins $SECOND 401) -ge 1 ]]"'
check 'the daemon stops' 'wait_for 30 "[[ -z \$(pid) ]]"'
sleep 20
check 'and launchd does not start it again (exit 0 after a revocation)' '[[ -z $(pid) ]]' "$(sudo launchctl print system/$LABEL 2>&1 | grep -E 'state|last exit' | head -3)"

echo; if (( failures )); then echo "$failures check(s) failed"; exit 1; fi; echo "All checks passed"
