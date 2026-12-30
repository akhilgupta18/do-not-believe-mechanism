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
  sudo rm -rf "$PLIST" /Library/PrivilegedHelperTools/dnb-agent "$STATE" /Library/dnb-open "/Library/Application Support/dnb-agent-try"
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

echo "== A program that people may replace must not become a root daemon"
OPEN=/Library/dnb-open
try_open() { # what, how it is opened
  sudo rm -rf "$OPEN"; sudo install -d -m 0755 -o root -g wheel "$OPEN"; sudo install -m 0755 -o root -g wheel "$AGENT" "$OPEN/dnb-agent"; eval "$2"
  OUT=$(sudo env DNB_AGENT_STATE_DIR="$WORK/open-state" "$OPEN/dnb-agent" enroll --url "$URL" --begin 2>&1); RC=$?
  check "refused: $1" '[[ $RC == 2 ]] && grep -q "others than root may change" <<<"$OUT"' "exit $RC: $OUT"
}
try_open 'a folder everybody may write to' 'sudo chmod 777 "$OPEN"'
try_open 'a program that belongs to the person' 'sudo chown "$(id -un)" "$OPEN/dnb-agent"'
try_open 'an access list that lets the person add files' 'sudo chmod +a "user:$(id -un) allow add_file,delete_child" "$OPEN"'
try_open 'an access list for the group of administrators' 'sudo chmod +a "group:admin allow write" "$OPEN/dnb-agent"'
try_open 'an access list for everyone' 'sudo chmod +a "everyone allow delete" "$OPEN/dnb-agent"'
try_open 'an access list among several, the harmless ones first' 'sudo chmod +a "group:staff deny write" "$OPEN/dnb-agent"; sudo chmod +a "group:staff allow read" "$OPEN/dnb-agent"; sudo chmod +a "user:$(id -un) allow writesecurity" "$OPEN/dnb-agent"'
# Handed down from the folder to a program that is put there afterwards: the program's own mode looks fine.
try_open 'an access list that the program inherited' 'sudo rm "$OPEN/dnb-agent"; sudo chmod +a "group:staff allow write,file_inherit,only_inherit" "$OPEN"; sudo cp "$AGENT" "$OPEN/dnb-agent"; sudo chmod 755 "$OPEN/dnb-agent"'
# A folder further up: who may delete in it can exchange the folder below.
try_above() {
  sudo rm -rf "$OPEN"; sudo install -d -m 0755 -o root -g wheel "$OPEN" "$OPEN/a" "$OPEN/a/b"; sudo install -m 0755 -o root -g wheel "$AGENT" "$OPEN/a/b/dnb-agent"; eval "$2"
  OUT=$(sudo env DNB_AGENT_STATE_DIR="/Library/Application Support/dnb-agent-try" "$OPEN/a/b/dnb-agent" enroll --url "$URL" --begin 2>&1); RC=$?
  sudo rm -rf "/Library/Application Support/dnb-agent-try"
  if [[ $3 == refused ]]; then check "refused: $1" '[[ $RC == 2 ]] && grep -q "others than root may change" <<<"$OUT"' "exit $RC: $OUT"
  else check "allowed: $1" '[[ $RC == 0 ]]' "exit $RC: $OUT"; fi
}
try_above 'a list on the folder above that lets the person delete there' 'sudo chmod +a "user:$(id -un) allow delete_child" "$OPEN/a"' refused
try_above 'and two above' 'sudo chmod +a "user:$(id -un) allow delete_child" "$OPEN"' refused
try_above 'nothing special' 'true' allowed
try_above 'lists that only let people read, or forbid something' 'sudo chmod +a "everyone allow read,readattr,readsecurity" "$OPEN/a/b/dnb-agent"; sudo chmod +a "everyone deny delete" "$OPEN/a/b"; sudo chmod +a "user:$(id -un) deny write" "$OPEN/a/b/dnb-agent"' allowed
# Every right that macOS itself knows, given to root: none of them may be new to the agent, or it would refuse computers for nothing.
try_above 'every access right there is, for root' 'sudo chmod +a "user:root allow read,write,append,execute,delete,readattr,writeattr,readextattr,writeextattr,readsecurity,writesecurity,chown" "$OPEN/a/b/dnb-agent"; sudo chmod +a "user:root allow list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit,limit_inherit" "$OPEN/a/b"' allowed
ls -lde "$OPEN/a/b" "$OPEN/a/b/dnb-agent" | sed 's/^/note  /'
sudo rm -rf "$OPEN"

echo "== Installed as a launchd daemon from the shipped plist"
sudo install -d -m 0755 -o root -g wheel /Library/PrivilegedHelperTools
sudo install -m 0755 "$AGENT" /Library/PrivilegedHelperTools/dnb-agent
sudo install -m 0644 -o root -g wheel apps/agent/packaging/$LABEL.plist "$PLIST"
check 'the plist is valid' 'plutil -lint "$PLIST" >/dev/null'

echo "== The file that tells launchd what to run as root"
DAEMONS=$(dirname "$PLIST")
check 'it belongs to root:wheel, and only root may write to it' '[[ $(stat -f "%Su:%Sg %Lp" "$PLIST") == "root:wheel 644" ]]' "$(stat -f "%Su:%Sg %Lp" "$PLIST")"
check 'so does its folder' '[[ $(stat -f "%Su:%Sg %Lp" "$DAEMONS") == "root:wheel 755" ]]' "$(stat -f "%Su:%Sg %Lp" "$DAEMONS")"
check 'neither has an access list that lets others in' '! ls -lde "$PLIST" "$DAEMONS" /Library | grep -Eq "^ *[0-9]+: .* allow "' "$(ls -lde "$PLIST" "$DAEMONS" /Library)"
ARGS=$(plutil -extract ProgramArguments json -o - "$PLIST" | tr -d '\\')      # it may write "/" as "\/"
check 'it runs the protected program, and nothing else' '[[ "$ARGS" == "[\"/Library/PrivilegedHelperTools/dnb-agent\",\"run\",\"--interval\",\"300\"]" ]]' "$ARGS"
check 'which is a file of its own, not a link' '[[ -f /Library/PrivilegedHelperTools/dnb-agent && ! -L /Library/PrivilegedHelperTools/dnb-agent ]]'
VARS=$(plutil -extract EnvironmentVariables json -o - "$PLIST" | tr -d '\\')
check 'its environment names the state folder only' '[[ "$VARS" == "{\"DNB_AGENT_STATE_DIR\":\"/Library/Application Support/dnb-agent\"}" ]]' "$VARS"
check 'and that folder is under one that only root may write to' '[[ $(stat -f "%Su" "/Library/Application Support") == root && $(( 8#$(stat -f "%Lp" "/Library/Application Support") & 8#002 )) == 0 ]]' "$(stat -f "%Su:%Sg %Lp" "/Library/Application Support")"
TRY="/Library/Application Support/dnb-agent-try"      # as the real one: under a folder of root
try_plist() { # what, how it is opened, how it is closed again
  eval "$2"
  OUT=$(sudo env DNB_AGENT_STATE_DIR="$TRY" /Library/PrivilegedHelperTools/dnb-agent enroll --url "$URL" --begin 2>&1); RC=$?
  eval "$3"
  check "no enrollment with $1" '[[ $RC == 2 ]] && grep -q "others than root may change .*$LABEL.plist" <<<"$OUT"' "exit $RC: $OUT"
}
try_plist 'a plist everybody may write to' 'sudo chmod 666 "$PLIST"' 'sudo chmod 644 "$PLIST"'
try_plist 'a plist that belongs to the person' 'sudo chown "$(id -un)" "$PLIST"' 'sudo chown root:wheel "$PLIST"'
try_plist 'a plist with an access list for the person' 'sudo chmod +a "user:$(id -un) allow write" "$PLIST"' 'sudo chmod -N "$PLIST"'
# A plist that is root's alone, but starts something that isn't: launchd would run it as root.
mkdir -p "$WORK/theirs" && cp /usr/bin/true "$WORK/theirs/dnb-agent"
names() { # what, how the plist is changed
  eval "$2"
  OUT=$(sudo env DNB_AGENT_STATE_DIR="$TRY" /Library/PrivilegedHelperTools/dnb-agent enroll --url "$URL" --begin 2>&1); RC=$?
  sudo install -m 0644 -o root -g wheel apps/agent/packaging/$LABEL.plist "$PLIST"
  check "no enrollment with a plist that $1" '[[ $RC == 2 ]] && grep -Eq "is not this program|could not be checked" <<<"$OUT"' "exit $RC: $OUT"
}
names 'starts a program of the person' 'sudo plutil -replace ProgramArguments.0 -string "$WORK/theirs/dnb-agent" "$PLIST"'
names 'has a "Program" beside the right arguments' 'sudo plutil -insert Program -string "$WORK/theirs/dnb-agent" "$PLIST"'
names 'starts a shell' 'sudo plutil -replace ProgramArguments -json "[\"/bin/sh\",\"-c\",\"/Library/PrivilegedHelperTools/dnb-agent run\"]" "$PLIST"'
names 'names no full path' 'sudo plutil -replace ProgramArguments.0 -string dnb-agent "$PLIST"'
names "can't be read" 'echo broken | sudo tee "$PLIST" >/dev/null'
OUT=$(sudo env DNB_AGENT_STATE_DIR="$TRY" /Library/PrivilegedHelperTools/dnb-agent enroll --url "$URL" --begin 2>&1); RC=$?
check 'closed again, the enrollment starts' '[[ $RC == 0 ]]' "exit $RC: $OUT"
sudo rm -rf "$TRY"

echo "== How the checks below try to take a key out: it works here with one that may come out"
# In a keychain of its own.
KC="$WORK/test.keychain-db"
take_out() { # what comes out of a keychain with only this key? A question on the screen would wait for ever.
  rm -f "$WORK/out.p12"
  security export -k "$KC" -t identities -f pkcs12 -P out -o "$WORK/out.p12" > "$WORK/out.txt" 2>&1 & local p=$!
  ( sleep 20; kill $p ) >/dev/null 2>&1 & local k=$!
  wait $p 2>/dev/null; local rc=$?; kill $k 2>/dev/null; wait $k 2>/dev/null
  echo "exit $rc: $(cat "$WORK/out.txt")" > "$WORK/how.txt"
  [[ -s "$WORK/out.p12" ]] && { openssl pkcs12 -in "$WORK/out.p12" -passin pass:out -nodes 2>/dev/null || openssl pkcs12 -legacy -in "$WORK/out.p12" -passin pass:out -nodes 2>/dev/null; } | grep -q 'PRIVATE KEY'
}
only_key() { # name, how it is put in
  security delete-keychain "$KC" 2>/dev/null; security create-keychain -p test "$KC"; security unlock-keychain -p test "$KC"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/$1.key" -out "$WORK/$1.pem" -subj "/CN=dnb-$1" -days 2 2>/dev/null
  openssl pkcs12 -export -inkey "$WORK/$1.key" -in "$WORK/$1.pem" -out "$WORK/$1.p12" -passout pass:test -name "dnb-$1" $(openssl version | grep -q '^OpenSSL 3' && echo -legacy)   # Apple's import reads nothing newer
  security import "$WORK/$1.p12" -k "$KC" -f pkcs12 -P test "${@:2}" >/dev/null
}
only_key open -A
security set-key-partition-list -S apple-tool:,apple: -s -k test "$KC" >/dev/null 2>&1
take_out; R=$?
check 'a key that every program may have comes out' '[[ $R == 0 ]]' "$(cat "$WORK/how.txt")"
security delete-keychain "$KC"
echo "== Enrolled"
enroll_as_root carol --no-browser-cert
TOKEN=$(root_state field token)
check "the computer's own key is in the Secure Enclave" '[[ $(root_state field keyStore) == secure-enclave ]]' "$(root_state field keyStore)"
check 'and not in the state' '! sudo grep -q "PRIVATE KEY" "$STATE/state.json"'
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
# In the middle of a transfer to the browsers: what it left goes with the next start, the person's and root's; one that may be at work stays.
mkdir -m 700 /private/tmp/dnb-bc-old111 /private/tmp/dnb-bc-new111 && echo secret > /private/tmp/dnb-bc-old111/pw && touch -t 202001010000 /private/tmp/dnb-bc-old111
sudo mkdir -m 700 /private/tmp/dnb-bc-root11 && sudo touch -t 202001010000 /private/tmp/dnb-bc-root11
ln -s "$HOME" /private/tmp/dnb-bc-link11 && touch -h -t 202001010000 /private/tmp/dnb-bc-link11
sudo kill -9 "$FIRST"
check 'launchd starts it again after a crash' 'wait_for 60 "[[ -n \$(pid) && \$(pid) != $FIRST ]]"'
check 'and it checks in again' 'wait_for 60 "[[ \$(checkins $TOKEN) -gt $BEFORE ]]"'
check 'a half-done transfer of before is gone' 'wait_for 20 "[[ ! -e /private/tmp/dnb-bc-old111 && ! -e /private/tmp/dnb-bc-root11 ]]"' "$(ls -ld /private/tmp/dnb-bc-*)"
check 'one that may be at work is left alone, and so is a link' '[[ -d /private/tmp/dnb-bc-new111 && -L /private/tmp/dnb-bc-link11 && -d "$HOME/Library" ]]'
rm -rf /private/tmp/dnb-bc-new111 /private/tmp/dnb-bc-link11

echo "== The device certificate for the person signed in, from the root-owned enrollment"
OUT=$(as_root browser-cert 2>&1) && CERT_RC=0 || CERT_RC=$?; echo "$OUT"
SHA=$(root_state cert)   # made just now, with a key of its own
check 'sudo dnb-agent browser-cert installs it' '[[ $CERT_RC -eq 0 ]] && grep -q "login.keychain-db" <<<"$OUT"' "$OUT"
check 'into the login keychain of the person who ran sudo' 'security find-certificate -a -Z "$KEYCHAIN" | grep -q "SHA-1 hash: $SHA"'
check 'with its private key' 'security find-identity "$KEYCHAIN" | grep -q "$SHA"' "$(security find-identity "$KEYCHAIN" | head -5)"   # not -v: the device CA isn't trusted here
rm -f "$WORK/mine.p12"
security export -k "$KEYCHAIN" -t identities -f pkcs12 -P out -o "$WORK/mine.p12" >/dev/null 2>&1 & P=$!; ( sleep 20; kill $P 2>/dev/null ) & wait $P 2>/dev/null
check 'the key does not come out' '! { openssl pkcs12 -in "$WORK/mine.p12" -passin pass:out -nodes 2>/dev/null || openssl pkcs12 -legacy -in "$WORK/mine.p12" -passin pass:out -nodes 2>/dev/null; } | grep -q "PRIVATE KEY"'
check 'nothing of it stays behind' '[[ -z $(sudo find /private/tmp /private/var/folders "$STATE" -maxdepth 5 -name "dnb-bc-*" 2>/dev/null) ]]' "$(sudo find /private/tmp /private/var/folders "$STATE" -maxdepth 5 -name "dnb-bc-*" 2>/dev/null)"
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
