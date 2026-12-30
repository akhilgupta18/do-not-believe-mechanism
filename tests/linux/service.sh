#!/bin/bash
# The device agent as a systemd service on a real Linux (a disposable one: GitHub's runner, or a container that runs systemd), installed
# the way docs/guides/devices.md says, from apps/agent/packaging. Run it as an ordinary user who may use sudo without a password.
# Needs Node.js and certutil. What a person does with the agent is in tests/agent-os/flows.mjs.
#   tests/linux/service.sh <dnb-agent binary>
set -uo pipefail
AGENT=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
UNIT=/etc/systemd/system/dnb-agent.service
STATE=/var/lib/dnb-agent
EXE=/usr/local/bin/dnb-agent
ME=$(id -un)
NODE=$(command -v node)
failures=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1  ${3:-}"; failures=$((failures + 1)); fi; }
wait_for() { local end=$((SECONDS + $1)); while (( SECONDS < end )); do eval "$2" && return 0; sleep 1; done; return 1; }
checkins() { grep -c "^/api/device-agent/checkin ${2:-200} ${1: -8}\$" "$WORK/requests.log" 2>/dev/null || true; }
pid() { systemctl show -p MainPID --value dnb-agent | grep -v '^0$'; }
root_state() { sudo cat "$STATE/state.json" | node tests/agent-os/check.mjs "$@" -; }
ready() { node -e "console.log(JSON.parse(require('fs').readFileSync('$WORK/ready.json'))$1)"; }
as_root() { sudo env DNB_AGENT_STATE_DIR="$STATE" "$EXE" "$@"; }
# Where the service is: its own view of the files, as root.
inside() { sudo nsenter -t "$(pid)" -m -- "$@"; }
enroll_as_root() {
  local user=$1; shift
  local link; link=$(as_root enroll --url "$URL" --begin 2>"$WORK/said.txt" | grep -Eo 'https?://[^ ]+/portal/device\?enroll=[A-Za-z0-9_-]{43}' | head -1)
  [[ -n "$link" ]] || { echo "FAIL  dnb-agent enroll --begin printed no link: $(cat "$WORK/said.txt")"; failures=$((failures + 1)); return 1; }
  local code; code=$(curl -s -X POST "$CONTROL/code" -d "{\"user\":\"$user\",\"link\":\"$link\"}" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>console.log(JSON.parse(s).body.code))")
  as_root enroll --url "$URL" --code "$code" "$@"
}
cleanup() {
  echo "--- device-agent requests"; tail -20 "$WORK/requests.log" 2>/dev/null
  echo "--- agent log"; sudo journalctl -u dnb-agent --no-pager -n 40 -o cat 2>/dev/null
  sudo systemctl stop dnb-agent 2>/dev/null
  as_root browser-cert --off >/dev/null 2>&1
  sudo rm -rf "$UNIT" "$EXE" "$STATE"; sudo systemctl daemon-reload
  [[ -n "${API:-}" ]] && kill "$API" 2>/dev/null
}
trap cleanup EXIT

cd "$REPO" || exit 1
node --import tsx tests/agent-os/control-plane.ts "$WORK" > "$WORK/api.out" 2> "$WORK/api.err" &
API=$!
wait_for 120 '[[ -f "$WORK/ready.json" ]]' || { echo "The control plane did not start:"; cat "$WORK/api.err"; exit 1; }
URL=$(ready .url); CONTROL=$(ready .control)

echo "== Installed from the shipped unit"
sudo install -m 0755 -o root -g root "$AGENT" "$EXE"
sudo install -m 0644 -o root -g root apps/agent/packaging/dnb-agent.service "$UNIT"
sudo systemctl daemon-reload
OUT=$(systemd-analyze verify "$UNIT" 2>&1 | grep -i dnb-agent)
check 'systemd understands every line of it' '[[ -z "$OUT" ]]' "$OUT"
# On some computers (GitHub's among them) everybody may write to the folder: no place for a program that root runs.
CLOSED=$(stat -c %a /usr/local/bin)
sudo chmod 777 /usr/local/bin
OUT=$(as_root enroll --url "$URL" --begin 2>&1); RC=$?
check 'no enrollment while others may replace the program' '[[ $RC == 2 ]] && grep -q "others than root may change /usr/local/bin" <<<"$OUT"' "exit $RC: $OUT"
sudo chmod 755 /usr/local/bin
refuses() { # what, how it is opened: named people in an access list, although owner and group are root
  eval "$2"
  OUT=$(as_root enroll --url "$URL" --begin 2>&1); RC=$?
  sudo setfacl -b /usr/local/bin "$EXE"; sudo chmod 755 /usr/local/bin "$EXE"; sudo rm -rf "$STATE"
  if [[ $3 == yes ]]; then check "refused: $1" '[[ $RC == 2 ]] && grep -q "others than root may change .*access list" <<<"$OUT"' "exit $RC: $OUT"
  else check "allowed: $1" '[[ $RC == 0 ]]' "exit $RC: $OUT"; fi
}
# A unit that is root's alone, but starts something that isn't.
cp /usr/bin/true "$WORK/theirs"
sudo sed -i "s#^ExecStart=.*#ExecStart=$WORK/theirs run#" "$UNIT"
OUT=$(as_root enroll --url "$URL" --begin 2>&1); RC=$?
check 'no enrollment while the service starts another program' '[[ $RC == 2 ]] && grep -q "is not this program" <<<"$OUT"' "exit $RC: $OUT"
sudo install -m 0644 -o root -g root apps/agent/packaging/dnb-agent.service "$UNIT"; sudo systemctl daemon-reload
echo "== Files added to the unit"
added() { # yes/no: refused; what; what is said; the file's text; then something to do
  sudo mkdir -p "$UNIT.d"; printf "$4" | sudo tee "$UNIT.d/50-test.conf" >/dev/null; sudo systemctl daemon-reload
  eval "${5:-}"; WANT=$3
  OUT=$(as_root enroll --url "$URL" --begin 2>&1); RC=$?
  sudo rm -rf "$UNIT.d" "$STATE"; sudo systemctl daemon-reload
  if [[ $1 == yes ]]; then check "refused: $2" '[[ $RC == 2 ]] && grep -q "$WANT" <<<"$OUT"' "exit $RC: $OUT"
  else check "allowed: $2" '[[ $RC == 0 ]]' "exit $RC: $OUT"; fi
}
added no 'a harmless one of root' '' '[Service]\nEnvironment=DNB_AGENT_EDR_PROCESSES=a,b\n'
added no 'other options for the same program' '' "[Service]\nExecStart=\nExecStart=$EXE run --interval 600\n"
added yes 'one that starts another program' 'is not this program' "[Service]\nExecStart=\nExecStart=$WORK/theirs run\n"
added yes 'one that starts a second program' 'starts 2 programs' '[Service]\nType=oneshot\nRestart=no\nExecStart=/usr/bin/true\n'
added yes 'one that runs something before the agent' 'more than the agent: ExecStartPre' '[Service]\nExecStartPre=/usr/bin/true\n'
added yes 'one that a person may change' 'others than root may change .*50-test.conf' '[Service]\nEnvironment=A=b\n' 'sudo chown "$ME" "$UNIT.d/50-test.conf"'
added yes 'a folder for them that a person may write to' 'others than root may change .*dnb-agent.service.d' '' 'sudo rm "$UNIT.d/50-test.conf"; sudo chown "$ME" "$UNIT.d"'
added yes 'one that systemd has not read yet' 'daemon-reload' '[Service]\nEnvironment=A=b\n' 'sudo systemctl start dnb-agent 2>/dev/null; printf "[Service]\nExecStart=\nExecStart=/usr/bin/true\n" | sudo tee "$UNIT.d/50-test.conf" >/dev/null'
sudo systemctl stop dnb-agent 2>/dev/null; sudo systemctl reset-failed dnb-agent 2>/dev/null
if command -v setfacl >/dev/null; then
  refuses 'an access list that lets a person write to the program' 'sudo setfacl -m "u:$ME:rw" "$EXE"' yes
  refuses 'one that lets a person write to its folder' 'sudo setfacl -m "u:$ME:rwx" /usr/local/bin' yes
  refuses 'one that lets a group write to its folder' 'sudo setfacl -m "g:$(id -gn):rwx" /usr/local/bin' yes
  refuses 'a program that got its list from the folder when it was put there' 'sudo setfacl -d -m "u:$ME:rwx" /usr/local/bin; sudo rm "$EXE"; sudo sh -c "umask 0; cat \"$AGENT\" > $EXE"; sudo setfacl -m "u::rwx,g::rx,m::rwx" "$EXE"' yes
  refuses 'a list that only lets a person read' 'sudo setfacl -m "u:$ME:rx" "$EXE" /usr/local/bin' no
  refuses 'a list whose mask takes the writing away' 'sudo setfacl -m "u:$ME:rwx,m::rx" /usr/local/bin' no
else echo "skip  access lists (setfacl is not installed)"; fi
[[ $CLOSED == *[2367] || $CLOSED == *[2367]? ]] && CLOSED=755
sudo chmod "$CLOSED" /usr/local/bin
enroll_as_root carol --no-browser-cert
TOKEN=$(root_state field token)
check 'the state is root only' '[[ $(sudo stat -c "%U %a" "$STATE/state.json") == "root 600" ]]' "$(sudo stat -c '%U %a' "$STATE/state.json")"
sudo systemctl start dnb-agent
check 'the service checks in' 'wait_for 90 "[[ \$(checkins $TOKEN) -ge 1 ]]"'
FIRST=$(pid)
check 'as root' '[[ $(ps -o user= -p "$FIRST") == root ]]'

echo "== What it may not do"
CAPS=$(sudo awk '/^CapBnd/{print $2}' "/proc/$FIRST/status")
# CAP_DAC_OVERRIDE (1), CAP_SETGID (6), CAP_SETUID (7), CAP_NET_ADMIN (12)
check 'it may not load a module into the kernel' '! grep -q "CAP_SYS_MODULE" <<<"$(systemctl show -p CapabilityBoundingSet --value dnb-agent | tr a-z A-Z)"'
check 'four privileges of root are left, and no others' '[[ "$CAPS" == 00000000000010c2 ]]' "$CAPS"
check 'it can gain no others' '[[ $(sudo awk "/^NoNewPrivs/{print \$2}" "/proc/$FIRST/status") == 1 ]]'
check 'calls are filtered' '[[ $(sudo awk "/^Seccomp:/{print \$2}" "/proc/$FIRST/status") == 2 ]]'
# curl says 7 where it can't even connect: systemd puts a dead socket in the place of a hidden one.
dials() { "$@" curl -s --max-time 3 --unix-socket "$f" http://x/ >/dev/null 2>&1; [[ $? != 7 ]]; }
for f in /run/dbus/system_bus_socket /run/systemd/private /run/docker.sock /run/snapd.socket; do
  if sudo test -S "$f" && dials sudo; then check "it can't reach $f" '! dials inside'; else echo "skip  $f (not on this computer)"; fi
done
check "it can't write to the system" '! inside touch /etc/dnb-agent-test /usr/dnb-agent-test 2>/dev/null && [[ ! -e /etc/dnb-agent-test ]]'
check 'nor to the real /tmp, which it sees' 'sudo touch /tmp/dnb-real-tmp && inside test -e /run/dnb-agent/real/tmp/dnb-real-tmp && ! inside touch /run/dnb-agent/real/tmp/x 2>/dev/null'
sudo rm -f /tmp/dnb-real-tmp
# Root's own way in, so that only the mounts decide.
for d in /tmp /var/tmp "$HOME" "$STATE" /run/dnb-agent /dev/shm; do
  OUT=$(inside sh -c 'cp /usr/bin/true "$1/dnb-dropped" && chmod 755 "$1/dnb-dropped" && { "$1/dnb-dropped"; echo "exit $?"; rm -f "$1/dnb-dropped"; }' sh "$d" 2>&1 | tail -1)
  check "a program dropped into $d doesn't start" '[[ "$OUT" == "exit 126" ]]' "$OUT"
done
for d in /tmp /var/tmp; do
  cp /usr/bin/true "$d/dnb-dropped" && chmod 755 "$d/dnb-dropped"
  OUT=$(inside sh -c '"/run/dnb-agent/real$1/dnb-dropped"; echo "exit $?"' sh "$d" 2>&1 | tail -1); rm -f "$d/dnb-dropped"
  check "nor one that somebody put into the real $d" '[[ "$OUT" == "exit 126" ]]' "$OUT"
done
OUT=$(systemctl show -p DevicePolicy -p DeviceAllow dnb-agent | sort | tr '\n' ' ')
check 'of all devices only the TPM, and the clock to read' '[[ "$OUT" == "DeviceAllow=/dev/tpmrm0 rw DeviceAllow=char-rtc r DevicePolicy=closed " ]]' "$OUT"

echo "== Within these limits it still does its work"
# The same questions, asked with the unit's limits and without them.
sed -e "s#^ExecStart=.*#ExecStart=$EXE facts --all#" -e 's/^Type=.*/Type=oneshot/' -e '/^Restart/d' -e "s#^StateDirectory=.*#StateDirectory=dnb-agent-try#" -e 's#^RuntimeDirectory=.*#RuntimeDirectory=dnb-agent-try#' -e 's#/run/dnb-agent/#/run/dnb-agent-try/#g' "$UNIT" | sudo tee /run/systemd/system/dnb-agent-try.service >/dev/null
sudo systemctl daemon-reload; SINCE=$(date '+%F %T')
sudo systemctl start dnb-agent-try
sudo journalctl -u dnb-agent-try --since "$SINCE" --no-pager -o cat | sed -n '/^{/,/^}/p' > "$WORK/limited.json"
sudo "$EXE" facts --all > "$WORK/free.json" 2>/dev/null
OUT=$(node -e '
  const [a, b] = ["limited", "free"].map((x) => JSON.parse(require("fs").readFileSync(process.argv[1] + "/" + x + ".json", "utf8")));
  // Lists that depend on the moment are left out; so is what only a service keeps a record of.
  for (const x of [a, b]) { delete x.health?.startupEntries; delete x.health?.knownBadFiles; }
  const no = (o, p, q) => Object.keys({ ...p, ...q }).filter((k) => JSON.stringify(p?.[k]) !== JSON.stringify(q?.[k])).map((k) => `${o}${k}: ${JSON.stringify(p?.[k])} / ${JSON.stringify(q?.[k])}`);
  console.log([...no("", { ...a, health: 0, evidence: 0 }, { ...b, health: 0, evidence: 0 }), ...no("evidence.", a.evidence, b.evidence), ...no("health.", a.health, b.health)].join("\n"));
' "$WORK" 2>&1)
check 'it sees the installed kernels, and so whether a restart is due' 'node -e "process.exit(typeof JSON.parse(require(\"fs\").readFileSync(\"$WORK/limited.json\")).health.restart.needed === \"boolean\" ? 0 : 1)"' "$(node -e 'console.log(JSON.stringify(JSON.parse(require("fs").readFileSync(process.argv[1])).health.restart))' "$WORK/limited.json" 2>&1)"
check 'it reports the same as without them' '[[ -z "$OUT" ]]' "$OUT"
sudo rm -f /run/systemd/system/dnb-agent-try.service; sudo rm -rf /var/lib/dnb-agent-try; sudo systemctl daemon-reload

echo "== The service puts the certificate into the person's browsers (as after a renewal)"
DB="$HOME/.pki/nssdb"
[[ -f "$DB/cert9.db" ]] || { mkdir -p "$DB" && certutil -N -d "sql:$DB" --empty-password; }
NICK="Do Not Believe device $(root_state field deviceId)"
in_store() { certutil -L -d "sql:$DB" -n "$NICK" >/dev/null 2>&1; }
check 'it is not there before' '! in_store'
sudo systemctl stop dnb-agent
# As a renewal leaves it: whose browsers, and that they still wait for it.
sudo "$NODE" -e 'const fs = require("fs"), [f, uid] = process.argv.slice(1), s = JSON.parse(fs.readFileSync(f)); fs.writeFileSync(f, JSON.stringify({ ...s, browserCertOff: false, browserUid: Number(uid), browserPending: {} }))' "$STATE/state.json" "$(id -u)"
sudo systemctl start dnb-agent
check 'the service puts it there' 'wait_for 60 in_store'
check 'with its private key' 'certutil -K -d "sql:$DB" 2>/dev/null | grep -q "$NICK"'
check 'the store stays theirs' '[[ -z $(find "$DB" ! -user "$ME") ]]' "$(ls -la "$DB")"
check 'nothing of the transfer stays behind' '[[ -z $(inside find /tmp -name "dnb-bc-*") ]]' "$(inside find /tmp -name 'dnb-bc-*')"
# By hand it works in the real /tmp. What a crash in the middle of an earlier transfer left there goes; one that may be at work stays.
mkdir -m 700 /tmp/dnb-bc-oldoldoldo /tmp/dnb-bc-newnewnewn && echo secret > /tmp/dnb-bc-oldoldoldo/pw && touch -d '1 hour ago' /tmp/dnb-bc-oldoldoldo
sudo mkdir -m 700 /tmp/dnb-bc-rootrootro && sudo touch -d '1 hour ago' /tmp/dnb-bc-rootrootro
ln -s "$HOME" /tmp/dnb-bc-linklinkli && touch -h -d '1 hour ago' /tmp/dnb-bc-linklinkli
as_root browser-cert --off >/dev/null
check 'dnb-agent browser-cert --off takes it out' '! in_store'
check 'leftovers of a crash are gone, the person'"'"'s and root'"'"'s' '[[ ! -e /tmp/dnb-bc-oldoldoldo && ! -e /tmp/dnb-bc-rootrootro ]]' "$(ls -ld /tmp/dnb-bc-*)"
check 'a transfer that may be at work is left alone, and so is a link' '[[ -d /tmp/dnb-bc-newnewnewn && -L /tmp/dnb-bc-linklinkli && -d "$HOME" ]]'
rm -rf /tmp/dnb-bc-newnewnewn /tmp/dnb-bc-linklinkli

echo "== Crash"
FIRST=$(pid); BEFORE=$(checkins "$TOKEN")
sudo kill -9 "$FIRST"
check 'systemd starts it again after a crash' 'wait_for 60 "[[ -n \$(pid) && \$(pid) != $FIRST ]]"'
check 'and it checks in again' 'wait_for 60 "[[ \$(checkins $TOKEN) -gt $BEFORE ]]"'

echo "== Enrolled again while it runs"
enroll_as_root erin --no-browser-cert
SECOND=$(root_state field token)
check 'a new credential' '[[ "$SECOND" != "$TOKEN" ]]'
sudo systemctl restart dnb-agent
check 'the service checks in with it' 'wait_for 90 "[[ \$(checkins $SECOND) -ge 1 ]]"'

echo "== The device is reported lost"
LOST=$(curl -s -X POST "$CONTROL/lost" -d "{\"deviceId\":\"$(root_state field deviceId)\"}")
check 'an administrator reports it lost' 'grep -q "\"status\":200" <<<"$LOST"' "$LOST"
sudo systemctl restart dnb-agent
check 'the check-in is refused' 'wait_for 60 "[[ \$(checkins $SECOND 401) -ge 1 ]]"'
check 'the service stops' 'wait_for 30 "[[ -z \$(pid) ]]"'
sleep 35 # longer than RestartSec
check 'and systemd does not start it again' '[[ -z $(pid) && $(systemctl is-active dnb-agent) == inactive ]]' "$(systemctl is-active dnb-agent)"
echo; if (( failures )); then echo "$failures check(s) failed"; exit 1; fi; echo "All checks passed"
