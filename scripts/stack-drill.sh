#!/usr/bin/env bash
# The packaged stack, end to end (CI and `make stack-drill`): the release images, installed the way the guides say,
# with the connector in a separate private network, and a person on the internet who reaches only the gateway.
#
#   internet ── gateway (HTTPS, certificates over ACME) ── API ── PostgreSQL        (infra/single-server/docker-compose.yml)
#      │                                         backup
#      └── two connectors (infra/connector-docker/docker-compose.yml) ── private network ── the private app
#
# Checks: http → https and HSTS; /metrics and /internal blocked; certificates only for the console and real apps;
# the API and database unreachable from outside; the first admin's invitation and authenticator; connector
# deployment with a console token; publishing an app and opening it on its own address through the gateway and a
# connector, with signed identity headers; the connector refusing the cloud metadata address; signing out;
# and every container of ours hardened (not root, read-only, no capabilities, no new privileges).
#
# Differences from a real server, all in the drill's own copies: the certificates come from Pebble, Let's
# Encrypt's own test server (Let's Encrypt signs only public names), and nothing is published on the host's ports.
# Uses images DNB_API_IMAGE, DNB_CONNECTOR_IMAGE, DNB_BACKUP_IMAGE and DNB_GATEWAY_IMAGE (default: dnb-*:local).
set -euo pipefail
API_IMAGE="${DNB_API_IMAGE:-dnb-api:local}"; CONNECTOR_IMAGE="${DNB_CONNECTOR_IMAGE:-dnb-connector:local}"; BACKUP_IMAGE="${DNB_BACKUP_IMAGE:-dnb-backup:local}"; GATEWAY_IMAGE="${DNB_GATEWAY_IMAGE:-dnb-gateway:local}"
PEBBLE=ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; DIR="$(mktemp -d)"
P="dnb-stack-$$"; TAG="stack-drill-$$"; REPO=ghcr.io/akhilgupta18
NET_OUT="$P-internet"; NET_PRIV="$P-private"
ADMIN="ada.lovelace@stack.test"; PASSWORD="Stack-Drill-$RANDOM-Passw0rd"
step() { printf '\n==> %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
server() { (cd "$DIR/server" && docker compose -p "$P" "$@"); }
connectors() { (cd "$DIR/connector" && docker compose -p "$P-conn" "$@"); }
cleanup() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    echo "--- logs (the drill failed) ---"
    server logs --no-color --tail 40 api traffic gateway 2>/dev/null || true
    connectors logs --no-color --tail 20 2>/dev/null || true
    docker logs --tail 20 "$P-app" 2>/dev/null || true
  fi
  connectors down -v --remove-orphans >/dev/null 2>&1 || true
  server down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f "$P-app" "$P-pebble" >/dev/null 2>&1 || true
  docker network rm "$NET_OUT" "$NET_PRIV" >/dev/null 2>&1 || true
  docker rmi "$REPO/dnb-api:$TAG" "$REPO/dnb-connector:$TAG" "$REPO/dnb-backup:$TAG" "$REPO/dnb-gateway:$TAG" >/dev/null 2>&1 || true
  rm -rf "$DIR"
  exit $rc
}
trap cleanup EXIT
# The person outside: a container on the internet network only (the connector image has Node.js).
outside() {
  docker run --rm --network "$NET_OUT" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$DIR/work:/work" -v "$ROOT/scripts/stack-drill/client.mjs:/client.mjs:ro" \
    -e NODE_EXTRA_CA_CERTS=/work/root.crt -e ADMIN_EMAIL="$ADMIN" -e ADMIN_PASSWORD="$PASSWORD" -e INVITE_TOKEN="${INVITE:-}" \
    --entrypoint node "$CONNECTOR_IMAGE" /client.mjs "$1"
}

step "A certificate authority for the drill (Pebble, the test server of Let's Encrypt), the networks and the private app"
mkdir -p "$DIR/server" "$DIR/connector" "$DIR/pki" "$DIR/work"
docker network create "$NET_OUT" >/dev/null
# It visits the names on ports 80 and 443 before it signs anything, like Let's Encrypt. Every start makes a new root.
echo '{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000","certificate":"test/certs/localhost/cert.pem","privateKey":"test/certs/localhost/key.pem","httpPort":80,"tlsPort":443,"ocspResponderURL":"","externalAccountBindingRequired":false}}' > "$DIR/pki/pebble.json"
chmod 755 "$DIR" "$DIR/pki"; chmod 644 "$DIR/pki/pebble.json"
docker create --name "$P-pebble" --network "$NET_OUT" --network-alias pebble -e PEBBLE_VA_NOSLEEP=1 -v "$DIR/pki/pebble.json:/pebble.json:ro" "$PEBBLE" -config /pebble.json >/dev/null
docker cp -q "$P-pebble:/test/certs/pebble.minica.pem" "$DIR/pki/pebble-api.crt"; chmod 644 "$DIR/pki/pebble-api.crt"; docker start "$P-pebble" >/dev/null
for _ in $(seq 20); do docker run --rm --network "$NET_OUT" -v "$DIR/pki/pebble-api.crt:/ca.crt:ro" -e NODE_EXTRA_CA_CERTS=/ca.crt --entrypoint node "$CONNECTOR_IMAGE" -e 'fetch("https://pebble:15000/roots/0").then((r) => r.text()).then((t) => process.stdout.write(t), () => process.exit(1))' > "$DIR/pki/root.crt" 2>/dev/null && break; sleep 1; done
grep -q "BEGIN CERTIFICATE" "$DIR/pki/root.crt" || die "the drill's certificate authority did not start"
chmod 777 "$DIR/work"; cp "$DIR/pki/root.crt" "$DIR/work/"
docker network create --internal "$NET_PRIV" >/dev/null      # the private network: no way out but through a connector
# The app: tells what it received. Runs as nobody, read-only, on the private network only.
docker run -d --name "$P-app" --network "$NET_PRIV" --network-alias wiki.corp.internal --read-only --cap-drop ALL --user 65534 \
  --entrypoint node "$CONNECTOR_IMAGE" -e '
    const { createHash } = require("node:crypto");
    require("node:http").createServer((q, s) => { const b = []; q.on("data", (c) => b.push(c)); q.on("end", () => {
      s.setHeader("content-type", "application/json");
      s.end(JSON.stringify({ served: "wiki", method: q.method, url: q.url, headers: q.headers, bodySha: createHash("sha256").update(Buffer.concat(b)).digest("hex") }));
    }); }).on("upgrade", (q, k) => { k.on("error", () => k.destroy()); k.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + createHash("sha1").update(q.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64") + "\r\n\r\n"); k.pipe(k); }).listen(8080);' >/dev/null

step "The single-server stack from infra/single-server, configured from .env.example"
cp "$ROOT"/infra/single-server/{docker-compose.yml,postgres-init.sh,.env.example} "$DIR/server/"
for i in api connector backup gateway; do img="$(eval echo "\$$(tr a-z A-Z <<<"$i")_IMAGE")"; docker tag "$img" "$REPO/dnb-$i:$TAG"; done
cd "$DIR/server"; cp .env.example .env
set_env() { grep -q "^$1=" .env || die "$1 is not in .env.example"; sed -i "s|^$1=.*|$1=$2|" .env; }
set_env CONSOLE_HOST access.stack.test; set_env APPS_DOMAIN apps.stack.test; set_env ACME_EMAIL it@stack.test
set_env ADMIN_EMAIL "$ADMIN"; set_env DNB_VERSION "$TAG"
set_env DNB_ENCRYPTION_KEY "$(head -c 32 /dev/urandom | base64)"
set_env POSTGRES_PASSWORD "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"; set_env DNB_DB_PASSWORD "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
set_env BACKUP_AGE_RECIPIENTS "$(docker run --rm "$BACKUP_IMAGE" keygen 2>/dev/null | grep -o 'age1[0-9a-z]*' | head -1)"
chmod 600 .env
# As installed, before the drill changes anything: only the gateway may be reached from outside.
open_ports="$(docker compose config --format json | node -e 'const s = JSON.parse(require("fs").readFileSync(0, "utf8")).services; console.log(Object.keys(s).filter((k) => (s[k].ports ?? []).length || s[k].network_mode === "host").sort().join())')"
[[ "$open_ports" = gateway ]] || die "services with ports open to the outside: ${open_ports:-none} (expected: gateway)"
cat > docker-compose.override.yml <<EOF
services:
  gateway:
    ports: !reset []
    environment: { ACME_DIRECTORY: "https://pebble:14000/dir", SSL_CERT_FILE: /drill-pki/pebble-api.crt }
    volumes: ["$DIR/pki:/drill-pki:ro"]
    networks:
      backend: {}
      internet: { aliases: [access.stack.test, wiki.apps.stack.test, nothing-here.apps.stack.test, other.stack.test] }
networks:
  internet: { name: $NET_OUT, external: true }
EOF
server up -d --quiet-pull postgres api traffic backup gateway >/dev/null 2>&1 || { server logs --no-color --tail 30; die "the stack did not start"; }
for _ in $(seq 90); do server exec -T api wget -qO- http://127.0.0.1:8080/readyz >/dev/null 2>&1 && break; sleep 1; done
server exec -T api wget -qO- http://127.0.0.1:8080/readyz >/dev/null 2>&1 || die "the API did not become ready"
for _ in $(seq 60); do server exec -T traffic wget -qO- http://127.0.0.1:8080/readyz >/dev/null 2>&1 && break; sleep 1; done
server exec -T traffic wget -qO- http://127.0.0.1:8080/readyz >/dev/null 2>&1 || die "the traffic part did not become ready"
INVITE="$(server logs --no-color api 2>&1 | grep -o '"inviteUrl":"[^"]*"' | head -1 | sed -E 's/.*[#=]([A-Za-z0-9_-]{20,})".*/\1/')"
[[ -n "$INVITE" ]] || die "no invitation link in the API log"
for _ in $(seq 30); do outside outside >/dev/null 2>&1 && break; sleep 2; done   # the gateway may still be starting
outside outside

step "The first admin, and a connector token from the console"
outside setup
TOKEN="$(cat "$DIR/work/token")"

step "Two connectors from infra/connector-docker, in the private network, with that token"
cp "$ROOT/infra/connector-docker/docker-compose.yml" "$DIR/connector/"
cat > "$DIR/connector/docker-compose.override.yml" <<EOF
x-drill: &drill
  environment: { NODE_EXTRA_CA_CERTS: /drill-pki/root.crt }
  volumes: ["$DIR/pki/root.crt:/drill-pki/root.crt:ro"]
  networks: [internet, private]
  extra_hosts: ["metadata.corp.internal:169.254.169.254"]
services:
  connector-1: *drill
  connector-2: *drill
networks:
  internet: { name: $NET_OUT, external: true }
  private: { name: $NET_PRIV, external: true }
EOF
DNB_CONTROL_PLANE_URL=https://access.stack.test DNB_ENROLLMENT_TOKEN="$TOKEN" DNB_VERSION="$TAG" connectors up -d >/dev/null 2>&1 \
  || { connectors logs --no-color --tail 30; die "the connectors did not start"; }

step "Opening the private app through the gateway and a connector"
outside access

step "Every container of ours is hardened"
bad=0
# With those that have stopped (-a): one that is gone must not simply be missing here.
ours="$(server ps -aq api traffic backup gateway) $(connectors ps -aq)"
[[ "$(wc -w <<<"$ours")" == 6 ]] || die "expected 4 containers of the server and 2 connectors, found: $(wc -w <<<"$ours")"
for c in $ours; do
  name="$(docker inspect -f '{{.Name}}' "$c")"
  read -r ro caps sec <<<"$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}' "$c" | tr -d '[]' | sed 's/no-new-privileges:true/nnp/')"
  uid="$(docker inspect -f '{{.Config.User}}' "$c" | cut -d: -f1)"; [[ -n "$uid" ]] || uid="$(docker exec "$c" id -u 2>/dev/null)" || uid="?"
  [[ "$(docker inspect -f '{{.State.Running}} {{.State.Restarting}}' "$c")" == "true false" ]] || { echo "FAIL $name is not running"; bad=1; continue; }
  if [[ "$ro" == true && "$caps" == *ALL* && "$sec" == *nnp* && "$uid" != 0 && "$uid" != '?' ]]; then echo "ok   $name: uid $uid, read-only, no capabilities, no new privileges"
  else echo "FAIL $name: read-only=$ro cap_drop=$caps security_opt=$sec uid=$uid"; bad=1; fi
done
[[ $bad == 0 ]] || die "a container is not hardened"
# The API's connections (the owner's are only for migrations and maintenance) use its own login, which has no special rights.
rights="$(server exec -T postgres psql -U postgres -d dnb -Atc "SELECT count(DISTINCT a.usename) || ' ' || bool_or(r.rolsuper OR r.rolbypassrls) FROM pg_stat_activity a JOIN pg_roles r ON r.rolname = a.usename WHERE a.datname = 'dnb' AND a.usename LIKE 'dnb_login_%'")"
[[ "$rights" == "1 false" ]] && echo "ok   the API is connected as its own login, neither superuser nor exempt from row-level security" \
  || die "the API's database login: expected one, without special rights; found: $rights"

echo; echo "==> Packaged stack drill PASSED"
