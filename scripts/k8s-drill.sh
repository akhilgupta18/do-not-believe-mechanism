#!/usr/bin/env bash
# The Helm charts on a real Kubernetes (minikube with Calico and Envoy Gateway), end to end. `make k8s-drill`, and every week in CI (k8s-drill.yml).
#
#   minikube start -p dnb-test --driver=docker --cni=calico --memory=6g
#   scripts/k8s-drill.sh          # MINIKUBE_PROFILE (default dnb-test); images dnb-*:local
#   minikube stop -p dnb-test
#
# Checks, all through the real gateway: both charts under the "restricted" pod security standard; sign-in; an app through
# two connectors; the network policies (nothing but the gateway reaches the API, nothing reaches a connector); the
# documented way to turn on client certificates, and that they can't be forged or left out; a device and a connector whose
# certificate ended while they were off come back by themselves (DNB refuses such a certificate, but takes it as proof for the renewal);
# a node that is emptied for maintenance (one API pod always stays); and the backup job.
# Uses only the namespaces dnb-drill, dnb-drill-conn and dnb-drill-data of that minikube profile, and deletes them at the end.
# Envoy Gateway itself is installed if it is missing (version below), and stays.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; PROFILE="${MINIKUBE_PROFILE:-dnb-test}"
API_IMAGE="${DNB_API_IMAGE:-dnb-api:local}"; CONNECTOR_IMAGE="${DNB_CONNECTOR_IMAGE:-dnb-connector:local}"; BACKUP_IMAGE="${DNB_BACKUP_IMAGE:-dnb-backup:local}"
PG_IMAGE=postgres:16-alpine
EG_VERSION=v1.10.1; EG=envoy-gateway-system          # the version docs/install-kubernetes.md names
NS=dnb-drill; CONN=dnb-drill-conn; DATA=dnb-drill-data
ADMIN="ada.lovelace@stack.test"; PASSWORD="K8s-Drill-$RANDOM-Passw0rd"
DIR="$(mktemp -d)"; PF=""; OURS=""; CORDONED=""; NODE=""; failures=0
k() { kubectl --context "$PROFILE" "$@"; }
h() { helm --kube-context "$PROFILE" "$@"; }
step() { printf '\n==> %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok   $1"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else echo "FAIL $what"; failures=$((failures + 1)); fi; }
# A check that shows, when it fails, what explains it (`check` itself never fails: the drill goes on).
explained() { local what="$1" log="$2" was=$failures; shift 2; check "$what" "$@"; if (( failures > was )); then $log || true; fi; }
wait_for() { local end=$((SECONDS + $1)); shift; while (( SECONDS < end )); do "$@" && return 0; sleep 2; done; return 1; }
cleanup() {
  local rc=$?
  [[ -n "$PF" ]] && kill "$PF" 2>/dev/null || true
  [[ -n "$CORDONED" ]] && k uncordon "$NODE" >/dev/null 2>&1 || true
  if [[ $rc -ne 0 ]]; then
    echo "--- logs (the drill failed) ---"
    k get pods -A 2>/dev/null | grep dnb-drill || true
    k -n $NS logs -l app.kubernetes.io/name=dnb-api --tail 25 2>/dev/null | cut -c1-400 || true
    k -n $NS get gateway,httproute,clienttrafficpolicy -o yaml 2>/dev/null | grep -E 'reason:|message:' | sort | uniq -c || true
    k -n $CONN logs -l app.kubernetes.io/name=dnb-connector --tail 15 2>/dev/null | cut -c1-400 || true
  fi
  [[ -z "$OURS" || -n "${KEEP:-}" ]] || { k delete namespace $NS $CONN $DATA --ignore-not-found --wait=true; k delete gatewayclass dnb-drill --ignore-not-found; k -n $EG delete envoyproxy dnb-drill --ignore-not-found; } >/dev/null 2>&1 || true
  rm -rf "$DIR"
  exit $rc
}
trap cleanup EXIT
for t in minikube kubectl helm docker openssl curl; do command -v $t >/dev/null || die "$t is not installed"; done
IP="$(minikube -p "$PROFILE" ip)" || die "minikube profile $PROFILE is not running"
for n in $NS $CONN $DATA; do k get namespace $n >/dev/null 2>&1 && die "namespace $n exists already: look at what it is, and delete it first"; done
if ! k -n $EG get deploy envoy-gateway >/dev/null 2>&1; then
  h upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version $EG_VERSION -n $EG --create-namespace >/dev/null 2>&1 || die "Envoy Gateway could not be installed"
fi
k -n $EG rollout status deploy/envoy-gateway --timeout=240s >/dev/null || die "Envoy Gateway does not start"
OURS=1     # from here on the namespaces are this run's own, and deleted at the end
for i in "$API_IMAGE" "$CONNECTOR_IMAGE" "$BACKUP_IMAGE" $PG_IMAGE; do [[ -n "${NO_LOAD:-}" ]] || minikube -p "$PROFILE" image load "$i"; done
sql() { k -n $DATA exec deploy/postgres -- psql -U postgres -d dnb -Atc "$1"; }
C() { curl -s --cacert "$DIR/work/root.crt" --resolve "access.stack.test:443:$IP" --max-time 15 "$@"; }
# A person or a computer outside the cluster: it reaches only the gateway.
outside() { docker run --rm --network "$PROFILE" --add-host "access.stack.test:$IP" --add-host "wiki.apps.stack.test:$IP" --user "$(id -u)" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true -v "$DIR/work:/work" -e HOME=/work/home -e NODE_EXTRA_CA_CERTS=/work/root.crt "$@"; }
person() { outside -v "$ROOT/scripts/stack-drill/client.mjs:/client.mjs:ro" -e ADMIN_EMAIL="$ADMIN" -e ADMIN_PASSWORD="$PASSWORD" -e INVITE_TOKEN="${INVITE:-}" -e LINK="${LINK:-}" -e WILDCARD_CERT=1 --entrypoint node "$CONNECTOR_IMAGE" /client.mjs "$1"; }
quietly() { "$@" >/dev/null; }
agent() { outside -e DNB_AGENT_STATE_DIR=/work/agent --entrypoint node "$CONNECTOR_IMAGE" /work/agent.mjs "$@"; }

# Small CPU reservations: during an upgrade three API pods must fit on a test machine with two processors.
# minikube has no load balancer: the gateway's service answers on the address of the node instead.
k apply -f - >/dev/null <<EOF
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: { name: dnb-drill, namespace: $EG }
spec: { provider: { type: Kubernetes, kubernetes: { envoyDeployment: { container: { resources: { requests: { cpu: 50m, memory: 128Mi } } } }, envoyService: { type: ClusterIP, patch: { type: StrategicMerge, value: { spec: { externalIPs: ["$IP"] } } } } } } }
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: { name: dnb-drill }
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
  parametersRef: { group: gateway.envoyproxy.io, kind: EnvoyProxy, name: dnb-drill, namespace: $EG }
EOF

step "Namespaces, certificates, PostgreSQL and an S3-compatible bucket"
mkdir -p "$DIR/pki" "$DIR/work/home" "$DIR/data"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=DNB k8s drill root" -keyout "$DIR/pki/root.key" -out "$DIR/work/root.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=access.stack.test" -keyout "$DIR/pki/tls.key" -out "$DIR/pki/tls.csr" 2>/dev/null
openssl x509 -req -in "$DIR/pki/tls.csr" -CA "$DIR/work/root.crt" -CAkey "$DIR/pki/root.key" -CAcreateserial -days 30 -extfile <(echo "subjectAltName=DNS:access.stack.test,DNS:*.apps.stack.test") -out "$DIR/pki/tls.crt" 2>/dev/null
for n in $NS $CONN $DATA; do k create namespace $n >/dev/null; done
k label namespace $NS $CONN pod-security.kubernetes.io/enforce=restricted >/dev/null     # the charts must pass the strictest standard
PGPW="$(openssl rand -hex 16)"; DBPW="$(openssl rand -hex 16)"; ENC="$(openssl rand -base64 32)"; PLATFORM="$(openssl rand -hex 32)"
k -n $DATA create configmap pginit --from-file=10-dnb.sh="$ROOT/infra/single-server/postgres-init.sh" >/dev/null
k -n $DATA apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: postgres }
spec:
  selector: { matchLabels: { app: postgres } }
  template:
    metadata: { labels: { app: postgres } }
    spec:
      containers:
        - name: postgres
          image: $PG_IMAGE
          env: [{ name: POSTGRES_PASSWORD, value: "$PGPW" }, { name: DNB_DB_PASSWORD, value: "$DBPW" }]
          volumeMounts: [{ name: init, mountPath: /docker-entrypoint-initdb.d }]
          readinessProbe: { exec: { command: [pg_isready, -U, postgres, -d, dnb, -h, 127.0.0.1] }, periodSeconds: 2 }
      volumes: [{ name: init, configMap: { name: pginit } }]
---
apiVersion: v1
kind: Service
metadata: { name: postgres }
spec: { selector: { app: postgres }, ports: [{ port: 5432 }] }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: s3 }
spec:
  selector: { matchLabels: { app: s3 } }
  template:
    metadata: { labels: { app: s3 } }
    spec:
      containers:
        - name: s3
          image: $BACKUP_IMAGE
          command: [sh, -c, "mkdir -p /tmp/s3/drill && exec rclone serve s3 --config /dev/null --addr :8080 --auth-key drillkey,drill-only-secret /tmp/s3"]
---
apiVersion: v1
kind: Service
metadata: { name: s3 }
spec: { selector: { app: s3 }, ports: [{ port: 8080 }] }
---
# The private app: tells what it received.
apiVersion: apps/v1
kind: Deployment
metadata: { name: wiki }
spec:
  selector: { matchLabels: { app: wiki } }
  template:
    metadata: { labels: { app: wiki } }
    spec:
      containers:
        - name: wiki
          image: $CONNECTOR_IMAGE
          command: [node, -e, 'const { createHash } = require("node:crypto"); require("node:http").createServer((q, s) => { const b = []; q.on("data", (c) => b.push(c)); q.on("end", () => { s.setHeader("content-type", "application/json"); s.end(JSON.stringify({ served: "wiki", method: q.method, url: q.url, headers: q.headers, bodySha: createHash("sha256").update(Buffer.concat(b)).digest("hex") })); }); }).on("upgrade", (q, k) => { k.on("error", () => k.destroy()); k.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + createHash("sha1").update(q.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64") + "\r\n\r\n"); k.pipe(k); }).listen(8080)']
---
apiVersion: v1
kind: Service
metadata: { name: wiki }
spec: { selector: { app: wiki }, ports: [{ port: 8080 }] }
EOF
"$ROOT/node_modules/.bin/esbuild" "$ROOT/apps/agent/src/cli.ts" --bundle --platform=node --format=esm --outfile="$DIR/work/agent.mjs" --log-level=error \
  --banner:js="import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);"
for d in postgres s3 wiki; do k -n $DATA rollout status deploy/$d --timeout=120s >/dev/null; done

step "The control plane from infra/helm/dnb-platform"
k -n $NS create secret tls dnb-tls --cert="$DIR/pki/tls.crt" --key="$DIR/pki/tls.key" >/dev/null
k -n $NS create secret generic dnb-control-plane --from-literal=DATABASE_URL="postgres://dnb:$DBPW@postgres.$DATA:5432/dnb" --from-literal=DNB_ENCRYPTION_KEY="$ENC" \
  --from-literal=DNB_BOOTSTRAP_ADMIN_EMAIL="$ADMIN" --from-literal=DNB_PLATFORM_TOKEN="$PLATFORM" >/dev/null
h upgrade --install dnb "$ROOT/infra/helm/dnb-platform" -n $NS --set publicUrl=https://access.stack.test --set resources.requests.cpu=50m --set gateway.className=dnb-drill --set gateway.host=access.stack.test --set appsDomain=apps.stack.test \
  --set image.repository="${API_IMAGE%:*}" --set image.tag="${API_IMAGE##*:}" >/dev/null
k -n $NS rollout status deploy/dnb-api deploy/dnb-traffic --timeout=180s >/dev/null || die "the API did not become ready"
reaches() { [[ "$(C -o /dev/null -w '%{http_code}' "https://access.stack.test$1")" == "$2" ]]; }
check "the console answers through the gateway" wait_for 60 reaches /login 200
check "with HTTP/2" [ "$(C -o /dev/null -w '%{http_version}' https://access.stack.test/login)" = 2 ]
EP="$(k -n $EG get pod -l gateway.envoyproxy.io/owning-gateway-name=dnb-api,gateway.envoyproxy.io/owning-gateway-namespace=$NS -o jsonpath='{.items[0].metadata.name}')"
roomy() { k -n $EG port-forward "pod/$EP" 19055:19000 >/dev/null 2>&1 & local pf=$! rc; wait_for 15 bash -c "curl -s --max-time 5 localhost:19055/clusters | grep -q 'default_priority::max_requests::100000'"; rc=$?; kill $pf 2>/dev/null; return $rc; }
check "the gateway takes far more than 1,024 requests at a time" roomy
check "/metrics is not served through the gateway" reaches /metrics 404
check "nor are the calls between replicas" [ "$(C -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' https://access.stack.test/internal/v1/dispatch)" = 404 ]
check "plain HTTP leads to HTTPS" [ "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 15 --resolve "access.stack.test:80:$IP" http://access.stack.test/login)" = "301 https://access.stack.test/login" ]
INVITE="$(k -n $NS logs -l app.kubernetes.io/name=dnb-api --tail=-1 | grep -o '"inviteUrl":"[^"]*"' | head -1 | sed -E 's/.*[#=]([A-Za-z0-9_-]{20,})".*/\1/')"
[[ -n "$INVITE" ]] || die "no invitation link in the API log"
person setup

step "Two connectors from infra/helm/dnb-connector"
WIKI="$(k -n $DATA get svc wiki -o jsonpath='{.spec.clusterIP}')"; GATEWAY="$(k -n $EG get svc -l gateway.envoyproxy.io/owning-gateway-name=dnb-api,gateway.envoyproxy.io/owning-gateway-namespace=$NS -o jsonpath='{.items[0].spec.clusterIP}')"
k -n $CONN create configmap drill-ca --from-file=root.crt="$DIR/work/root.crt" >/dev/null
h upgrade --install conn "$ROOT/infra/helm/dnb-connector" -n $CONN --set controlPlaneUrl=https://access.stack.test --set enrollmentToken="$(cat "$DIR/work/token")" \
  --set image.repository="${CONNECTOR_IMAGE%:*}" --set image.tag="${CONNECTOR_IMAGE##*:}" >/dev/null
# Only for the drill's private certificate authority and made-up names.
k -n $CONN patch statefulset conn --type=strategic -p "{\"spec\":{\"template\":{\"spec\":{\"hostAliases\":[{\"ip\":\"$GATEWAY\",\"hostnames\":[\"access.stack.test\"]},{\"ip\":\"$WIKI\",\"hostnames\":[\"wiki.corp.internal\"]},{\"ip\":\"169.254.169.254\",\"hostnames\":[\"metadata.corp.internal\"]}],\"volumes\":[{\"name\":\"ca\",\"configMap\":{\"name\":\"drill-ca\"}}],\"containers\":[{\"name\":\"connector\",\"env\":[{\"name\":\"NODE_EXTRA_CA_CERTS\",\"value\":\"/drill/root.crt\"}],\"volumeMounts\":[{\"name\":\"ca\",\"mountPath\":\"/drill\"}]}]}}}}" >/dev/null
# A replaced pod has the same name (StatefulSet), and `kubectl delete --wait` can miss the moment between the two and wait for ever:
# so look for a new pod under the name.
uid() { k -n $CONN get pod "$1" -o jsonpath='{.metadata.uid}' 2>/dev/null; }
renewed() { local now; now="$(uid "$1")"; [[ -n "$now" && "$now" != "$2" ]]; }
replace() { local p old; for p in "$@"; do wait_for 60 uid "$p" >/dev/null || die "pod $p was not created"; old="$(uid "$p")"; k -n $CONN delete pod "$p" --wait=false >/dev/null; wait_for 90 renewed "$p" "$old" || die "pod $p was not replaced"; done; }
replace conn-0 conn-1
person access

step "Network policies"
# From another pod in the cluster: is a TCP connection possible?
dials() { k -n $DATA exec deploy/wiki -- node -e 'const [h, p] = process.argv.slice(1); const s = require("node:net").connect({ host: h, port: +p, timeout: 4000 }); s.on("connect", () => process.exit(0)); s.on("error", () => process.exit(1)); s.on("timeout", () => process.exit(1));' "$1" "$2" 2>/dev/null; }
not() { ! "$@"; }
check "another pod can reach the gateway (so the next checks mean something)" dials "$GATEWAY" 443
check "but not the API service" not dials "dnb-api.$NS" 80
check "nor the traffic service" not dials "dnb-traffic.$NS" 80
check "nor an API pod" not dials "$(k -n $NS get pod -l app.kubernetes.io/name=dnb-api,app.kubernetes.io/component=api -o jsonpath='{.items[0].status.podIP}')" 8080
# A connector listens on nothing. Two pods that do: one with a connector's labels, one without.
for n in as-connector plain; do
  labels="app: $n"; [[ $n == plain ]] || labels="app.kubernetes.io/name: dnb-connector, app.kubernetes.io/instance: conn"
  k -n $CONN apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: $n, labels: { $labels } }
spec:
  terminationGracePeriodSeconds: 0
  securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
  containers: [{ name: c, image: "$CONNECTOR_IMAGE", command: [node, -e, 'require("node:net").createServer().listen(8080)'], securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } } }]
EOF
done
k -n $CONN wait --for=condition=Ready pod/as-connector pod/plain --timeout=60s >/dev/null
podip() { k -n $CONN get pod "$1" -o jsonpath='{.status.podIP}'; }
check "a pod in the connector's namespace can be reached" wait_for 20 dials "$(podip plain)" 8080
check "but nothing with a connector's labels" not dials "$(podip as-connector)" 8080
k -n $CONN delete pod as-connector plain --wait=false >/dev/null

step "Client certificates turned on, the way docs/guides/devices.md says"
C -f -H "Authorization: Bearer $PLATFORM" https://access.stack.test/platform/v1/device-cas.pem > "$DIR/ca.crt"
grep -q "BEGIN CERTIFICATE" "$DIR/ca.crt" || die "no certificate authority exported"
k -n $NS create secret generic dnb-device-cas --from-file=ca.crt="$DIR/ca.crt" >/dev/null
refused="$(h upgrade dnb "$ROOT/infra/helm/dnb-platform" -n $NS --reuse-values --set deviceMtls.enabled=true --set networkPolicy.enabled=false 2>&1 || true)"
check "the chart refuses them without its network policy" grep -q "deviceMtls needs networkPolicy.enabled" <<<"$refused"
S3="http://s3.$DATA:8080"   # a throwaway S3 server inside the test cluster
AGE="$(docker run --rm "$BACKUP_IMAGE" keygen 2>/dev/null | grep -o 'age1[0-9a-z]*' | head -1)"
k -n $NS create secret generic dnb-backup --from-literal=PGHOST="postgres.$DATA" --from-literal=PGUSER=postgres --from-literal=PGPASSWORD="$PGPW" --from-literal=DNB_BACKUP_AGE_RECIPIENTS="$AGE" \
  --from-literal=DNB_BACKUP_S3_BUCKET=drill --from-literal=DNB_BACKUP_S3_ENDPOINT="$S3" --from-literal=AWS_ACCESS_KEY_ID=drillkey --from-literal=AWS_SECRET_ACCESS_KEY=drill-only-secret >/dev/null
SINCE="$(sql "SELECT now()")"
h upgrade dnb "$ROOT/infra/helm/dnb-platform" -n $NS --reuse-values --set deviceMtls.enabled=true --set deviceMtls.requireConnectorCertificates=true \
  --set backup.enabled=true --set backup.image.repository="${BACKUP_IMAGE%:*}" --set backup.image.tag="${BACKUP_IMAGE##*:}" >/dev/null
k -n $NS create job --from=cronjob/dnb-backup backup-now >/dev/null       # runs while the next steps do
k -n $NS rollout status deploy/dnb-api deploy/dnb-traffic --timeout=180s >/dev/null || die "the API did not come back with client certificates on"
beats() { [[ "$(sql "SELECT count(*) FROM connectors WHERE deleted_at IS NULL AND last_heartbeat_at > greatest('$SINCE'::timestamptz + interval '1 second', now() - interval '25 seconds')")" == "$1" ]]; }
SINCE="$(sql "SELECT now()")"
check "both connectors keep working, now that their certificate is required" wait_for 90 beats 2

step "A device: enrolls and checks in with its certificate"
LINK="$(agent enroll --url https://access.stack.test --begin | grep -Eo 'https://[^ ]+/portal/device\?enroll=[A-Za-z0-9_-]{43}' | head -1)"
[[ -n "$LINK" ]] || die "the agent printed no link"
person code
agent enroll --url https://access.stack.test --code "$(cat "$DIR/work/code")" --name "k8s drill" --no-browser-cert >/dev/null || die "the agent could not enroll"
check "it checks in" quietly agent checkin
seen() { [[ "$(sql "SELECT count(*) FROM devices WHERE cert_last_seen_at IS NOT NULL AND deleted_at IS NULL")" == 1 ]]; }
check "the API accepted the signature of its key, through the gateway" seen
S="$DIR/work/agent/state.json"
field() { node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))[process.argv[2]])' "$1" "$2"; }
FACTS='{"osType":"linux","osVersion":"1.0","diskEncrypted":true,"edrRunning":true,"firewallEnabled":true}'
reason() { C -X POST -H "Authorization: Bearer $(field "$S" token)" -H 'content-type: application/json' -d "$FACTS" "$@" https://access.stack.test/api/device-agent/checkin; }
check "its token without the signature is refused" grep -q DEVICE_CERTIFICATE_REQUIRED <<<"$(reason)"
check "also with the certificate forged into the gateway's own header" grep -q DEVICE_CERTIFICATE_REQUIRED <<<"$(reason -H "x-forwarded-client-cert: $(node -e 'console.log(`Hash=0;Cert="${encodeURIComponent(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).certPem)}"`)' "$S")")"

step "The device was off until its certificate ended"
k -n $DATA port-forward deploy/postgres 55439:5432 >/dev/null 2>&1 & PF=$!
wait_for 20 bash -c '(exec 3<>/dev/tcp/127.0.0.1/55439) 2>/dev/null' || die "no way to the database"
expire() { (cd "$ROOT" && DATABASE_URL="postgres://postgres:$PGPW@127.0.0.1:55439/dnb" DNB_ENCRYPTION_KEY="$ENC" node --import tsx scripts/k8s-drill/expire.ts "$@"); }
expire device "$S" "$DIR/old.pem"
node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).keyPem)' "$S" > "$DIR/old.key"
check "the ended certificate is refused, also with the right token" grep -q DEVICE_CERTIFICATE_ <<<"$(reason --cert "$DIR/old.pem" --key "$DIR/old.key")"
timeout 25 docker run --rm --name "dnb-k8s-agent-$$" --network "$PROFILE" --add-host "access.stack.test:$IP" --user "$(id -u)" -v "$DIR/work:/work" -e HOME=/work/home -e NODE_EXTRA_CA_CERTS=/work/root.crt \
  -e DNB_AGENT_STATE_DIR=/work/agent --entrypoint node "$CONNECTOR_IMAGE" /work/agent.mjs run --interval 30 > "$DIR/agent.log" 2>&1 & RUN=$!
agent_renewed() { node -e 'process.exit(Date.parse(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).certNotAfter) > Date.now() ? 0 : 1)' "$S"; }
explained "the running agent renews it by itself" "cat $DIR/agent.log" wait_for 20 agent_renewed
docker stop -t 2 "dnb-k8s-agent-$$" >/dev/null 2>&1 || true; wait "$RUN" 2>/dev/null || true
check "and checks in with the new one" quietly agent checkin

step "A connector was off until its certificate ended"
k -n $CONN exec conn-0 -c connector -- cat /var/lib/dnb-connector/connector.json > "$DIR/data/connector.json"
expire connector "$DIR/data/connector.json" "$DIR/oldc.pem"
k -n $CONN exec -i conn-0 -c connector -- sh -c 'cat > /var/lib/dnb-connector/connector.json' < "$DIR/data/connector.json"
replace conn-0
SINCE="$(sql "SELECT now()")"
check "it renews its certificate and serves again, with the certificate required" wait_for 90 beats 2
check "with a new certificate" [ "$(sql "SELECT count(*) FROM connectors WHERE deleted_at IS NULL AND cert_not_after > now() + interval '6 days'")" = 2 ]

step "A node is emptied for maintenance"
# The way `kubectl drain` does it: by asking to evict each pod. The node takes no new pods meanwhile, so nothing can replace the first one.
evict() { k create --raw "/api/v1/namespaces/$NS/pods/$1/eviction" -f - <<<"{\"apiVersion\":\"policy/v1\",\"kind\":\"Eviction\",\"metadata\":{\"name\":\"$1\",\"namespace\":\"$NS\"}}" 2>&1; }
ready_pods() { [[ "$(k -n $NS get deploy dnb-api -o jsonpath='{.status.readyReplicas}')" == "$1" ]]; }
wait_for 90 ready_pods 2 || die "the API does not have its two pods"
NODE="$(k get nodes -o jsonpath='{.items[0].metadata.name}')"
read -r FIRST SECOND <<<"$(k -n $NS get pod -l app.kubernetes.io/name=dnb-api,app.kubernetes.io/component=api --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name} {.items[1].metadata.name}')"
[[ -n "$SECOND" ]] || die "fewer than two API pods"
CORDONED=1; k cordon "$NODE" >/dev/null
check "the first API pod may go" quietly evict "$FIRST"
wait_for 60 ready_pods 1 || die "the first pod did not go"
check "the last one may not: the disruption budget keeps it" grep -q "disruption budget" <<<"$(evict "$SECOND")"
check "and the console still answers" reaches /login 200
k uncordon "$NODE" >/dev/null; CORDONED=""
check "afterwards there are two again" wait_for 120 ready_pods 2

step "The backup job"
done_ok() { [[ "$(k -n $NS get job backup-now -o jsonpath='{.status.succeeded}')" == 1 ]]; }
explained "it finishes" "k -n $NS logs job/backup-now --tail 20" wait_for 90 done_ok
check "the encrypted backup is in the bucket" k -n $DATA exec deploy/s3 -- sh -c 'ls /tmp/s3/drill/dnb/ | grep -q "\.age$"'
check "and recorded for the console" [ "$(sql "SELECT count(*) FROM backup_runs WHERE ok")" = 1 ]

[[ $failures == 0 ]] || die "$failures check(s)"
echo; echo "==> Kubernetes drill PASSED"
