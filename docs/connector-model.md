# Connector model

## Why connectors
Private applications must never be exposed to the internet. A connector is a small agent that you run **inside** the private network, next to the apps. It makes **outbound-only** HTTPS connections to the control plane, so no inbound firewall rules, VPN concentrators or public IPs are needed.

## Concepts

| Concept | Description |
|---|---|
| Connector group | A set of interchangeable connectors serving one network location (e.g. "HQ Datacenter", "AWS eu-west-1"). Apps are assigned to a group, not to an individual connector. Run 2 or more connectors per group for high availability. |
| Enrollment token | 1-hour token generated in the console for a chosen number of replicas (registrations). Each registration consumes one use and exchanges it for that connector's own long-lived credential. Only a hash is stored. |
| Connector credential | 256-bit bearer secret (server stores SHA-256). Saved by the connector at `<state-dir>/connector.json` with mode 0600. Revoking the connector invalidates it immediately. |
| Allowlist | On every heartbeat, the control plane returns the `{appId, host, port, protocol}` list for the connector's group. The connector refuses any job outside this list. |

## Protocol (v1)

| Call | Purpose |
|---|---|
| `POST /connector/v1/register` `{token, name, hostname, version}` → `{connectorId, secret, heartbeatIntervalSeconds}` | One-time enrollment |
| `POST /connector/v1/heartbeat` `{version, hostname, metrics, degraded?}` → `{apps:[…]}` | Every 10 s. Status becomes `healthy` (or `degraded`). |
| `GET /connector/v1/poll?wait=25` → `{jobs:[…]}` | Long-poll for work; one outstanding poll per connector |
| `POST /connector/v1/respond/:jobId` `{ok, status, headers, setCookies[], bodyB64, latencyMs, error}` | Return the result (≤ 15 MB request; 10 MiB payload); only the connector that received the job may answer |

Job kinds:
- `http`: forward an HTTP request to `http(s)://host:port/path` with the broker-supplied headers. This includes the signed `X-DNB-*` identity headers.
- `probe`: TCP connect test used by "Test connectivity" in the app wizard and app detail page.

Health: the control plane marks a connector `offline` after 45 s without a heartbeat (`CONNECTOR_OFFLINE_SECONDS`), writes a `connector.heartbeat_failed` audit event, and updates `dnb_connectors{status}`. Apps whose group has no healthy connector return `CONNECTOR_UNAVAILABLE`.

## Native TCP streams (SSH, databases, Kubernetes, generic TCP)

Besides the request/response channel used by web apps, every connector keeps **one persistent, outbound WebSocket**, `GET /connector/v1/stream` (bearer credential). It reconnects with exponential backoff. Many TCP streams are multiplexed over it:

| Frame | Direction | Meaning |
|---|---|---|
| text `{"t":"open","sid":N,"appId","host","port"}` | broker → connector | Open a TCP connection. The connector checks it against its allowlist (re-fetched once if the app is new) and answers `opened` or `error`. |
| text `{"t":"opened"\|"error","sid":N,"msg"?}` | connector → broker | Result of the open |
| binary `[u32 sid][bytes]` | both | Stream data |
| text `{"t":"close","sid":N}` | both | Half-close / teardown |

Backpressure: each side pauses its TCP socket when the WebSocket has more than 4 MiB buffered.

**End to end:**
1. The user opens a non-web app in the portal. The policy decision creates an access session and returns a **single-use connect code** that expires in 5 minutes, plus the exact command.
2. `dnb connect <alias> --code … --local-port …` exchanges the code (`POST /api/tunnel/exchange`) for a tunnel credential bound to that access session, then listens on **127.0.0.1 only**.
3. Each local connection opens `WS /api/tunnel/connect` (bearer). The broker re-evaluates policy, picks the least-loaded connected connector in the app's group, opens a stream and relays bytes.
4. The decision is re-checked every `DNB_REVERIFY_SECONDS` while the connection is open. Policy changes, risk, a terminated session or sign-out close it, with a `tunnel.closed` audit event that records bytes in both directions.

## Deploying

The console (Connectors → Deploy connector) generates the token and shows copy-paste commands:

```bash
# Docker
docker run -d --name dnb-connector --restart unless-stopped \
  -e DNB_CONTROL_PLANE_URL=https://access.example.com \
  -e DNB_ENROLLMENT_TOKEN=<token> \
  -v dnb-connector:/var/lib/dnb-connector ghcr.io/akhilgupta18/dnb-connector:0.1.0

# Helm (StatefulSet; each replica keeps its credential on a small persistent volume)
helm upgrade --install dnb-connector ./infra/helm/dnb-connector \
  --namespace dnb-connector --create-namespace \
  --set controlPlaneUrl=https://access.example.com --set enrollmentToken=<token> --set replicas=2

# Local development (also starts demo private apps on 127.0.0.1:9101-9104)
npm run dev:connector
```

Network requirements:
- outbound TCP 443 to the control plane
- reachability to each app's host:port
- DNS for internal hostnames
- **no inbound rules**

The connector refuses plain `http://` control planes except on localhost.

## Local simulator
`npm run dev:connector` (`apps/connector/src/cli.ts --demo`) reads the seeded enrollment token from `.data/demo-enrollment.token`, registers as `hq-connector-sim` and starts four demo private web apps bound to `127.0.0.1`: Wiki, GitLab, Grafana and Payroll. These apps render the identity context they receive, so you can watch identity flow end to end.

## Roadmap to production tunnelling

| Today | Next |
|---|---|
| Request/response over HTTPS long-poll, base64 bodies (≤10 MiB) | Persistent HTTP/2 or WebSocket stream per connector, multiplexed byte streams, flow control |
| Bearer connector secret | mTLS with connector certificates from a platform CA (short-lived, auto-rotated) |
| ✅ Native TCP through the multiplexed stream channel and the `dnb` client | Package `dnb` as signed single-file binaries (macOS, Windows, Linux) and add an SSH `ProxyCommand` mode |
| In-memory job queue (single control-plane replica) | Redis Streams queue; any replica can dispatch to any connector |

The broker only depends on `TunnelHub.dispatch(groupId, job)`, so the transport can change without touching policy or broker code.
