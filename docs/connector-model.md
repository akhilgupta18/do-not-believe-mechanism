# Connector protocol

What travels between a connector and the control plane. For engineers. To install one, see [Connectors](guides/connectors.md).

A connector makes outgoing connections only. It has a credential of its own (256 random bits; the server stores the hash, the connector keeps it in `connector.json`, readable only by itself), and a list of allowed targets that it receives with every heartbeat.

## Protocol (v1)

| Call | Purpose |
|---|---|
| `POST /connector/v1/register` `{token, name, hostname, version}` → `{connectorId, secret, heartbeatIntervalSeconds}` | One-time enrollment |
| `POST /connector/v1/heartbeat` `{version, hostname, metrics, degraded?}` → `{apps:[…]}` | Every 10 s. Status becomes `healthy` (or `degraded`). |
| `WS /connector/v1/stream` | The main channel: web and TCP traffic as multiplexed streams (see below) |
| `GET /connector/v1/poll?wait=25` → `{jobs:[…]}` | Long-poll for work (connectivity tests, and web requests when the stream channel is unavailable); one outstanding poll per connector |
| `POST /connector/v1/respond/:jobId` `{ok, status, headers, setCookies[], bodyB64, latencyMs, error}` | Return the result (≤ 15 MB request; 10 MiB payload); only the connector that received the job may answer |

Job kinds:
- `http` (fallback path): forward an HTTP request to `http(s)://host:port/path` with the broker-supplied headers. This includes the signed `X-DNB-*` identity headers.
- `probe`: TCP connect test used by "Test connectivity" in the app wizard and app detail page.

Health: the control plane marks a connector `offline` after 45 s without a heartbeat (`CONNECTOR_OFFLINE_SECONDS`), writes a `connector.heartbeat_failed` audit event, and updates `dnb_connectors{status}`. Apps whose group has no healthy connector return `CONNECTOR_UNAVAILABLE`.

## Native TCP streams (SSH, databases, Kubernetes, generic TCP)

Web apps use the same streams: the broker speaks HTTP (and TLS) to the app itself and the connector only relays bytes, so there is no size limit. Every connector keeps **one persistent, outbound WebSocket**, `GET /connector/v1/stream` (bearer credential). It reconnects with exponential backoff. Many TCP streams are multiplexed over it:

| Frame | Direction | Meaning |
|---|---|---|
| text `{"t":"open","sid":N,"appId","host","port","win"}` | broker → connector | Open a TCP connection. The connector checks it against its allowlist (re-fetched once if the app is new) and answers `opened` or `error`. |
| text `{"t":"opened"\|"error","sid":N,"win"?,"msg"?}` | connector → broker | Result of the open |
| binary `[u32 sid][bytes]` | both | Stream data |
| text `{"t":"ack","sid":N,"n":bytes}` | both | The receiver has consumed this much; the sender may send as much again |
| text `{"t":"close","sid":N}` | both | Half-close / teardown |

Flow control: each stream has its own 512 KiB window (negotiated with `win`), so a slow app or client stalls only its own stream. Peers without windows fall back to pausing when the shared WebSocket has more than 4 MiB buffered. The broker and the connector ping each other every 20 s and drop a channel after three unanswered pings.

**End to end:**
1. The user opens a non-web app in the portal. The policy decision creates an access session and returns a **single-use connect code** that expires in 5 minutes, plus the exact command.
2. `dnb connect <alias> --code … --local-port …` exchanges the code (`POST /api/tunnel/exchange`) for a tunnel credential bound to that access session, then listens on **127.0.0.1 only**.
3. Each local connection opens `WS /api/tunnel/connect` (bearer). The broker re-evaluates policy, picks the least-loaded connected connector in the app's group, opens a stream and relays bytes.
4. The decision is re-checked every `DNB_REVERIFY_SECONDS` while the connection is open. Policy changes, risk, a terminated session or sign-out close it, with a `tunnel.closed` audit event that records bytes in both directions.

## Local simulator
`npm run dev:connector` (`apps/connector/src/cli.ts --demo`) reads the seeded enrollment token from `.data/demo-enrollment.token`, registers as `hq-connector-sim` and starts four demo private web apps bound to `127.0.0.1` (Wiki, GitLab, Grafana and Payroll) plus a TCP echo service. These apps render the identity context they receive, so you can watch identity flow end to end.
