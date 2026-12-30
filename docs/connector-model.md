# Connector protocol

What travels between a connector and the control plane. For engineers. To install one, see [Connectors](guides/connectors.md).

A connector makes outgoing connections only. It receives a list of allowed targets with every heartbeat.

## Credentials

A connector has two credentials, kept in `connector.json` and readable only by the connector:

- **A secret:** 256 random bits; the server stores only its hash.
- **A client certificate:** the connector creates its own key pair (ECDSA P-256) and sends a certificate request at registration. The private key never leaves the connector. The certificate comes from the organization's certificate authority (the same one as device certificates, so the ingress trusts one bundle), lasts **7 days**, and names the connector (`urn:dnb:connector:<id>`).

When a third of the certificate's life is left (after about 5 days), the connector renews it with a **new key**, and the secret is replaced at the same time. The previous secret and certificate keep working for up to a day, and for 5 more minutes once the connector first uses the new ones (requests already on their way still get through). If the response was lost or the new pair could not be saved, the connector keeps using the old pair; the heartbeat reply then says `renewCredential: true` and the connector renews at once (at most once a minute), so it is never locked out. The connector saves a new pair before it uses it. A secret and a certificate are accepted only as the pair they were issued as. Once the new pair has been used, the old one can no longer renew, and its stream channel ends with it. **A stolen copy of `connector.json`:** if the real connector renews first, the copy stops working within minutes. If the copy renews first, it takes the connector's place and the real one stops (exit code 3). Either way DNB records `connector.old_credential_used` and alerts you, because two hosts used the same credential: revoke the connector and enroll it again. If the real connector is switched off for good, revoke it, too. A credential whose certificate ended more than 30 days ago is refused.

Behind an ingress that checks client certificates ([`DNB_CLIENT_CERT_HEADER`](configuration.md#traffic-and-proxies), `deviceMtls.enabled` in the Helm chart), a certificate that a connector presents is checked, and a wrong one is refused. To make the certificate **required**, so that a stolen secret alone is useless, also set [`DNB_CONNECTOR_CERT_REQUIRED=true`](configuration.md#traffic-and-proxies) (Helm `deviceMtls.requireConnectorCertificates`). Do that only if every connector reaches the API through that ingress: a connector that uses an in-cluster or private-network URL can't present its certificate and would be refused. Without such an ingress, certificates are not checked, but the secret still rotates.

A refused certificate is not a revocation: the connector logs it and keeps retrying (HTTP 401 with reason `CONNECTOR_CERTIFICATE_REJECTED` or `CONNECTOR_CERTIFICATE_REQUIRED`, stream close code 4495; at most one `connector.certificate_rejected` audit event per connector per minute). Only reason `CONNECTOR_CREDENTIAL_REVOKED` (stream close code 4401) stops it. Any other failure while checking a stream (the database is unavailable, for example) closes it with 4503, and the connector reconnects. A connector that was off when its certificate ended renews it by itself when it comes back: an ingress refuses an expired certificate, so the connector sends it with the renewal instead, with a signature by its key. After more than 30 days it can't be renewed: enroll the connector again. Revoking a connector in the console cancels its current and previous credentials.

## Protocol (v1)

| Call | Purpose |
|---|---|
| `POST /connector/v1/register` `{token, name, hostname, version, csr}` → `{connectorId, secret, heartbeatIntervalSeconds, certificate, caCertificate, notAfter}` | One-time enrollment |
| `POST /connector/v1/certificate` `{csr}` → `{certificate, caCertificate, notAfter, secret}` | Get the first certificate or renew it; also replaces the secret |
| `POST /connector/v1/heartbeat` `{version, hostname, metrics, degraded?}` → `{apps:[…]}` | Every 10 s. Status becomes `healthy` (or `degraded`). |
| `WS /connector/v1/stream` | The main channel: web and TCP traffic as multiplexed streams (see below) |
| `GET /connector/v1/poll?wait=25` → `{jobs:[…]}` | Long-poll for work (connectivity tests, and web requests when the stream channel is unavailable); one outstanding poll per connector |
| `POST /connector/v1/respond/:jobId` `{ok, status, headers, setCookies[], bodyB64, latencyMs, error}` | Return the result (≤ 15 MB request; 10 MiB payload); only the connector that received the job may answer |

Job kinds:
- `http` (fallback path, only for apps with plain `http`): forward an HTTP request to `http://host:port/path` with the broker-supplied headers. An `https` app isn't opened this way, because the connector could read along: it waits until a stream channel is there. This includes the signed `X-DNB-*` identity headers.
- `probe`: TCP connect test used by "Test connectivity" in the app wizard and app detail page.

Health: the control plane marks a connector `offline` after 45 s without a heartbeat (`CONNECTOR_OFFLINE_SECONDS`), writes a `connector.heartbeat_failed` audit event, and updates `dnb_connectors{status}`. Apps whose group has no healthy connector return `CONNECTOR_UNAVAILABLE`.

## Native TCP streams (SSH, databases, Kubernetes, generic TCP)

Web apps use the same streams: the broker speaks HTTP (and TLS) to the app itself and the connector only relays bytes, so the connector sets no size limit (uploads: [`DNB_MAX_UPLOAD_MB`](configuration.md#traffic-and-proxies)). Every connector keeps **one persistent, outbound WebSocket**, `GET /connector/v1/stream` (bearer credential). It reconnects with exponential backoff. Many TCP streams are multiplexed over it:

| Frame | Direction | Meaning |
|---|---|---|
| text `{"t":"open","sid":N,"appId","host","port","win"}` | broker → connector | Open a TCP connection. The connector checks it against its allowlist (re-fetched once if the app is new) and answers `opened` or `error`. |
| text `{"t":"opened"\|"error","sid":N,"win"?,"msg"?}` | connector → broker | Result of the open |
| binary `[u32 sid][bytes]` | both | Stream data |
| text `{"t":"ack","sid":N,"n":bytes}` | both | The receiver has consumed this much; the sender may send as much again |
| text `{"t":"auth","secret"}` | connector → broker | After a renewal: the new secret, so that this channel need not end with the old one |
| text `{"t":"close","sid":N,"lost"?}` | both | The stream ends, in both directions. `lost: true`: what was sent so far is not all of it (an upload that broke off, an app that reset its connection). The other side must not make it look like a normal end |

Flow control: each stream has its own 512 KiB window (each side announces its `win`; a stream without one is refused), so a slow app or client stalls only its own stream. Writers also wait while the shared WebSocket has more than 4 MiB buffered. The broker and the connector ping each other every 20 s and drop a channel after three unanswered pings.

**End to end:**
1. `dnb connect <alias> --local-port …` makes a secret (kept in memory) and prints a portal link with its SHA-256 hash (`GET /api/tunnel/start`), as in PKCE (RFC 7636).
2. The user opens the link, signed in. The policy decision creates an access session and shows a **single-use code** that expires in 5 minutes, bound to that hash.
3. They type the code into `dnb`, which exchanges it **together with the secret** (`POST /api/tunnel/exchange`) for a tunnel credential bound to that access session, then listens on **127.0.0.1 only**. A code without the secret is refused.
4. Each local connection opens `WS /api/tunnel/connect` (bearer). The broker re-evaluates policy, picks the least-loaded connected connector in the app's group, opens a stream and relays bytes.
5. The decision is re-checked every `DNB_REVERIFY_SECONDS` while the connection is open. Policy changes, risk, a terminated session or sign-out close it, with a `tunnel.closed` audit event that records bytes in both directions.

## If a connector is taken over

Assume that someone controls the computer a connector runs on. What that gives them:

| They can | They can't |
|---|---|
| read and change the traffic of apps in **its own group** that speak plain `http`, or a database without TLS | read apps that use `https`: DNB speaks TLS with the app itself, through the connector |
| answer for those apps, for example with a false page | reach apps, people or connections of other groups, or other organizations |
| reach whatever that computer can reach in your network, as any program there could | use the console, change rules, or sign in as anybody |
| stop those apps, or make them slow | use up DNB's memory or database for everybody |

**So:** use `https` between DNB and your apps wherever the app can. Give apps that matter a connector group of their own. Let a firewall allow a connector to reach only the apps it serves.

**When it happens:** **Connectors → the connector → Revoke**. It is out at once, its channel closes, and its old enrollment token is of no use. Then set up a new one on a clean computer. The attacks are tried in `tests/security/hostile-connector.test.ts`.

## Local simulator
`npm run dev:connector` (`apps/connector/src/cli.ts --demo`) reads the seeded enrollment token from `.data/demo-enrollment.token`, registers as `hq-connector-sim` and starts four demo private web apps bound to `127.0.0.1` (Wiki, GitLab, Grafana and Payroll) plus a TCP echo service. These apps render the identity context they receive, so you can watch identity flow end to end.
