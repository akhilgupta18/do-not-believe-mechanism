# Performance

How fast DNB is on a small machine, and how to measure it yourself.

## How it was measured

Measured with version 0.1.0 and `npm run loadtest` against real PostgreSQL 18.7 in a container: two full runs, 15 s per scenario (5 s for the 32 MB download; the TCP stream sends 256 MB once).

**Setup.** 2 vCPU / 16 GB VM. The control plane (one Node process), a real connector plus private upstreams (a second process), the load generator (a third) and PostgreSQL all share the same 2 vCPUs. Absolute numbers are therefore pessimistic. Use them to compare versions and designs, not as capacity figures.

- 50 portal sessions; each opened the app through the full launch flow over real HTTP.
- Policy re-verification every 30 s (the production default).
- The limits for requests were raised and the bandwidth limit for one person switched off (`DNB_PERSON_MBIT=0`), so that they don't distort the measurements.

## Results

The table shows run 1, with run 2 in brackets. Every scenario of both runs had 0 errors.

| Scenario | Concurrency | Result |
|---|---:|---|
| Portal: list apps (policy check per app) | 20 | 604 req/s, p50 32 ms (605, 32 ms) |
| Proxy GET 1 KB | 50 | 1,705 req/s, p50 26 ms (1,677, 25 ms) |
| Proxy GET 1 KB | 200 | 1,729 req/s, p50 118 ms (1,761, 118 ms) |
| Proxy GET 1 MB | 10 | 160 MB/s, p50 58 ms (169, 55 ms) |
| Proxy GET 8 MB | 4 | 196 MB/s, p50 165 ms (199, 160 ms) |
| Proxy POST 2 MB upload | 4 | 203 MB/s, p50 34 ms (206, 33 ms) |
| Proxy GET 32 MB | 1 | 177 MB/s (176) |
| Native TCP stream, 256 MB echo (both directions added) | 1 | 209 MB/s (186) |
| Peak API memory (RSS) | – | ~545 MB |

## How many people

Measured with `npm run soak`: people who each open 1 to 4 pages about every 30 seconds, some with files, plus 20 open tunnels. Two copies of each part of DNB, two connectors, PostgreSQL and the simulated people all shared the same 2 processors, for 2 minutes each. The table shows the second minute of several runs (three each, with 1,000 people five):

| People at the same time | Requests a second | Half within | 95 % within | Failed, in both minutes |
|---:|---:|---:|---:|---|
| 500 | 39 to 41 | 16 to 18 ms | 76 to 81 ms | 0 |
| 1,000 | 78 to 83 | 23 to 25 ms | 87 to 96 ms | 0 in four runs, 1 request or tunnel in the fifth |
| 2,000 | 161 to 164 | 65 to 93 ms | 7 to 10 s | 0 |

In the first minute, when everybody opens their apps at once, it is slower: with 1,000 people 95 % came within 180 to 260 ms, with 2,000 within 3 to 10 seconds.

So 1,000 people who work at the same time are fine on 2 processors; 2,000 need more.

## When servers fail

The same tool kills one thing after another while 800 people work: a part of DNB, both sign-in parts at once, a connector, the database; and it lets the database hang. In 8 minutes and 30,643 requests:

- 158 requests or tunnels (0.5 %) failed, all of them close to a fault. Tunnels through a killed part or connector end and have to be opened again.
- With both sign-in parts gone, signing in worked again 6 seconds later; after every other fault, requests stopped failing within about a second. While the database hung, requests waited and then went on.
- Nobody got an answer meant for somebody else, people who were disabled got nothing more, and the audit log was whole at the end.

## What limits it

- **Web traffic is streamed.** Downloads have no size limit (but end with the app session, `ACCESS_SESSION_MINUTES`), uploads 1 GiB (`DNB_MAX_UPLOAD_MB`) (the tests check a 32 MB download byte for byte and a 24 MB streamed upload), and memory per transfer stays bounded by flow control. Large transfers ran at about 160 to 210 MB/s, limited here by the shared 2 vCPUs.
- **One person** gets at most 500 Mbit/s (about 62 MB/s) from each copy of DNB, both directions together, unless you change `DNB_PERSON_MBIT`.
- **Authorization inputs are cached per access session** (session, roles, device, user facts), with `LISTEN/NOTIFY` invalidation, so a revoked session still stops at once. The cache is capped at 200k entries and expired entries are swept every minute.
- **Row-level security** enforces the separation of organizations in the database. Its cost is more than recovered by the cache.
- **The API is CPU-bound** (~95–107 %) on small requests. More cores or more replicas raise throughput; the data path is not the bottleneck.

## Backup and restore drill

`npm run dr-drill` backs up a database, restores it into a fresh one and checks it: row counts, the audit chains of 2 organizations, an MFA sign-in, and that secrets decrypt with the key-encryption key and stay unreadable without it. All checks passed: backup 0.7 s (321 KiB), restore 1.3 s, including starting a postgres:18 container per command. It writes the raw numbers to `docs/perf/dr-drill-latest.json`.

## Run it yourself

```
DNB_LOADTEST_PG_URL=postgres://user@host:port/postgres npm run loadtest      # full; writes docs/perf/loadtest-latest.json
npm run loadtest -- --quick                                                  # 4 s per scenario, PGlite, no files
DNB_DR_PG_URL=postgres://user@host:port/postgres PG_BIN=/usr/lib/postgresql/18/bin npm run dr-drill   # PG_BIN: where pg_dump and pg_restore are, if not in the PATH

# People and faults. The database server is restarted on purpose: use one of its own, never one with real data.
SOAK_PG=postgres://user:password@host:port/postgres SOAK_PG_CONTAINER=its-docker-name \
  npm run soak -- --people 800 --tunnels 40 --minutes 8 --fault-every 55 --pause 30
```
