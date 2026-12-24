# Performance

How fast DNB is on a small machine, and how to measure it yourself.

## How it was measured

Measured 2026-12-06 with `npm run loadtest` against real PostgreSQL 18.7: two full runs, 15 s per scenario.

**Setup.** 2 vCPU / 16 GB VM. The control plane (one Node process), a real connector plus private upstreams (a second process), the load generator (a third) and PostgreSQL all share the same 2 vCPUs. Absolute numbers are therefore pessimistic. Use them to compare versions and designs, not as capacity figures.

- 50 portal sessions; each opened the app through the full launch flow over real HTTP.
- Policy re-verification every 30 s (the production default).
- Rate limit raised so it doesn't distort the measurements.

## Results

The table shows run 1, with run 2 in brackets. Every scenario of both runs had 0 errors.

| Scenario | Concurrency | Result |
|---|---:|---|
| Portal: list apps (policy check per app) | 20 | 787 req/s, p50 24 ms (733, 24 ms) |
| Proxy GET 1 KB | 50 | 1,683 req/s, p50 27 ms (1,641, 28 ms) |
| Proxy GET 1 KB | 200 | 1,645 req/s, p50 125 ms (1,704, 120 ms) |
| Proxy GET 1 MB | 10 | 91 MB/s, p50 112 ms (96, 105 ms) |
| Proxy GET 8 MB | 4 | 99 MB/s, p50 324 ms (98, 315 ms) |
| Proxy POST 2 MB upload | 4 | 189 MB/s, p50 39 ms (192, 38 ms) |
| Proxy GET 32 MB | 1 | 98 MB/s (101) |
| Native TCP stream, 256 MB echo | 1 | 101 MB/s (105) |
| Peak API memory (RSS) | – | ~440 MB |

## What limits it

- **Web traffic is streamed.** Downloads have no size limit (but end with the app session, `ACCESS_SESSION_MINUTES`), uploads 1 GiB (`DNB_MAX_UPLOAD_MB`) (the tests check a 32 MB download byte for byte and a 24 MB streamed upload), and memory per transfer stays bounded by flow control. Large transfers run at about the speed of the TCP stream path, limited here by the shared 2 vCPUs (~100 MB/s).
- **Authorization inputs are cached per access session** (session, roles, device, user facts), with `LISTEN/NOTIFY` invalidation, so a revoked session still stops at once. The cache is capped at 200k entries and expired entries are swept every minute.
- **Row-level security** enforces the separation of organizations in the database. Its cost is more than recovered by the cache.
- **The API is CPU-bound** (~95–107 %) on small requests. More cores or more replicas raise throughput; the data path is not the bottleneck.

## Backup and restore drill

`npm run dr-drill` backs up a database, restores it into a fresh one and checks it: row counts, the audit chains of 2 organizations, an MFA sign-in, and that secrets decrypt with the key-encryption key and stay unreadable without it. On 2026-12-06 all checks passed: backup 0.42 s (212 KiB), restore 0.83 s, including starting a postgres:18 container per command. It writes the raw numbers to `docs/perf/dr-drill-latest.json`.

## Run it yourself

```
DNB_LOADTEST_PG_URL=postgres://user@host:port/postgres npm run loadtest      # full; writes docs/perf/loadtest-latest.json
npm run loadtest -- --quick                                                  # 4 s per scenario, PGlite, no files
```
