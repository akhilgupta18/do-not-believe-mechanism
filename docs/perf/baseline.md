# Performance baseline (step 1 of the enterprise plan)

Measured 2026-11-24 with `npm run loadtest` against real PostgreSQL 18. Raw numbers: [`loadtest-latest.json`](loadtest-latest.json).

**Setup.** 2 vCPU / 16 GB VM. The control plane (one Node process), a real connector plus private upstreams (a second process), the load generator (a third) and PostgreSQL all share the same 2 vCPUs. Absolute numbers are therefore pessimistic. Use them to compare designs, not as capacity figures.

- 50 portal sessions; each opened the app through the full bound launch flow over real HTTP.
- Policy re-verification every 30 s (production default).
- Rate limit raised so it doesn't distort the measurements.

## Results

| Scenario | Concurrency | Throughput | p50 | p95 | p99 | Errors | Peak RSS (API / connector) |
|---|---:|---:|---:|---:|---:|---:|---|
| Portal: list apps (policy check per app) | 20 | 94 req/s | 205 ms | 260 ms | 339 ms | 0 | 163 / – MB |
| Proxy GET 1 KB | 50 | 333 req/s | 133 ms | 249 ms | 303 ms | 0 | 207 / 243 MB |
| Proxy GET 1 KB | 200 | 433 req/s | 457 ms | 522 ms | 560 ms | 0 | 283 / 251 MB |
| Proxy GET 1 MB | 10 | 60 MB/s | 172 ms | 217 ms | 240 ms | 0 | 448 / 378 MB |
| Proxy GET 8 MB | 4 | 70 MB/s | 449 ms | 628 ms | 709 ms | 0 | 498 / 513 MB |
| Proxy POST 2 MB upload | 4 | 64 MB/s | 125 ms | 169 ms | 189 ms | 0 | 451 / 467 MB |
| Proxy GET 32 MB | 1 | **0** | – | – | – | **100 % (502)** | 392 / 444 MB |
| Native TCP stream (WebSocket channel), 256 MB echo | 1 | 104 MB/s (both directions) | – | – | – | 0 | 382 / 323 MB |

## Findings

1. **Web responses over 10 MiB fail outright (502).** Every web request and response is base64-encoded into JSON and buffered in full, so downloads, video, large exports and big API payloads break.
2. **Memory grows with payload size and concurrency.** Four concurrent 8 MB downloads push both processes to about 500 MB, because each body exists several times in memory (raw, base64, JSON string, parsed). This is the main obstacle to thousands of concurrent users per replica.
3. **Small-request latency is mostly queueing in the long-poll relay.** Every proxied request costs two extra HTTP round trips between API and connector (poll result, respond POST) plus JSON/base64 encoding. At c=200, p50 latency is 457 ms for a 1 KB page.
4. **The existing WebSocket stream channel is already the fastest path.** It does 104 MB/s with flat memory and no size limit. Step 2 (carry web traffic over it as streams) is supported by the data.
5. **The portal app list is CPU- and DB-heavy.** It runs a full policy evaluation per app per call; at 94 req/s, p50 is 205 ms. It needs caching of decision inputs (user facts, policies, connector health) per request. Planned under step 7.
6. **The rate limit is per IP: 600 requests/min globally.** An enterprise office behind one NAT IP would be throttled. Key authenticated traffic by session or user instead, with a per-IP limit only for unauthenticated endpoints. Now configurable via `DNB_RATE_LIMIT_PER_MINUTE`; the redesign is planned under step 7.

## Targets for step 2 (streaming web data path)

- No response or upload size limit; constant memory per request (streaming, backpressure).
- Large-transfer throughput at least that of the TCP stream path (about 100 MB/s on this VM).
- Proxy GET 1 KB at c=200: p50 under 150 ms on this VM, with no extra HTTP round trip per request.
- Long-poll path kept as a fallback for connectors that can't hold a WebSocket.

Re-run with:

```
DNB_LOADTEST_PG_URL=postgres://user@host:port/postgres npm run loadtest      # full, writes this folder's JSON
npm run loadtest -- --quick                                                  # 4 s per scenario, PGlite, no files
```

## After step 2: streaming web data path (same VM, same scenarios)

| Scenario | Before | After |
|---|---|---|
| Proxy GET 1 KB, c=50 | 333 req/s, p50 133 ms | **398 req/s, p50 103 ms** |
| Proxy GET 1 KB, c=200 | 433 req/s, p50 457 ms | **608 req/s, p50 325 ms** |
| Proxy GET 1 MB, c=10 | 60 MB/s, p50 172 ms | **82 MB/s, p50 121 ms** |
| Proxy GET 8 MB, c=4 | 70 MB/s, p50 449 ms | **93 MB/s, p50 339 ms** |
| Proxy POST 2 MB upload, c=4 | 64 MB/s, p50 125 ms | **162 MB/s, p50 45 ms** |
| Proxy GET 32 MB | **fails (502), 100 % errors** | **98 MB/s, 0 errors** |
| Connector peak RSS (large transfers) | ~500 MB | **~210 MB, flat** |
| Connector CPU (1 KB requests) | ~45 % | **~13 %** |

Targets:
- ✅ No size limit. The test suite checks a 32 MB download byte-for-byte and a 24 MB streamed upload.
- ✅ Large-transfer throughput is on par with the TCP stream path (93–98 MB/s against 88–104 MB/s).
- ✅ Bounded per-stream memory: flow control v2, and the connector stays flat.
- ✅ Long-poll kept as a fallback.
- ❌ Missed: 1 KB at c=200 should have p50 under 150 ms; it is 325 ms.

The data path is no longer the bottleneck: the connector is at ~13 % CPU. The remaining cost is the broker's per-request authorization work (about 7 database calls per proxied request: session, roles, device, user facts, activity) on a saturated 2-vCPU box. API RSS (~350 MB) is mostly the high-water mark of earlier scenarios.

**Moved to step 7:** cache the authorization inputs per access session, with explicit revocation latency (e.g. Postgres `LISTEN/NOTIFY` invalidation, so a revoked session still stops immediately). Then measure on separate machines for the API, connector and load generator.

## Step 3: cost of PostgreSQL row-level security (same VM)

| Scenario | Step 2 | With RLS | Change |
|---|---|---|---|
| Portal: list apps, c=20 | 96 req/s | 79 req/s | −17 % |
| Proxy GET 1 KB, c=50 | 398 req/s | 292 req/s | −27 % |
| Proxy GET 1 KB, c=200 | 608 req/s | 495 req/s | −19 % |
| Large transfers (1–32 MB), uploads, TCP | 82–98 MB/s | 74–98 MB/s | within noise |

**Cause.** A pooled connection keeps its scope and is switched only when it changes. Every request still switches at least twice: the session lookup runs in system mode, the handler in tenant mode. That costs about two extra round trips per request, plus explicit connection checkout per query.

**Planned (step 7), together with caching of the authorization inputs:**
- Resolve sessions through a per-statement `SECURITY DEFINER` lookup, so the connection stays in tenant mode.
- Cache session, roles and user facts per access session, with `LISTEN/NOTIFY` invalidation.

Security takes precedence here: the isolation is now enforced by the database, not only by application code.

## Step 7: authorization cache (same VM)

| Scenario | Step 3 (RLS) | Step 7 | Change |
|---|---|---|---|
| Portal: list apps, c=20 | 79 req/s, p50 247 ms | **391 req/s, p50 48 ms** | ~5× |
| Proxy GET 1 KB, c=50 | 292 req/s, p50 189 ms | **1,390 req/s, p50 30 ms** | ~4.8× |
| Proxy GET 1 KB, c=200 | 495 req/s, p50 402 ms | **1,424 req/s, p50 128 ms** | ~2.9× |
| Large transfers, uploads, TCP | 74–105 MB/s | 93–107 MB/s | ≈ |

- ✅ **Step-2 latency target met:** 1 KB at c=200 has p50 128 ms, under the 150 ms goal. It also beats the pre-RLS figure (608 req/s, 325 ms), so the row-level security overhead is more than recovered.
- The API process is now CPU-bound (~95 %) instead of waiting on the database. Scaling out is now a matter of adding replicas.
- Peak API RSS rose to ~700 MB under sustained ~1,400 req/s (garbage-collection high-water mark). Expired cache entries are swept every minute, and the cache is capped at 200k entries.

## Re-run 2026-12-06 (v0.1.0, 603494c; same VM, same scenarios)

Two full runs against PostgreSQL 18.7, 15 s per scenario. The table shows run 1 (written to [`loadtest-latest.json`](loadtest-latest.json)), with run 2 in brackets.

| Scenario | Step 7 (2026-11-24) | 2026-12-06 | Change |
|---|---|---|---|
| Portal: list apps, c=20 | 391 req/s, p50 48 ms | **787 req/s, p50 24 ms** (733, 24 ms) | ~1.9× |
| Proxy GET 1 KB, c=50 | 1,390 req/s, p50 30 ms | **1,683 req/s, p50 27 ms** (1,641, 28 ms) | +18–21 % |
| Proxy GET 1 KB, c=200 | 1,424 req/s, p50 128 ms | **1,645 req/s, p50 125 ms** (1,704, 120 ms) | +16–20 % |
| Proxy GET 1 MB, c=10 | 93 MB/s, p50 108 ms | 91 MB/s, p50 112 ms (96, 105 ms) | ≈ |
| Proxy GET 8 MB, c=4 | 102 MB/s, p50 315 ms | 99 MB/s, p50 324 ms (98, 315 ms) | ≈ |
| Proxy POST 2 MB upload, c=4 | 190 MB/s, p50 39 ms | 189 MB/s, p50 39 ms (192, 38 ms) | ≈ |
| Proxy GET 32 MB, c=1 | 100 MB/s | 98 MB/s (101) | ≈ |
| TCP stream echo 256 MB | 107 MB/s | 101 MB/s (105) | ≈ |
| Peak API RSS | ~730 MB | **~440 MB** | −40 % |

- 0 errors in every scenario of both runs.
- The step-2 latency target still holds: 1 KB at c=200 has p50 120–125 ms (goal: under 150 ms).
- Small requests and the portal got faster. The code changes since 2026-11-24 were not bisected, so the cause is not identified. Part of the gain may also come from the VM itself (for example kernel or host changes), which was not checked. Large transfers are unchanged, still limited by the shared 2 vCPUs (~100 MB/s).
- The API is still CPU-bound (~95–107 %) on small requests. The next gain comes from more cores or replicas, not from the data path.
- Peak API RSS is down from ~730 MB to ~440 MB at higher throughput.

**DR drill (2026-12-06):** all checks pass (row counts, audit chains for 2 tenants, MFA sign-in, secrets decrypt with the KEK and stay unreadable without it). Backup 0.42 s (212 KiB), restore 0.83 s. These times include starting a container per command, because pg_dump and pg_restore ran from the postgres:18 image, so they are not comparable with the 0.08 / 0.15 s measured on 2026-11-24. Raw numbers: [`dr-drill-latest.json`](dr-drill-latest.json).
