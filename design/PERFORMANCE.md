# Performance

ferroacs is sized for **10 million devices on a modest cluster**. A fleet that informs once a
day produces 10,000,000 / 86,400 ≈ **116 sessions/s** on average; bursts (mass reboot after an
outage, a firmware wave) are planned at **10×, 1,160 sessions/s**. A single node should hold
**1 million devices**.

## Result (2026-11-28)

One machine ran the server, PostgreSQL and the load generator together, so these are lower
bounds for a dedicated deployment.

| Scenario | Target | Achieved | Session p50 / p99 | HTTP request p99 | Failed |
|---|---|---|---|---|---|
| A: 116/s across 1M devices, first contact after reboot (2 RPCs each) | 116/s | **116/s** | 5.0 / 6.1 ms | 2.2 ms | 0 |
| B: 100k warmed devices, steady state (fast path) | 116/s | **116/s** | 3.1 / 3.9 ms | 2.2 ms | 0 |
| B: 10× burst right after | 1,160/s | **1,160/s** | 2.7 / 3.2 ms | 1.8 ms | 0 |
| C: ceiling, 5,000/s offered | — | **3,322/s** | queueing (offered > capacity) | — | 0 |

- **1M devices on one node:** the device table (16 hash partitions, JSONB parameter trees,
  GIN index) is 1.6 GB; the whole database 2.3 GB after the runs. Server RSS peaked at 377 MB
  during the ceiling probe and stayed under 30 MB at the daily rate.
- **CPU at the targets:** at 116/s the server used 0.14 cores and PostgreSQL 0.42. At the
  ceiling, PostgreSQL used about 10 hardware threads and the server about 3.5, so the database
  is where capacity runs out. 3,300 sessions/s corresponds to ~285 million sessions/day.
- **Warm-up (first contact with full provisioning):** 100,000 devices in 58 s (~1,700/s).

### What the first run found

The first run (same scenarios, before migration 0006) missed the burst target: 884/s with a
2.2 s median, and steady-state sessions slower than first contact. `pg_stat_statements`
showed two defects in the CWMP session table, both fixed:

1. `supersede` (`DELETE FROM cwmp_sessions WHERE device_id = $1 AND id <> $2`, "newest
   session wins") had **no index** and scanned the table on every session: 84 % of database
   time, 3.9 ms per call.
2. The table holds a few live rows and a stream of dead ones. When autovacuum found it empty it
   **truncated it to zero pages**, the planner then priced a sequential scan at zero, and
   prepared statements kept that plan: primary-key lookups scanned 100+ MB of dead rows
   (13.7 ms each).

Migration 0006 adds the index, sets `vacuum_truncate = false` and aggressive per-table
autovacuum, makes session-state updates HOT, and the maintenance worker vacuums the session
tables every 30 s. On `devices` it drops the indexes on `last_inform_at` / `next_inform_due`
(they change every session, which made every device update re-index the row, GIN included;
they were only used for counts) and leaves 15 % page space, so 81 % of device updates are now
HOT.

| | Before | After |
|---|---|---|
| 10× burst achieved | 884/s | 1,160/s |
| Burst session p50 | 2,214 ms | 2.7 ms |
| PostgreSQL CPU at 1,160/s | 8.3 cores | 3.6 cores |
| Ceiling | 1,138/s | 3,322/s |
| Steady-state session p99 | 13.6 ms | 3.9 ms |

## Method

`just loadtest` (`scripts/loadtest.sh`):

1. Fresh database `ferroacs_load`, release build of `ferroacs-server` with
   `scripts/loadtest.toml` (64 DB connections, workers on, CPE auth off).
2. One template device is bootstrapped through a real CWMP session, then cloned in SQL to
   1,000,000 rows with spread `last_inform_at` / `next_inform_due` (~20 min, dominated by the
   GIN index). `REUSE_DB=1` skips this for later runs.
3. `ferroacs-sim load` drives TR-069 sessions (Inform, the ACS's RPCs, Empty) from simulated
   CPEs that keep state in memory (ParameterKey, firmware, boot flag):
   - **A** visits all 1M devices round-robin with fresh simulator state, so every session is a
     post-reboot first contact (`1 BOOT`, full diff and SPV): the pessimistic case.
   - **B** gives 100k devices one unmeasured session (`--warmup`), then measures the steady
     state (ParameterKey matches: 2 HTTP round trips, no RPCs) and a 10× burst
     (`--burst-rate`).
   - **C** offers 5,000/s to 20k warmed devices to find the ceiling.
4. A sampler records server and PostgreSQL CPU (by postmaster parentage) and server RSS every
   2 s; results and `/metrics` land in `target/loadtest/`.

Machine: Intel i7-10700 (8 cores / 16 threads), 61 GB RAM, Ubuntu; PostgreSQL 17.12
with TimescaleDB 2.32.1 (`shared_buffers = 1GB`, `synchronous_commit = off`, project-local
`just db-up` settings); Rust 1.100 release build.

## Caveats

- Server, database and generator share one machine; on separate machines the ceiling is
  higher. Network latency between CPE and ACS is not modelled.
- `synchronous_commit = off` trades the last few hundred milliseconds of commits on a crash
  for throughput; the provisioning protocol tolerates that (a lost session is redone on the
  next Inform). Set it to `on` if that matters for you.
- USP was not load-tested here; its outstanding-request table got the same churn protection
  as the CWMP session table.
- Fleet gauges (`/metrics`, dashboard) count devices with a scan now that `last_inform_at` is
  unindexed; at 1M devices that is a few tens of milliseconds per scrape.
