# ferroacs-storage

PostgreSQL + TimescaleDB storage. Every query is a compile-time checked `sqlx::query!` or
`query_as!`; offline metadata lives in `.sqlx/` at the workspace root (`just prepare`).

- `migrations/`: schema, applied on start-up.
  - The `devices` table holds one row per device and is hash-partitioned ×16.
  - Hypertables cover syslog, provisioning events, job events, parameter samples and counts.
  - Continuous aggregates and retention policies are created only when the TimescaleDB TSL
    edition is present.
- Modules: `devices`, `unit_types`, `profiles`, `groups`, `jobs`/`jobs_admin`, `files`,
  `sessions`, `usp`, `syslog`, `cr_queue`, `leases`, `events`.
- Locking rules are in ADR-0017. In short: the device row is locked with `FOR UPDATE` inside
  short transactions, the lock order is device then job, queues use `SKIP LOCKED`, and the
  newest session wins.

Tests run against a real database (`#[sqlx::test]`, one fresh DB per test) and include a
property test that the jsonpath rendering of group filters agrees with the Rust evaluator.
