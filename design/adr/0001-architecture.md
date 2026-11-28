# ADR-0001: Overall architecture

Status: accepted

## Context
FreeACS failed on in-process session caches, Hazelcast distribution and EAV storage. Three
rewrites stalled after Inform.

## Decision
- Cargo workspace: `model` (pure domain + decision logic, wasm-compatible), `cwmp`, `usp`
  (protocol adapters), `storage` (sqlx), `rules`, `jobs`, `server` (binary), `ui` (Leptos),
  `sim`, `cli`.
- **Nodes are stateless.** Every piece of protocol/session/job state lives in Postgres.
  A node may die between two HTTP requests of the same CWMP session and another node continues.
- The provisioning decision is a pure function in `ferroacs-model::provision` over
  `(device snapshot, desired config, jobs, now)`; protocol crates translate its `Action`s
  into CWMP RPCs or USP messages. Nothing outside `cwmp`/`usp` knows the wire protocol.
- Default deployment: one binary + one PostgreSQL/TimescaleDB. Scale-out: run N binaries
  behind an L4/L7 load balancer; background work is shared with `FOR UPDATE SKIP LOCKED`.

## Consequences
No Redis/Kafka. Postgres is the only coordination point, so query count per session is the
primary performance metric (see PERFORMANCE.md).
