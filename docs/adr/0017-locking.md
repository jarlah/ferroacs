# ADR-0017: Transactions and locking

Status: accepted

## Rules
1. **No lock is held across an HTTP round trip.** CWMP sessions span several POSTs, possibly on
   different nodes. Their state is a row, never a lock.
2. **Every transaction that mutates device state starts with `SELECT … FOR UPDATE` on the
   device row** (`devices::lock`) and re-reads the mutable fields (`current_job`,
   `job_history`, `overrides`) under the lock. It never writes back the snapshot loaded at
   Inform. This prevents lost updates between concurrent sessions of one device (a CPE retry on
   another node) and operator edits made mid-session.
3. **Lock order is device row, then job rows**, in every transaction (verification, admission,
   finalize). Background workers that touch both take them in the same order. This prevents
   deadlocks.
4. **Atomic conditional updates replace check-then-act:**
   - admission: `UPDATE jobs … WHERE status='started' AND started_count < stage_limit`;
   - finishing a run: `UPDATE job_devices … WHERE status='started'` (idempotent).
5. **Newest session wins.** An Inform deletes the device's other open sessions. Finalize begins
   with `DELETE … WHERE id = $session`; zero rows means the session was superseded or expired,
   and its results are dropped.
6. **Singleton/background work** uses `FOR UPDATE SKIP LOCKED` on queue rows (`cr_queue`) and
   lease rows (`leases`), so N nodes share work without a coordinator.
7. **Group hierarchy edits** take `pg_advisory_xact_lock(hash('groups', unit_type))`, which makes
   the cycle check and the subtree refresh serialisable.
8. **Download slots** are a best-effort bandwidth limit (`INSERT … WHERE count < limit`); under
   concurrency the overshoot is bounded by the number of concurrent admitters. This is an
   accepted, documented trade-off.

## Known hotspot
Admission and result counters update the job row, so a large rollout serialises on it. Each
update is a sub-millisecond row lock; at the 1 150/s burst target that is acceptable (measured in
PERFORMANCE.md). If it becomes the bottleneck, the counters can be sharded into
`job_counters(job_id, shard)` rows.
