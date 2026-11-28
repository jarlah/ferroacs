# ferroacs progress log

Resume from this file plus `docs/PARITY.md`. Keep it updated after every milestone.

## Ground rules (from the task brief and the user)
- FreeACS (`~/projects/freeacs`) is a **behavioural reference only**. Verify behaviour against
  TR-069 / TR-111 / TR-369 and fix bugs, recording them in PARITY.md §16.
- Keep `just check` green after every commit (fmt, clippy -D warnings, tests, sqlx prepare --check, deny).

## Final step (user instruction, 2026-11-28)
When the definition of done is met: create a **private** GitHub repository `ferroacs`
(`gh repo create ferroacs --private --source . --push`), push, then verify with
`gh repo view --json visibility` and, if it is not PRIVATE, immediately run
`gh repo edit --visibility private --accept-visibility-change-consequences`.
Until then: local commits only.

## Done
- Step 0: reference repos cloned, skeleton (flake, toolchain, .envrc) recreated, `nix develop` verified
  (rustc 1.100, cargo-leptos 0.3.11, sqlx 0.9.1, PG 17.12 + TimescaleDB).
- Step 1: `docs/PARITY.md` (inventory + standards deviations), ADRs 0001–0014.

- Workspace, lints (pedantic, unwrap/expect/panic denied), justfile (db-up/db-reset/dev/check/loadtest).
- `ferroacs-model`: newtypes, parameter tree, flags/schema, service windows + PII, group filters
  (AST → jsonpath), jobs (kinds, statuses, stop rules, stages, canary buckets, selection,
  verification), syslog expressions, desired config hash, provisioning decision engine.
- `ferroacs-cwmp`: namespace-aware SOAP codec (both directions), typestate session
  (compile_fail doctest), golden tests over the harvested FreeACS/tr069tc envelopes, property tests.
- `ferroacs-storage`: schema (device row hash-partitioned ×16, hypertables, caggs, retention
  guarded for TSL), devices/profiles/unit types/groups/sessions/jobs/events; jsonpath-vs-Rust proptest.
- `ferroacs-server`: CWMP endpoint (digest/basic auth, cookie + IP fallback sessions, registration
  off/known/discovery), provisioning glue (verify → select/admit → decide → finalize),
  locking per ADR-0017.
- `ferroacs-sim`: TR-069 CPE (TR-181 model, reboot/download/factory-reset effects), load generator.
- E2E: bootstrap discovery → diff provisioning → 2-round-trip fast path; auth rejection; unknown device.

## Next
1. Jobs end-to-end: job CRUD API, scheduler worker (stage limits, stop rules, unconfirmed timeout,
   repeat), firmware/file serving, e2e for staged firmware rollout.
2. Connection requests: HTTP (digest client), TR-111 UDP, STUN server, KICK jobs, cr_queue worker.
3. Rules DSL crate + integration (`crate::rules::evaluate` is a stub).
4. Syslog receiver, syslog events, heartbeats, triggers (+ actions).
5. USP: proto vendoring, record/msg codec, WebSocket + MQTT MTPs, controller flow, sim agent.
6. REST API + CLI; Leptos UI; reports; load test + PERFORMANCE.md; README; interop (obuspa, SimulaTR69).

## Decisions log
- ADR-0016: version-keyed memo for unit type snapshots.
- ADR-0017: locking rules (device row FOR UPDATE, device→job order, newest session wins).
- ADR-0015: interop tests use BBF obuspa (USP) and SimulaTR69 (CWMP); ferroacs-sim does e2e and load testing.

## Open decisions
- (none yet)
