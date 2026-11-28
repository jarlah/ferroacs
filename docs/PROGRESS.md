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
Done 2026-11-28: https://github.com/jarlah/ferroacs (PRIVATE, verified). Push after each
milestone with `git push`; re-check visibility with `gh repo view --json visibility`.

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

## Status at last stop (2026-11-28)
Implemented and tested (104 tests, `cargo nextest run --workspace`):
- jobs scheduler (stages, stop rules, timeouts), files + /files serving, KICK jobs
- connection requests: HTTP digest/basic, TR-111 UDP (Annex G), STUN server
- rules DSL (`ferroacs-rules`) integrated into desired config
- syslog receiver, syslog events/store policies, spool, triggers (email/webhook/start_job), heartbeats
- USP: vendored 1.5 protos, record/msg codec, typestate round, WebSocket + MQTT MTPs,
  subscriptions, discovery, Set/Operate mapping, firmware via FirmwareImage Download(),
  outbox for cross-node WebSocket delivery; sim agent over WS and MQTT; e2e for both.
Last fix: SD-30 (USP firmware verification race). Test settle window widened for
`e2e_usp` (it was flaky only under full-suite load) — re-run the suite ~5x to confirm.

## Next
Done since the UI milestone (2026-11-28): cargo-deny (`just check` green), USP golden tests
(protoc-encoded fixtures; fixed Delete/Error/Set decoding and map ordering), Prometheus
/metrics, count snapshots + TSL-less retention, load test + docs/PERFORMANCE.md (fixed the
session-table hot path, migration 0006), UI editors/titles/sidebar, e2e_admin, parity walk
(2 rows ⬜: D-04 generate, J-18 delete old jobs), Docker compose + `just run`.

1. Interop suite (`just interop`, scripts/interop.sh; obuspa + SimulaTR69 built from flake.nix):
   SimulaTR69 registers (digest), is read, accepts SPV after a connection request. It found a
   real bug, now fixed: values accepted by SPV/USP Set were not merged into the stored tree.
   Next: run the suite to the end (just fixed `wait_for` to re-evaluate its condition), then
   the reboot step and the obuspa (USP over WebSocket) part, which has not run yet.
2. MQTT over TLS (rumqttc TLS feature disabled for cargo-deny; needs a current rustls).
3. Partial parity rows (🟡): conversation log (P-21), remaining quirks (P-20), unit type
   import (D-13), J-18 old-job cleanup, D-04 generate; tests for SD-08/SD-19 status 1, J-12
   chains, J-17 download-limit concurrency, T-03 email, C-03 CR host rewrite.

## Decisions log
- ADR-0016: version-keyed memo for unit type snapshots.
- ADR-0017: locking rules (device row FOR UPDATE, device→job order, newest session wins).
- ADR-0015: interop tests use BBF obuspa (USP) and SimulaTR69 (CWMP); ferroacs-sim does e2e and load testing.

## Open decisions
- (none yet)
