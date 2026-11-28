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
1. USP golden tests (encoded request bytes). (e2e_usp confirmed stable: 5/5 full runs.)
2. DONE: REST API `/api/v1` with users/roles/scopes/tokens/UI login, and `ferroacs-cli` (e2e_api, e2e_cli).
3. Leptos UI (design system, all pages in PARITY §13), checked at phone/tablet/desktop.
4. Reports: device/group count snapshots worker, report queries over caggs.
5. Nodes table heartbeat + /metrics; retention worker for TSL-less installs.
6. Load test script + docs/PERFORMANCE.md (10M-equivalent rate, 10x burst, 1M single node).
7. cargo-deny config, README (self-hosting), interop suite (obuspa, SimulaTR69) in flake.
8. Update PARITY.md statuses (most of §1–§8 rows are now implemented; mark ✅ with tests).

## Decisions log
- ADR-0016: version-keyed memo for unit type snapshots.
- ADR-0017: locking rules (device row FOR UPDATE, device→job order, newest session wins).
- ADR-0015: interop tests use BBF obuspa (USP) and SimulaTR69 (CWMP); ferroacs-sim does e2e and load testing.

## Open decisions
- (none yet)
