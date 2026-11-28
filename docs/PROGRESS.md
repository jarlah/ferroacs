# ferroacs progress log

Resume from this file plus `docs/PARITY.md`. Keep it updated after every milestone.

## Ground rules (from the task brief and the user)
- FreeACS (`~/projects/freeacs`) is a **behavioural reference only**. Verify behaviour against
  TR-069 / TR-111 / TR-369 and fix bugs, recording them in PARITY.md §16.
- Keep `just check` green after every commit (fmt, clippy -D warnings, tests, sqlx prepare --check, deny).

## Done
- Step 0: reference repos cloned, skeleton (flake, toolchain, .envrc) recreated, `nix develop` verified
  (rustc 1.100, cargo-leptos 0.3.11, sqlx 0.9.1, PG 17.12 + TimescaleDB).
- Step 1: `docs/PARITY.md` (inventory + standards deviations), ADRs 0001–0014.

## Next
1. Workspace + lints + justfile (`db-up`, `db-reset`, `dev`, `check`, `loadtest`).
2. `ferroacs-model`: ids, params, flags, windows/PII, group filters, stop rules, syslog expr, decision engine.
3. `ferroacs-cwmp` codec + typestate; golden tests from FreeACS fixtures.
4. storage + server vertical slice (Inform → fast path), sim CPE, e2e.
5. USP (proto, WS, MQTT), jobs, CR/STUN, syslog/triggers/heartbeats, reports, API, CLI, UI, load test.

## Decisions log
- ADR-0015: interop tests use BBF obuspa (USP) and SimulaTR69 (CWMP); ferroacs-sim does e2e and load testing.

## Open decisions
- (none yet)
