# ferroacs progress log

Resume from this file plus `design/PARITY.md`. Keep it updated after every milestone.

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
- Step 1: `design/PARITY.md` (inventory + standards deviations), ADRs 0001–0014.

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
Last fix: SD-30 (USP firmware verification race). Re-ran the full workspace suite 5× back-to-back
with zero flakes.

## Next
All definition-of-done items in `design/PARITY.md` are ✅ (0 🟡, 0 ⬜ remaining).

Done (2026-11-28):
- cargo-deny (`just check` green), USP golden tests (protoc-encoded fixtures; fixed Delete/Error/Set
  decoding and map ordering), Prometheus /metrics, count snapshots + TSL-less retention, load test +
  `design/PERFORMANCE.md` (fixed the session-table hot path, migration 0006), UI editors/titles/sidebar,
  `e2e_admin`, Docker compose + `just run`.
- Interop suite (`just interop`): SimulaTR69 (CWMP: discovery with digest auth, read, SPV after
  connection request, reboot confirmed by BOOT, firmware download job with `TransferComplete` and
  version update to `2.0.0`), OB-USP-Agent over WebSocket (onboarding, discovery, Set, and
  `FirmwareImage.2.Download()` via `tests/interop/obuspa_fw_plugin.c` verified after `OperationComplete`
  + reboot + `Boot!` — caught and fixed missing live `SoftwareVersion` read when `Boot!` carries an
  empty `ParameterMap`), and OB-USP-Agent over MQTT 5 via `mosquitto` (onboarding, discovery, Set).
- MQTT over TLS + mTLS (`[usp.mqtt.tls]` via `rustls` 0.23 + `tokio-rustls` loopback bridge, keeping
  `cargo deny check` green without `rumqttc`'s older `rustls-webpki`/`rustls-pemfile`; tested in
  `e2e_usp::usp_over_mqtt_tls` against a real mTLS `mosquitto` broker).
- Remaining parity features & tests (all rows in `design/PARITY.md` now ✅):
  - Conversation log (P-21): CWMP + USP raw exchanges written to `session_log` while `debug_until`
    is active; `POST /devices/{id}/action` (`debug`), `GET /devices/{id}/session-log`, CLI `device debug`
    and `device session-log`.
  - Remaining quirks (P-20): `xml_char_filter`, `ignore_vendor_config_file`, `next_level_0_in_gpn`
    wired and tested; `PUT /unit-types/{id}/quirks`, CLI `unit-type set-quirks`; fixed serde rename
    for `next_level_0_in_gpn`.
  - Unit type import (D-13): `POST /unit-types/import` and CLI `unit-type import` (schema, quirks,
    profiles, topologically ordered parent/child groups).
  - Old-job cleanup (J-18): `maintenance::delete_old_jobs` (`job_retention_days`, default 90).
  - Parameter generation/validation (D-04): `ferroacs param generate --from-device`, `generate-enum`,
    `validate` (+ REST endpoints).
  - Repeatable KICK jobs (C-07) wired in `cr_queue::enqueue_kick_job`; strict concurrent download
    slot guard (J-17 / SD-25) via transaction advisory lock; SD-08 SPV status 1 schedules Reboot
    for `B`-flagged params; SD-18 missing PII skips PII in GPV/SPV while logging defect.
  - E2E tests added for SD-08, SD-18/P-10, SD-19, P-15, P-17, D-15, J-12, J-17, J-18, C-03, C-07,
    T-03 (in-process SMTP sink), and T-04 (`StartJob`).
- Full TR-069 & TR-369 protocol command coverage + E2E USP `SessionContext`:
  - CWMP (`ferroacs-cwmp`, `cwmp/flow.rs`, `uploads.rs`): wired `AddObject` (with optional follow-up
    SPV), `DeleteObject`, `GetParameterAttributes`, `SetParameterAttributes`, `Upload` (+ HTTP
    `PUT`/`POST /uploads/{id}/{token}` sink & `TransferComplete` correlation), `ScheduleInform`,
    `ChangeDUState`, and CPE→ACS `DUStateChangeComplete` (added to `ACS_METHODS`).
  - USP (`ferroacs-usp`, `usp/mod.rs`, `usp/flow.rs`): added `GetInstances`, `GetSupportedProtocol`,
    general `Add`/`Delete`, sync & async `Operate` (`OperationComplete` correlation), `ValueChange`
    live merge into `devices.params`, `Subscribe`/`Unsubscribe`, and Postgres-backed E2E
    `SessionContextRecord` (`usp_sessions`) with `PayloadSarState` segmentation/reassembly.
  - Unified queue & interfaces: migration `0007_device_commands.sql`, REST API
    (`/api/v1/devices/{id}/commands`, `/api/v1/commands/{id}`), CLI (`ferroacs device add-object`,
    `delete-object`, `operate`, `get-instances`, `get-attributes`, `set-attributes`, `upload`,
    `schedule-inform`, `change-du-state`, `supported-protocol`, `subscribe`, `unsubscribe`,
    `commands`, `command`), Web UI Device Commands tab, `ferroacs-sim` CWMP/USP support,
    `e2e_commands` suite, and OB-USP-Agent interop checks (`GetSupportedProtocol`, `GetInstances`,
    `Operate Device.SelfTestDiagnostics()`).

## Decisions log
- ADR-0016: version-keyed memo for unit type snapshots.
- ADR-0017: locking rules (device row FOR UPDATE, device→job order, newest session wins).
- ADR-0015: interop tests use BBF obuspa (USP) and SimulaTR69 (CWMP); ferroacs-sim does e2e and load testing.

## Open decisions
- (none yet)
