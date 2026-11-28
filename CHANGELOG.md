# Changelog

All notable changes to **ferroacs** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **TR-069 (CWMP) server & codec (`ferroacs-cwmp`, `ferroacs-server`):**
  - Typestate SOAP session engine, namespace-aware XML codec, Basic & RFC 7616 Digest auth,
    cookie + IP fallback sessions, `ParameterKey` desired-config hash fast path (2 HTTP round trips).
  - Full RPC support: `Inform`, `GetRPCMethods`, `GetParameterValues`, `GetParameterNames`,
    `SetParameterValues` (incl. `Status=1` reboot scheduling), `GetParameterAttributes`,
    `SetParameterAttributes`, `AddObject` (with optional follow-up SPV), `DeleteObject`, `Download`,
    `Upload` (with `PUT`/`POST /uploads/{id}/{token}` sink), `Reboot`, `FactoryReset`,
    `ScheduleInform`, `ChangeDUState`, `TransferComplete`, `AutonomousTransferComplete`, and
    `DUStateChangeComplete`.
  - Per-unit-type and per-software-version CPE quirks (`parameter_key`, `xml_char_filter`,
    `ignore_vendor_config_file`, `next_level_0_in_gpn`).
- **TR-369 (USP) controller & codec (`ferroacs-usp`, `ferroacs-server`):**
  - Vendored Broadband Forum USP 1.5 protobufs with typestate request rounds stored in PostgreSQL
    (`usp_requests`).
  - WebSocket MTP (`v1.usp`, cross-node Postgres outbox) and MQTT 5 MTP (including TLS/mTLS via
    `rustls` 0.23).
  - Full message support: `Get`, `Set`, `Add`, `Delete`, `GetSupportedDM`, `GetInstances`,
    `GetSupportedProtocol`, `Operate` (sync output args & async `OperationComplete`), `Notify` /
    `NotifyResp` (auto-subscriptions, `ValueChange` live merge into `devices.params`), and
    `Subscribe`/`Unsubscribe`.
  - End-to-end `SessionContextRecord` (`usp_sessions`) with `PayloadSarState` segmentation &
    reassembly across cluster nodes.
- **Provisioning, Jobs, Rules & Operations:**
  - Protocol-agnostic device model, service windows & PII calculation, typed group filter AST
    compiled to PostgreSQL JSONPath, typed provisioning rules DSL (`ferroacs-rules`).
  - Staged canary rollout jobs (`CONFIG`, `SOFTWARE`, `VENDOR_CONFIG`, `RESTART`, `RESET`, `KICK`),
    stop rules, job dependency chains, repeatable jobs, advisory-locked concurrent download slots,
    and old-job retention cleanup.
  - Connection requests: HTTP Basic/Digest, TR-111 Annex G UDP, and embedded STUN server.
  - Syslog UDP receiver with failover spool, syslog event classification, heartbeats, and triggers
    (email via SMTP, webhooks, start-job actions).
  - Raw protocol conversation logging (`session_log` hypertable) for CWMP and USP debugging.
- **Interfaces & Tooling:**
  - Scoped RBAC REST API (`/api/v1`), `ferroacs` CLI, responsive Leptos web UI (SSR + WASM
    hydration, light/dark themes, dashboard, fleet, jobs wizard, reports, cluster monitor, and
    device Commands tab).
  - Prometheus `/metrics`, `/healthz`, `/readyz`, Docker Compose quickstart, `ferroacs-sim` CWMP
    & USP load/test simulator, and live interoperability suite (`just interop`) against SimulaTR69
    and Broadband Forum OB-USP-Agent.
- **Performance:**
  - Verified on 1,000,000 devices on a single node: 116 sessions/s sustained (3.1 ms p50), 1,160/s
    10× burst (2.7 ms p50 / 3.2 ms p99), 3,322 sessions/s ceiling, 0 failures
    ([`design/PERFORMANCE.md`](design/PERFORMANCE.md)).
