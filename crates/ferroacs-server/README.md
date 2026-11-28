# ferroacs-server

The ferroacs binary (axum on tokio). See the root README for configuration and endpoints.

| Module | Role |
|--------|------|
| `cwmp/` | `POST /cwmp`: cookie sessions with an IP fallback, digest/basic auth with stateless nonces, device registration, the provisioning flow |
| `usp/` | USP controller: WebSocket MTP (`/usp`), MQTT v5 MTP on a shared subscription, a cross-node outbox (LISTEN/NOTIFY), provisioning rounds |
| `provisioning` | Protocol-agnostic glue: prepare → read plan → verify / select / admit → decide → finalize |
| `cr`, `stun` | Connection requests (HTTP digest, TR-111 UDP per Annex G) and the STUN server |
| `syslog`, `triggers`, `mail` | Syslog receiver with store policies and spooling, trigger evaluation and actions, heartbeats |
| `files`, `health`, `rules`, `memo` | File downloads, health checks, compiled-rule and schema memos (ADR-0016) |

The library API (`serve`, `serve_state`, `AppState`) lets the integration tests run the server
in-process. The `tests/e2e_*.rs` suites drive it with `ferroacs-sim` against a real Postgres,
and the MQTT suite also uses a real mosquitto broker.
