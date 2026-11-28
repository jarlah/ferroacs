# ferroacs

An open-source Auto Configuration Server for **TR-069 (CWMP)** and **TR-369 (USP)** devices,
written in Rust. It replaces [FreeACS](https://github.com/freeacs) and is rebuilt from scratch:
FreeACS served as a behavioural reference only, and its behaviour was checked against the
Broadband Forum specifications before anything was carried over.

- **One binary plus one PostgreSQL/TimescaleDB** is the whole default deployment. There is no
  Redis, Kafka or Hazelcast.
- **Stateless nodes.** Session, job and lease state lives in Postgres, so you can run N nodes
  behind a load balancer. The design targets 10M+ devices.
- **Both protocols from day one**, on one protocol-agnostic device model and decision engine.
- **Correctness by construction:**
  - typestate protocol sessions;
  - newtypes for every identifier;
  - compile-time checked SQL;
  - a typed provisioning DSL that cannot fail during a device session.

> **Status: feature-complete parity milestone reached.** The provisioning core works end to end and
> is tested: TR-069 (CWMP) and TR-369 (USP) over WebSocket and MQTT (including TLS/mTLS and E2E
> `SessionContext`), on-demand protocol commands (`AddObject`/`DeleteObject`, `Operate`,
> `GetInstances`, `GetSupportedProtocol`, `GetParameterAttributes`/`SetParameterAttributes`,
> `Upload`, `ScheduleInform`, `ChangeDUState`, `Subscribe`/`Unsubscribe`), jobs with staged rollout,
> connection requests including STUN/TR-111, syslog, triggers, heartbeats, rules, reports, REST API
> (`/api/v1`), CLI, Leptos web UI (SSR + hydration), load-test results
> ([docs/PERFORMANCE.md](docs/PERFORMANCE.md)), and live interoperability tests against SimulaTR69
> and OB-USP-Agent. See [docs/PROGRESS.md](docs/PROGRESS.md) and the feature inventory in
> [docs/PARITY.md](docs/PARITY.md).

![ferroacs dashboard](docs/screenshots/dashboard-desktop-light.png)

More in [docs/screenshots](docs/screenshots/README.md): responsive layouts for phone, tablet and desktop, in light and dark themes.

## Quick start with Docker

```bash
docker compose up -d        # ferroacs + TimescaleDB + mosquitto
```

Open http://localhost:8080 and sign in as `admin` / `admin-password`. Point CPEs at
`http://<host>:8080/cwmp` with digest credentials `acs` / `acs`; USP agents use
`ws://<host>:8080/usp` or MQTT on port 1883. Unknown devices are registered automatically
(discovery mode). Settings live in [`config/docker.toml`](config/docker.toml); change
`FERROACS_SECRET_KEY` and `FERROACS_ADMIN_PASSWORD` in `docker-compose.yml` before exposing it.

Try it with simulated devices:

```bash
docker compose exec ferroacs ferroacs-sim load --acs http://127.0.0.1:8080/cwmp \
  --username acs --password acs --devices 50 --rate 25 --duration 3
```

Port 8080 taken? `FERROACS_HTTP_PORT=8090 docker compose up -d` (also `FERROACS_MQTT_PORT`,
`FERROACS_STUN_PORT`, `FERROACS_SYSLOG_PORT`). `docker compose down` stops it; add `-v` to also
delete the database.

## Self-hosting

You need PostgreSQL 15+ with the **TimescaleDB** extension. The Community edition enables
retention policies and continuous aggregates; ferroacs also installs and runs on the
Apache-licensed edition. See [ADR-0002](docs/adr/0002-timescaledb-tsl.md).

```bash
# Build
cargo build --release -p ferroacs-server

# Database (once)
createdb ferroacs
psql ferroacs -c 'CREATE EXTENSION IF NOT EXISTS timescaledb'

# Run (migrations are applied on start-up)
FERROACS_DATABASE_URL=postgres://user:pass@db/ferroacs \
FERROACS_SECRET_KEY=$(openssl rand -hex 32) \
./target/release/ferroacs-server --config ferroacs.toml
```

### Minimal `ferroacs.toml`

```toml
listen = "0.0.0.0:8080"
public_url = "https://acs.example.com"   # what devices use for downloads

[cwmp]
auth = "digest"          # none | basic | digest
username = "acs"         # shared CPE credentials (per-device credentials also supported)
password = "change-me"

[provisioning]
registration = "known_unit_types"   # off | known_unit_types | discovery

[stun]
enabled = true
listen = "0.0.0.0:3478"

[syslog]
enabled = true
listen = "0.0.0.0:514"

[usp]
endpoint_id = "proto::ferroacs"
websocket = true                     # agents connect to wss://…/usp (subprotocol v1.usp)

[usp.mqtt]                           # optional; mosquitto is the documented default broker
host = "mqtt.example.com"
topic = "usp/controller/ferroacs"

[smtp]                               # optional, for trigger e-mails
host = "smtp.example.com"
from = "acs@example.com"
```

| Endpoint | Purpose |
|----------|---------|
| `POST /cwmp` (alias `/tr069`) | TR-069 ACS URL |
| `GET /usp` | USP WebSocket MTP (`v1.usp`) |
| `GET /files/{id}/{name}` | Firmware and config files for Download |
| `PUT`/`POST /uploads/{id}/{token}` | Upload sink for CWMP `Upload` RPCs |
| `/api/v1/…` | REST API (token, Basic, or UI session); first admin from `FERROACS_ADMIN_PASSWORD` |
| `GET /healthz`, `/readyz` | Liveness, readiness (DB) |
| UDP 3478 | STUN (TR-111) |
| UDP 514 | Syslog |

For **scale-out**, run several nodes with the same `secret_key` behind an L4/L7 load balancer.
Background work (job scheduler, connection-request queue, triggers) is coordinated through
Postgres leases and `SKIP LOCKED`, so no coordinator is needed.

## Monitoring

- `GET /healthz` (process up) and `GET /readyz` (database reachable) for load balancers.
- `GET /metrics`: Prometheus text format. HTTP requests and latency per route, provisioning
  sessions by protocol and outcome with a duration histogram, RPC counts, connection request
  results, and cluster-wide gauges read from the database (devices, active in 24 h, open CWMP
  sessions, connection request queue, running jobs, pool usage). Set `metrics_token = "..."` in
  the config to require `Authorization: Bearer <token>`.
- A maintenance worker (one node at a time) snapshots device and group counts hourly for the
  reports and, on TimescaleDB without the TSL edition, enforces the same retention periods the
  TSL policies would (`drop_chunks`).

## Development

All tools are pinned in the Nix flake (Rust toolchain, sqlx-cli, PostgreSQL 17 + TimescaleDB,
mosquitto, protoc, …).

```bash
nix develop        # or: direnv allow
just run           # build + run server and UI on http://127.0.0.1:8081 (admin / admin-dev)
just seed 50       # in another terminal: 50 simulated TR-069 devices against it
just dev           # like `run`, but rebuilds on every change
just dev-reset     # wipe the dev database (`ferroacs_dev`, separate from the test database)
just interop       # SimulaTR69 (CWMP) + BBF OB-USP-Agent (USP) against a real server
just db-up         # project-local Postgres on port 5433 (data in .pgdata/)
just check         # fmt, clippy -D warnings, tests, sqlx prepare --check, cargo deny
cargo nextest run --workspace
just prepare       # refresh .sqlx/ after changing a query
just proto         # regenerate USP protobuf code (committed)
```

Run a simulated CPE against a local server:

```bash
cargo run -p ferroacs-sim -- session --acs http://127.0.0.1:8080/cwmp
cargo run --release -p ferroacs-sim -- load --devices 100000 --rate 116 --duration 300
```

## Workspace

| Crate | What it is |
|-------|------------|
| [`ferroacs-model`](crates/ferroacs-model) | Protocol-agnostic domain types and the pure provisioning decision engine |
| [`ferroacs-cwmp`](crates/ferroacs-cwmp) | TR-069 SOAP codec and typestate session |
| [`ferroacs-usp`](crates/ferroacs-usp) | TR-369 records/messages (vendored BBF protobufs), typestate round, MTP trait |
| [`ferroacs-storage`](crates/ferroacs-storage) | PostgreSQL/TimescaleDB schema and compile-time checked queries |
| [`ferroacs-rules`](crates/ferroacs-rules) | Typed, total provisioning rule DSL |
| [`ferroacs-jobs`](crates/ferroacs-jobs) | Job scheduler: staged rollout, stop rules, timeouts |
| [`ferroacs-server`](crates/ferroacs-server) | The server binary (axum/tokio) |
| [`ferroacs-cli`](crates/ferroacs-cli) | `ferroacs` command-line client over the REST API (replaces the FreeACS shell) |
| [`ferroacs-sim`](crates/ferroacs-sim) | TR-069 CPE and USP agent simulator, load generator |

Design decisions are recorded as ADRs in [docs/adr/](docs/adr).

## Acknowledgments & Attribution

ferroacs is a ground-up Rust rewrite that stands on the shoulders of prior open-source ACS work,
open standards, independent test clients, and modern AI-assisted development tooling:

- **Archived [FreeACS](https://github.com/freeacs) repositories (GitHub):** The domain model,
  provisioning concepts (unit types, profiles, groups, service windows, staged/repeatable jobs,
  syslog events/triggers/heartbeats, and real-world CPE quirks) were inspired by and cross-checked
  against the archived repositories in the FreeACS organization — in particular
  [`freeacs/freeacs`](https://github.com/freeacs/freeacs) (and its xAPS heritage) and
  [`freeacs/tr069tc`](https://github.com/freeacs/tr069tc) (whose captured CWMP envelopes informed
  our golden test suite), along with the companion archived repos
  ([`freeacs-tr069`](https://github.com/freeacs/freeacs-tr069),
  [`freeacs-next`](https://github.com/freeacs/freeacs-next),
  [`freeacs-web`](https://github.com/freeacs/freeacs-web),
  [`freeacs-data`](https://github.com/freeacs/freeacs-data),
  [`freeacs-data-api`](https://github.com/freeacs/freeacs-data-api),
  [`installation`](https://github.com/freeacs/installation),
  [`mysql`](https://github.com/freeacs/mysql),
  [`nginx`](https://github.com/freeacs/nginx),
  [`logparser`](https://github.com/freeacs/logparser), and
  [`readme`](https://github.com/freeacs/readme)). No code was copied from FreeACS; every behaviour
  was re-verified against the Broadband Forum specifications (see deviations in
  [docs/PARITY.md §16](docs/PARITY.md#16-standards-driven-deviations-from-freeacs)).
- **Independent interoperability test clients (`just interop`, [ADR-0015](docs/adr/0015-third-party-test-clients.md)):**
  - [**SimulaTR69**](https://github.com/localhots/SimulaTR69) (MIT) — independent Go TR-069 CPE
    simulator used to validate CWMP digest authentication, discovery, provisioning, connection
    requests, reboots, and firmware downloads.
  - [**Broadband Forum OB-USP-Agent (`obuspa`)**](https://github.com/BroadbandForum/obuspa)
    (BSD 3-Clause) — Broadband Forum's reference TR-369 USP agent used to validate USP over
    WebSocket and MQTT 5, onboarding, discovery, `Set`, `GetInstances`, `GetSupportedProtocol`,
    and `Operate` (including firmware downloads).
- **Standards & schemas:** [Broadband Forum](https://www.broadband-forum.org/) specifications
  **TR-069** (CWMP), **TR-111** (STUN / UDP connection requests), **TR-181** (Device:2 data model),
  and **TR-369** (USP), including the vendored USP 1.5 protobuf definitions from
  [`BroadbandForum/usp`](https://github.com/BroadbandForum/usp) (BSD 3-Clause).
- **Open-source infrastructure & Rust ecosystem:** [PostgreSQL](https://www.postgresql.org/),
  [TimescaleDB](https://github.com/timescale/timescaledb), [Eclipse Mosquitto](https://mosquitto.org/),
  [Nix](https://nixos.org/), and the Rust crates that make the stack possible (`axum`, `tokio`,
  `sqlx`, `leptos`, `prost`, `rustls`, `rumqttc`, `proptest`, and others).
- **AI-assisted development:** Large parts of ferroacs's design exploration, implementation,
  documentation, test suites, and interoperability debugging were produced with **AI-assisted
  coding** under human direction and review, grounded in strict compile-time invariants (typestate
  sessions, validated newtypes, `sqlx` query checking, pedantic lints with `unwrap`/`panic`
  denied), property/golden tests, and end-to-end verification against the independent clients
  above.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

The vendored USP protobuf schemas in `crates/ferroacs-usp/proto/` are © Broadband Forum under
the BSD 3-Clause license (see the file headers). TimescaleDB is a separately installed runtime
dependency under its own license.
