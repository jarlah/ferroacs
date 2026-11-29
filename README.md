<div align="center">

# ferroacs

**Modern, open-source Auto Configuration Server for TR-069 (CWMP) and TR-369 (USP), written in Rust.**

[![CI](https://github.com/jarlah/ferroacs/actions/workflows/ci.yml/badge.svg)](https://github.com/jarlah/ferroacs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jarlah/ferroacs?include_prereleases&label=release)](https://github.com/jarlah/ferroacs/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Protocols](https://img.shields.io/badge/protocols-TR--069%20%7C%20TR--111%20%7C%20TR--181%20%7C%20TR--369-10b981.svg)](#protocol--feature-coverage)

[Showcase & Demo](https://jarlah.github.io/ferroacs/) · [Download Latest Release](https://github.com/jarlah/ferroacs/releases/latest) · [Quick Start](#quick-start) · [Benchmarks](design/PERFORMANCE.md) · [Architecture (ADRs)](design/adr/)

</div>

---

**ferroacs** replaces the archived [FreeACS](https://github.com/freeacs) Java stack with a single,
stateless Rust binary backed only by **PostgreSQL + TimescaleDB**. No Redis, no Kafka, no
Hazelcast — designed from day one for **10M+ devices** and verified against both **SimulaTR69**
and the **Broadband Forum OB-USP-Agent**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-desktop-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-desktop-light.png">
  <img alt="ferroacs dashboard" src="docs/screenshots/dashboard-desktop-light.png">
</picture>

> See the interactive showcase and demo videos in [`docs/`](https://jarlah.github.io/ferroacs/) (or browse responsive light/dark captures in [`docs/screenshots/`](docs/screenshots/README.md)).

## Why ferroacs?

- **One binary + PostgreSQL/TimescaleDB:** Ship one executable (with embedded Leptos SSR + WASM web
  UI) and one database. Scale horizontally by adding stateless nodes behind any load balancer — all
  sessions, leases, jobs, and USP E2E session states live in Postgres.
- **TR-069 & TR-369 on one unified model:** Provision CWMP CPEs and USP agents (WebSocket + MQTT 5
  with TLS/mTLS) using the same unit types, profiles, groups, rules, jobs, and on-demand commands.
- **Proven performance:** Benchmarked on **1,000,000 devices on a single node** — 116 sessions/s
  sustained (**3.1 ms p50**), 1,160 sessions/s 10× burst (**2.7 ms p50 / 3.2 ms p99**), **3,322
  sessions/s ceiling**, `< 30 MB` server RSS at daily rate, zero failures
  ([full report](design/PERFORMANCE.md)).
- **Correctness by construction:**
  - Typestate CWMP sessions and USP rounds (invalid protocol sequences fail to compile)
  - Validated newtypes for every ID and data-model path
  - Compile-time checked SQL via `sqlx`
  - Typed, total provisioning rule DSL (`ferroacs-rules`) validated on save so rules can never fail
    mid-session
  - `#![forbid(unsafe_code)]`, pedantic Clippy, and `unwrap`/`expect`/`panic` denied across all
    library and binary crates

## Protocol & Feature Coverage

| Area | TR-069 (CWMP) | TR-369 (USP) |
|------|---------------|--------------|
| **Transports & Auth** | HTTP/HTTPS, Basic & RFC 7616 Digest auth (shared + per-device), cookie + IP fallback | WebSocket (`v1.usp`, cross-node Postgres outbox) & MQTT 5 (TLS + mTLS) |
| **Session & Record Layer** | Typestate SOAP 1.1 (CWMP 1.0–1.4), `ParameterKey` 2-RTT fast path | Vendored BBF USP 1.5 protobufs, `NoSessionContext` + E2E `SessionContext` with SAR segmentation/reassembly |
| **Core Provisioning** | `Inform`, `GetParameterValues`, `GetParameterNames`, `SetParameterValues` (incl. `Status=1` reboot), `Download`, `Reboot`, `FactoryReset`, `GetRPCMethods` | `Notify`/`NotifyResp` (`Boot!`, `Periodic!`, `ValueChange` live merge, `OperationComplete`, `OnBoardRequest`), `Get`, `GetSupportedDM`, `Set`, `Operate` (`FirmwareImage.{i}.Download()`, `Reboot()`, `FactoryReset()`) |
| **On-Demand Commands** | `AddObject` (+ initial SPV), `DeleteObject`, `GetParameterAttributes`, `SetParameterAttributes`, `Upload` (+ `/uploads/{id}/{token}` sink), `ScheduleInform`, `ChangeDUState` + `DUStateChangeComplete` | `Add`, `Delete`, `GetInstances`, `GetSupportedProtocol`, arbitrary sync & async `Operate`, `Subscribe` / `Unsubscribe` |
| **Connection Requests** | HTTP Basic/Digest CR, TR-111 Annex G UDP CR, built-in STUN server | Direct controller-initiated rounds over WS / MQTT |
| **Fleet Operations** | Unit types, profiles, overrides, hierarchical JSONPath groups, typed rules DSL, staged canary & repeatable jobs, stop rules, concurrent download limits, syslog + triggers + heartbeats, conversation logs, CPE quirks | Same unified engine, API, CLI, and Web UI |

Full parity checklist and standards-driven deviations: [`design/PARITY.md`](design/PARITY.md).

## Quick Start

### Option 1: Docker Compose (fastest way to try it)

```bash
git clone https://github.com/jarlah/ferroacs.git
cd ferroacs
docker compose up -d        # ferroacs + TimescaleDB + mosquitto
```

1. Open **http://localhost:8080** and sign in with `admin` / `admin-password`.
2. Point TR-069 CPEs at `http://<host>:8080/cwmp` (digest `acs` / `acs`), or USP agents at
   `ws://<host>:8080/usp` or MQTT port `1883`.
3. Seed simulated devices right away:

```bash
docker compose exec ferroacs ferroacs-sim load \
  --acs http://127.0.0.1:8080/cwmp \
  --username acs --password acs \
  --devices 50 --rate 25 --duration 3
```

> The compose setup serves plain HTTP and logs an `INSECURE` warning at startup: fine for trying it
> out locally, not for real networks (see [TLS](#configuration--endpoints) below).
> Change `FERROACS_SECRET_KEY` and `FERROACS_ADMIN_PASSWORD` in [`docker-compose.yml`](docker-compose.yml)
> and review [`SECURITY.md`](SECURITY.md) before exposing to production networks.
> Override ports with `FERROACS_HTTP_PORT`, `FERROACS_MQTT_PORT`, `FERROACS_STUN_PORT`,
> `FERROACS_SYSLOG_PORT`.

### Option 2: Download Latest Release Binary

Grab the latest prebuilt Linux archive (`ferroacs-server`, `ferroacs` CLI, `ferroacs-sim`, compiled
UI assets, and sample config) from [GitHub Releases](https://github.com/jarlah/ferroacs/releases/latest):

```bash
# Verify checksum and unpack
tar -xzf ferroacs-v*-x86_64-unknown-linux-gnu.tar.gz
cd ferroacs-v*-x86_64-unknown-linux-gnu

# Create database once (PostgreSQL 15+ with TimescaleDB)
createdb ferroacs
psql ferroacs -c 'CREATE EXTENSION IF NOT EXISTS timescaledb'

# Start the server (migrations run automatically on startup)
FERROACS_DATABASE_URL=postgres://user:pass@localhost/ferroacs \
FERROACS_SECRET_KEY=$(openssl rand -hex 32) \
FERROACS_ADMIN_PASSWORD=change-me \
./ferroacs-server --config config/ferroacs.toml
```

### Option 3: Build from Source

```bash
cargo leptos build --release
cargo build --release -p ferroacs-cli -p ferroacs-sim
```

### CLI Examples

```bash
export FERROACS_URL=http://localhost:8080
ferroacs login --username admin     # asks for the password; the login lasts 12 hours
                                    # (with OIDC: just `ferroacs login`)

ferroacs status
ferroacs device list
ferroacs device operate os::00D09E-DEV1 "Device.SelfTestDiagnostics()" --kick
ferroacs device add-object 00D09E-SimGW-0001 Device.NAT.PortMapping. --param ExternalPort=8080 --kick
ferroacs device upload 00D09E-SimGW-0001 --kick
ferroacs device commands 00D09E-SimGW-0001
```

## Configuration & Endpoints

Minimal `ferroacs.toml`:

```toml
listen = "0.0.0.0:8443"
public_url = "https://acs.example.com"   # reachable by devices for /files and /uploads

[tls]                                    # HTTPS for CWMP, USP WebSocket, API and UI
cert = "/etc/ferroacs/fullchain.pem"     # or FERROACS_TLS_CERT / FERROACS_TLS_KEY
key = "/etc/ferroacs/privkey.pem"
# client_ca = "/etc/ferroacs/clients-ca.pem"   # optional mTLS
# require_client_cert = true
# Using a TLS reverse proxy instead? Drop [tls] and set: behind_tls_proxy = true

[cwmp]
auth = "digest"                          # none | basic | digest
username = "acs"
password = "change-me"

[provisioning]
registration = "known_unit_types"        # off | known_unit_types | discovery

[stun]
enabled = true
listen = "0.0.0.0:3478"

[syslog]
enabled = true
listen = "0.0.0.0:514"

[usp]
endpoint_id = "proto::ferroacs"
websocket = true                         # wss://…/usp (subprotocol v1.usp)

[usp.mqtt]                               # optional (supports [usp.mqtt.tls] for TLS/mTLS)
host = "mqtt.example.com"
topic = "usp/controller/ferroacs"

[smtp]                                   # optional, for trigger e-mails
host = "smtp.example.com"
from = "acs@example.com"
```

| Endpoint | Purpose |
|----------|---------|
| `POST /cwmp` (alias `/tr069`) | TR-069 ACS endpoint |
| `GET /usp` | TR-369 USP WebSocket MTP (`v1.usp`) |
| `GET /files/{id}/{name}` | Firmware & vendor config downloads |
| `PUT`/`POST /uploads/{id}/{token}` | Upload sink for CWMP `Upload` RPCs |
| `/api/v1/…` | REST API (Bearer API token, OIDC access token, or UI cookie); `POST /api/v1/login/token` trades a password for a token |
| `/auth/oidc/{id}/…` | Sign-in through an OpenID Connect provider, and its back-channel logout (with `[oidc]`) |
| `GET /healthz`, `/readyz` | Liveness & database readiness probes |
| `GET /metrics` | Prometheus metrics (optional `metrics_token` bearer auth) |
| `UDP 3478` | STUN server (TR-111) |
| `UDP 514` | Syslog receiver |

**TLS.** One listener serves every HTTP endpoint above, so a single `[tls]` section (or one reverse
proxy) covers CWMP, USP WebSocket (`wss://…/usp`), file transfers, the API and the UI. Without TLS
and without `behind_tls_proxy = true`, ferroacs logs an `INSECURE` warning at startup; running
like that outside a lab is at your own risk. Session cookies get `Secure` whenever either is set.
With mTLS (`client_ca`) every presented client certificate must chain to that CA;
`require_client_cert = true` turns away clients that present none.

**Single sign-on (OIDC).** With `[oidc]` configured, people sign in to the UI and with
`ferroacs login` through your identity provider, and the API accepts its access tokens. **Password
login is off**: no password form or `FERROACS_ADMIN_PASSWORD`, and sessions and tokens from earlier
password logins end. Scripts use API tokens, which must then expire. Signing in does not allow
creating them (neither a UI session nor `ferroacs login`): create them on the host with
`ferroacs-server token create`. Create the
first admin on the host with `ferroacs-server user create --username alice --role admin
--oidc-subject <subject>`; `ferroacs-server token create --username alice --expires 1d` is the way
back in when the provider is unavailable.

```toml
[oidc.providers.staff]
display_name = "Contoso"
issuer = "https://idp.example.com/realms/ferroacs"

[oidc.providers.staff.ui]                # client secret: FERROACS_OIDC_STAFF_CLIENT_SECRET
client_id = "ferroacs-ui"                # redirect URI: <public_url>/auth/oidc/staff/callback
                                         # back-channel logout URL, if the provider has one:
                                         #   <public_url>/auth/oidc/staff/backchannel-logout

[oidc.providers.staff.cli]               # for `ferroacs login`: a public client
client_id = "ferroacs-cli"               # redirect URI: http://127.0.0.1 (any port), device grant on

[oidc.providers.staff.api]               # access tokens on the API
audience = "ferroacs-api"                # the `aud` they must carry

[oidc.providers.staff.role_map]          # omit to manage roles in ferroacs
admin = ["ferroacs-admins"]
operator = ["ferroacs-operators"]

[[oidc.providers.staff.scope_map]]       # omit to grant unit types in ferroacs
groups = ["acs-vendor-x"]                # values of claims.scopes (default: claims.roles)
unit_type = "HGW-1000"                   # by name
profile = "default"                      # optional: only this profile
```

Setup guides for Keycloak, Entra ID, Auth0, Okta and Google, [recovery](docs/oidc/recovery.md) and
[upgrade notes](docs/oidc/upgrading.md) are in [`docs/oidc/`](docs/oidc/README.md); all settings
are described in [`design/OIDC.md`](design/OIDC.md). `just oidc-up` starts the compose stack with
a mock identity provider.

For **scale-out**, run N nodes with the same `secret_key` behind an L4/L7 load balancer. Background
workers (jobs, connection-request queue, triggers, maintenance) coordinate through PostgreSQL leases
and `SKIP LOCKED`. TimescaleDB Community edition enables retention policies and continuous
aggregates; ferroacs also runs cleanly on Apache-licensed TimescaleDB
([ADR-0002](design/adr/0002-timescaledb-tsl.md)).

## Development

All tools are pinned in [`flake.nix`](flake.nix) (Rust, `cargo-leptos`, `sqlx-cli`, `cargo-nextest`,
`cargo-llvm-cov`, `cargo-deny`, PostgreSQL 17 + TimescaleDB, `mosquitto`, `protoc`, `SimulaTR69`, `obuspa`):

```bash
nix develop        # or: direnv allow
just run           # build + run server and UI on http://127.0.0.1:8081 (admin / admin-dev)
just seed 50       # seed 50 simulated TR-069 devices
just check         # fmt, native + wasm32 clippy -D warnings, tests + coverage, sqlx check, cargo deny
just interop       # live interop suite: SimulaTR69 (CWMP) + BBF OB-USP-Agent (USP WS & MQTT 5)
just loadtest      # 1M-device sustained + 10× burst benchmark
```

## Workspace & Documentation

| Crate | Responsibility |
|-------|----------------|
| [`ferroacs-model`](crates/ferroacs-model) | Protocol-agnostic domain types, schemas, filters, jobs, and pure provisioning decision engine |
| [`ferroacs-cwmp`](crates/ferroacs-cwmp) | TR-069 SOAP codec and typestate session |
| [`ferroacs-usp`](crates/ferroacs-usp) | TR-369 records/messages (vendored BBF 1.5 protobufs), `SessionContext`, typestate round, MTP trait |
| [`ferroacs-storage`](crates/ferroacs-storage) | PostgreSQL/TimescaleDB migrations and compile-time checked queries |
| [`ferroacs-rules`](crates/ferroacs-rules) | Typed, total provisioning rule DSL |
| [`ferroacs-jobs`](crates/ferroacs-jobs) | Staged rollout scheduler, stop rules, timeouts |
| [`ferroacs-ui`](crates/ferroacs-ui) | Responsive Leptos web UI (SSR + WASM hydration) |
| [`ferroacs-server`](crates/ferroacs-server) | Server binary (`axum`/`tokio`) |
| [`ferroacs-cli`](crates/ferroacs-cli) | `ferroacs` CLI over `/api/v1` |
| [`ferroacs-sim`](crates/ferroacs-sim) | TR-069 CPE & TR-369 USP agent simulator and load generator |

- **Engineering & Architecture Docs:** [`design/adr/`](design/adr/) · [`design/PARITY.md`](design/PARITY.md) · [`design/PERFORMANCE.md`](design/PERFORMANCE.md) · [`design/PROGRESS.md`](design/PROGRESS.md)
- **Community & Governance:** [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`CHANGELOG.md`](CHANGELOG.md)

## Maintainer

Maintained by **Jarl André Hübenthal** — [GitHub](https://github.com/jarlah) · [LinkedIn](https://www.linkedin.com/in/jarlandreh/).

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
  [`design/PARITY.md §16`](design/PARITY.md#16-standards-driven-deviations-from-freeacs)).
- **Independent interoperability test clients (`just interop`, [ADR-0015](design/adr/0015-third-party-test-clients.md)):**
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
