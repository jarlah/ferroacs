# Contributing to ferroacs

Thank you for your interest in contributing to **ferroacs**! Whether you are fixing a TR-069/TR-369
protocol edge case, adding a test for a real-world CPE quirk, improving the web UI, or tightening
documentation, pull requests and bug reports are welcome.

## Development Environment

### Option 1: Nix dev shell (recommended)

Everything is pinned in [`flake.nix`](flake.nix) — the Rust toolchain, `cargo-leptos`, `sqlx-cli`,
`cargo-nextest`, `cargo-llvm-cov`, `cargo-deny`, `just`, PostgreSQL 17 + TimescaleDB, `mosquitto`, `protobuf`, and
the third-party interoperability clients (`SimulaTR69` and `obuspa`).

```bash
nix develop        # or: direnv allow
just db-up         # starts project-local Postgres + TimescaleDB on port 5433
just check         # runs the full CI verification suite
```

### Option 2: Local toolchain without Nix

Install:

- Rust toolchain matching [`rust-toolchain.toml`](rust-toolchain.toml) plus target `wasm32-unknown-unknown`
- PostgreSQL 15+ with the TimescaleDB extension (`DATABASE_URL=postgres://ferroacs:ferroacs@localhost:5433/ferroacs`)
- `sqlx-cli`, `cargo-nextest`, `cargo-llvm-cov`, `cargo-deny`, `cargo-leptos`, `just`, and `mosquitto` (for MQTT integration tests)

## Useful Commands

| Command | Purpose |
|---------|---------|
| `just run` | Build and run server + UI on `http://127.0.0.1:8081` (`admin` / `admin-dev`) |
| `just dev` | Watch mode via `cargo leptos watch` |
| `just seed 50` | Run 50 simulated TR-069 CPEs against your local dev server |
| `just check` | Format check, native + `wasm32` clippy (`-D warnings`), workspace `nextest` with coverage, `sqlx prepare --check`, `cargo deny check` |
| `just coverage` | Tests with coverage; fails below the line coverage set in [`scripts/coverage.sh`](scripts/coverage.sh). `just coverage --html` writes a report to `target/llvm-cov/html` |
| `just prepare` | Refresh `.sqlx/` offline query metadata after editing SQL or migrations |
| `just oidc-up` | The compose stack with OIDC login against a mock identity provider ([`config/docker-oidc.toml`](config/docker-oidc.toml); `just oidc-down` stops it) |
| `just e2e-oidc` | Start [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) in docker and run the OIDC tests against it |
| `just interop` | Run live interoperability tests against SimulaTR69 (CWMP) and OB-USP-Agent (USP WS & MQTT 5) |
| `just loadtest` | Run the 1M-device sustained + 10× burst benchmark ([`design/PERFORMANCE.md`](design/PERFORMANCE.md)) |

## Engineering Standards & Conventions

Please read the Architecture Decision Records in [`design/adr/`](design/adr/) before making major
structural changes. Key invariants enforced across the workspace:

- **No `unsafe` code** (`unsafe_code = "forbid"` in [`Cargo.toml`](Cargo.toml)).
- **No panicking shortcuts in library/binary crates:** `unwrap()`, `expect()`, `panic!()`, `todo!()`,
  and `unimplemented!()` are denied by workspace Clippy lints (`clippy::pedantic` is enabled).
  Integration tests may opt out at crate level.
- **Stateless server nodes:** All session, job, lease, and USP E2E session state lives in
  PostgreSQL. Do not add in-process distributed caches or node-affinity assumptions.
- **Standards first:** Verify TR-069 (CWMP), TR-111, TR-181, and TR-369 (USP) behaviour against
  the Broadband Forum specifications. Document any intentional quirk or deviation in
  [`design/PARITY.md`](design/PARITY.md).
- **Compile-time checked SQL:** Whenever you add or edit a `sqlx::query!` / `query_as!` call or
  migration, run `just prepare` and commit the updated `.sqlx/` files.
- **WASM compatibility:** Shared API types in `ferroacs-model` and UI code in `ferroacs-ui` must
  compile cleanly for `wasm32-unknown-unknown`.
- **Clean dependency audit:** New dependencies must pass `cargo deny check` (advisories, licenses,
  bans).

## Pull Request Process

1. Fork the repository and create a descriptive branch off `master`.
2. Keep commits focused and well-scoped.
3. Add unit, golden, property, or end-to-end tests covering your change.
4. Run `just check` locally and confirm everything passes with zero warnings. If your change
   touches CWMP or USP protocol handling, also run `just interop` when possible.
5. Open a pull request using the PR template and link any related issues.

## Licensing & AI-Assisted Contributions

By contributing to ferroacs, you agree that your contributions will be dual-licensed under
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at the user's option.

AI-assisted contributions are welcome provided you understand, review, and test every line you
submit, and disclose significant AI assistance in your pull request description when appropriate.

## Code of Conduct

All contributors and maintainers are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
