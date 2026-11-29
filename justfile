set shell := ["bash", "-euo", "pipefail", "-c"]

migrations := "crates/ferroacs-storage/migrations"

default:
    @just --list

# Start the project-local PostgreSQL + TimescaleDB (port $PGPORT, data in .pgdata/)
db-up:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ ! -f "$PGDATA/PG_VERSION" ]; then
      initdb -D "$PGDATA" -U postgres --auth=trust --no-locale -E UTF8 >/dev/null
      cat >> "$PGDATA/postgresql.conf" <<CONF
    shared_preload_libraries = 'timescaledb'
    listen_addresses = 'localhost'
    port = $PGPORT
    unix_socket_directories = '$PGDATA'
    max_connections = 400
    shared_buffers = 1GB
    synchronous_commit = off
    timescaledb.telemetry_level = off
    timescaledb.license = 'timescale'
    CONF
    fi
    if ! pg_ctl -D "$PGDATA" status >/dev/null 2>&1; then
      pg_ctl -D "$PGDATA" -l "$PGDATA/server.log" -w start >/dev/null
    fi
    if ! psql -U postgres -d postgres -tAc "select 1 from pg_roles where rolname='ferroacs'" | grep -q 1; then
      psql -U postgres -d postgres -qc "create role ferroacs superuser login password 'ferroacs'"
    fi
    if ! psql -U postgres -d postgres -tAc "select 1 from pg_database where datname='ferroacs'" | grep -q 1; then
      createdb -U postgres -O ferroacs ferroacs
    fi
    sqlx migrate run --source {{migrations}}
    echo "postgres ready on port $PGPORT ($DATABASE_URL)"

# Stop the local database
db-down:
    pg_ctl -D "$PGDATA" stop -m fast || true

# Drop and recreate the database, then apply migrations
db-reset: db-up
    sqlx database drop -y
    sqlx database create
    sqlx migrate run --source {{migrations}}

# Create the `ferroacs_dev` database used by `just run` / `just dev` (separate from tests)
dev-db: db-up
    @psql -U postgres -d postgres -tAc "select 1 from pg_database where datname='ferroacs_dev'" | grep -q 1 \
      || createdb -U postgres -O ferroacs ferroacs_dev

# Wipe the dev database (devices, users, jobs); the next `just run` starts fresh
dev-reset: db-up
    dropdb -U postgres --if-exists --force ferroacs_dev

# Build and run the server + UI locally on http://127.0.0.1:8081 (login admin / admin-dev)
run: dev-db
    cargo leptos build
    @echo "ferroacs on http://127.0.0.1:8081  (user admin, password admin-dev; CPEs: http://127.0.0.1:8081/cwmp)"
    FERROACS_ADMIN_PASSWORD=admin-dev ./target/debug/ferroacs-server --config config/dev.toml

# Like `run`, but rebuilds and restarts on every source change
dev: dev-db
    FERROACS_CONFIG=config/dev.toml FERROACS_ADMIN_PASSWORD=admin-dev cargo leptos watch

# Simulate `n` TR-069 devices against a running local server (`just run` in another terminal)
seed n="50":
    cargo run -q --release -p ferroacs-sim -- load --acs http://127.0.0.1:8081/cwmp --devices {{n}} --rate 50 --duration 3

# Build the server + UI in release mode
build:
    cargo leptos build --release

# The compose stack with OIDC login against a mock identity provider (config/docker-oidc.toml)
oidc-up:
    FERROACS_CONFIG_FILE=./config/docker-oidc.toml \
      docker compose -f docker-compose.yml -f docker-compose.oidc.yml --profile oidc up -d --build

# Stop the stack started by `oidc-up`
oidc-down:
    docker compose -f docker-compose.yml -f docker-compose.oidc.yml --profile oidc down

# The OIDC tests against the mock identity provider (starts only that, and leaves it running)
e2e-oidc: db-up
    #!/usr/bin/env bash
    set -euo pipefail
    url="http://localhost:${FERROACS_OIDC_PORT:-8180}"
    docker compose --profile oidc up -d mock-oauth2
    curl -fsS -o /dev/null --retry 60 --retry-delay 1 --retry-all-errors \
      "$url/ready/.well-known/openid-configuration"
    FERROACS_E2E_OIDC_URL="$url" cargo nextest run -p ferroacs-server --test e2e oidc::

# Everything CI runs. Must pass from a clean clone inside `nix develop`.
check: db-up
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p ferroacs-ui --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
    ./scripts/coverage.sh
    cargo sqlx prepare --workspace --check -- --all-targets
    cargo deny check

# Tests with coverage, failing below the required percentage (`just coverage --html` for a report)
coverage *flags: db-up
    ./scripts/coverage.sh {{flags}}

# Regenerate sqlx offline metadata (.sqlx/)
prepare: db-up
    cargo sqlx prepare --workspace -- --all-targets

# Regenerate USP protobuf code (committed)
proto:
    cargo run -p ferroacs-usp --example gen_proto --features gen

# Re-encode the hand-written USP agent fixtures with protoc, then refresh the golden snapshots
usp-golden:
    crates/ferroacs-usp/tests/golden/encode.sh
    UPDATE_GOLDEN=1 cargo test -q -p ferroacs-usp --test golden

# Interop suite: SimulaTR69 (CWMP) and OB-USP-Agent (USP) against a real server (ADR-0015)
interop: db-up
    ./scripts/interop.sh

# Sustained + burst load test (see design/PERFORMANCE.md)
loadtest devices="1000000" rate="116" burst="1160" duration="300": db-up
    cargo build --release -p ferroacs-server -p ferroacs-sim
    ./scripts/loadtest.sh {{devices}} {{rate}} {{burst}} {{duration}}

# Preview unreleased changelog entries using git-cliff
changelog:
    git-cliff --unreleased --strip header

# Cut a release: bump version, update CHANGELOG.md, commit, tag, and push
# Examples: `just release 0.1.0 --dry-run`, `just release 0.1.0 --edit`
release version *flags:
    ./scripts/release.sh {{version}} {{flags}}
