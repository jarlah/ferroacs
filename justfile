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

# Run the server with the Leptos UI (watch mode)
dev: db-up
    cargo leptos watch

# Build the server + UI in release mode
build:
    cargo leptos build --release

# Everything CI runs. Must pass from a clean clone inside `nix develop`.
check: db-up
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p ferroacs-ui --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
    cargo nextest run --workspace --no-fail-fast
    cargo sqlx prepare --workspace --check -- --all-targets
    cargo deny check

# Regenerate sqlx offline metadata (.sqlx/)
prepare: db-up
    cargo sqlx prepare --workspace -- --all-targets

# Regenerate USP protobuf code (committed)
proto:
    cargo run -p ferroacs-usp --example gen_proto --features gen

# Sustained + burst load test (see docs/PERFORMANCE.md)
loadtest devices="1000000" rate="116" burst="1160" duration="300": db-up
    cargo build --release -p ferroacs-server -p ferroacs-sim
    ./scripts/loadtest.sh {{devices}} {{rate}} {{burst}} {{duration}}
