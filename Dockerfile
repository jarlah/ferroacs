# syntax=docker/dockerfile:1
# ferroacs: one binary + the compiled UI. Build: `docker build -t ferroacs .`

FROM rust:1-bookworm AS chef
# The image's toolchain throughout. `rust-toolchain.toml` would otherwise switch to a newly
# downloaded one, also halfway through cooking, where `cargo chef cook` writes the file out.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown \
 && curl -fsSL https://github.com/LukeMathWalker/cargo-chef/releases/download/v0.1.78/cargo-chef-x86_64-unknown-linux-gnu.tar.xz \
    | tar -xJ --strip-components=1 -C /usr/local/cargo/bin cargo-chef-x86_64-unknown-linux-gnu/cargo-chef \
 && curl -fsSL https://github.com/leptos-rs/cargo-leptos/releases/download/v0.3.11/cargo-leptos-x86_64-unknown-linux-gnu.tar.gz \
    | tar -xz --strip-components=1 -C /usr/local/cargo/bin \
 && curl -fsSL https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.130/wasm-bindgen-0.2.130-x86_64-unknown-linux-musl.tar.gz \
    | tar -xz --strip-components=1 -C /usr/local/cargo/bin wasm-bindgen-0.2.130-x86_64-unknown-linux-musl/wasm-bindgen

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# The dependencies alone, so that CI can cache them without the rest of the build. They are
# rebuilt only when Cargo.toml / Cargo.lock change. Cargo reuses them only if they are built the
# way the next stage builds them: one `cook` for each of its builds, with the same packages and
# features.
FROM chef AS deps
ENV SQLX_OFFLINE=true
COPY --from=planner /src/recipe.json recipe.json
# The server, the CLI with the simulator, and the WASM frontend, which cargo-leptos builds in
# CARGO_TARGET_DIR=target/front.
RUN cargo chef cook --release --recipe-path recipe.json \
      --package ferroacs-server --no-default-features --features ui \
 && cargo chef cook --release --recipe-path recipe.json \
      --package ferroacs-cli --package ferroacs-sim \
 && CARGO_TARGET_DIR=target/front cargo chef cook --profile wasm-release \
      --target wasm32-unknown-unknown --recipe-path recipe.json \
      --package ferroacs-ui --no-default-features --features hydrate

FROM deps AS build
COPY . .
# Queries are checked against the committed .sqlx metadata; no database at build time.
RUN cargo leptos build --release \
 && cp target/release/ferroacs-server /ferroacs-server \
 && cargo build --release -p ferroacs-cli -p ferroacs-sim \
 && cp target/release/ferroacs target/release/ferroacs-sim / \
 && cp -r target/site /site

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /app ferroacs && mkdir -p /app/spool && chown ferroacs /app/spool
COPY --from=build /ferroacs-server /ferroacs /ferroacs-sim /usr/local/bin/
COPY --from=build /site /app/site
COPY config/docker.toml /app/ferroacs.toml
USER ferroacs
WORKDIR /app
ENV FERROACS_CONFIG=/app/ferroacs.toml RUST_LOG=info,sqlx=warn
EXPOSE 8080 3478/udp 5514/udp
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s CMD ["curl", "-fsS", "http://127.0.0.1:8080/readyz"]
CMD ["ferroacs-server"]
