# syntax=docker/dockerfile:1
# ferroacs: one binary + the compiled UI. Build: `docker build -t ferroacs .`

FROM rust:1-bookworm AS build
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown \
 && curl -fsSL https://github.com/leptos-rs/cargo-leptos/releases/download/v0.3.11/cargo-leptos-x86_64-unknown-linux-gnu.tar.gz \
    | tar -xz --strip-components=1 -C /usr/local/cargo/bin \
 && cargo install --locked wasm-bindgen-cli --version 0.2.130
COPY . .
# Queries are checked against the committed .sqlx metadata; no database at build time.
ENV SQLX_OFFLINE=true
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
