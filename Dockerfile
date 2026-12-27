# Multi-stage build for the standalone Rust Shiro Relay server.
FROM rust:1-slim-bookworm AS builder

WORKDIR /app
COPY server/Cargo.toml server/Cargo.lock* ./
COPY server/src ./src

RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home shiro

COPY --from=builder /app/target/release/shiro-relay /usr/local/bin/shiro-relay

USER shiro
ENV HOST=0.0.0.0
ENV PORT=8787
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/shiro-relay"]
