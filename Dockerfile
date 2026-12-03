# deadhop payment service. Build context: server/.
FROM rust:1.99-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
COPY src ./src
# Cargo.toml names the BDD runner as a test target; the manifest does not parse without it.
COPY tests/bdd.rs ./tests/bdd.rs
RUN cargo build --release --locked --bin deadhop \
 && strip target/release/deadhop

FROM debian:trixie-slim
# The service needs no system certificates (relay TLS uses the bundled
# webpki roots; Electrum TLS is pinned or checked against the same roots).
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin deadhop \
 && install -d -o deadhop -g deadhop -m 0700 /data \
 && install -d -o deadhop -g deadhop -m 0755 /public \
 && install -d -o deadhop -g deadhop -m 0700 /wallet \
 && install -d -o deadhop -g deadhop -m 0755 /wallet-public \
 && install -d -o deadhop -g deadhop -m 0755 /wallet-scan
COPY --from=build /src/target/release/deadhop /usr/local/bin/deadhop
COPY --chmod=0755 entrypoint.sh /usr/local/bin/deadhop-entrypoint
USER deadhop
ENV DEADHOP_DATA_DIR=/data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/deadhop-entrypoint"]
