# OhMyRASP host daemon — multi-stage build.
# rustls (no OpenSSL) keeps the runtime image minimal; ca-certificates are
# included only for the cloud HTTPS uplink.
FROM rust:1.100.1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/ohmyrasp-daemon

FROM debian:13-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system ohmyrasp \
    && useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/ohmyrasp --shell /usr/sbin/nologin ohmyrasp \
    && install -d -m 0750 -o 10001 -g 10001 /var/lib/ohmyrasp /run/ohmyrasp
COPY --from=build /src/target/release/ohmyrasp-daemon /usr/local/bin/ohmyrasp-daemon
USER ohmyrasp
# Console default; override the bind with --console-bind or --console-unix-socket.
EXPOSE 7070
ENTRYPOINT ["/usr/local/bin/ohmyrasp-daemon"]
