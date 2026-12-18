# Fumbo OAST self-host. Build from the fumbo repo root:
#   docker build -f deploy/oast/Dockerfile -t fumbo-oast .
FROM rust:1 AS build
WORKDIR /src
COPY . .
RUN cargo build --release
FROM debian:bookworm-slim
COPY --from=build /src/target/release/fumbo /usr/local/bin/fumbo
VOLUME /data
EXPOSE 80 53/udp 25
# Set FUMBO_OAST_AUTH_TOKEN in the environment. It protects the
# management endpoints (mint token, list interactions).
ENTRYPOINT ["fumbo", "--project", "/data/oast.fumbo", "oast", "serve", "--http-addr", "0.0.0.0:80", "--dns-addr", "0.0.0.0:53", "--smtp-addr", "0.0.0.0:25", "--domain", "oast.example.com"]
