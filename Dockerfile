FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p soc-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/soc-server /usr/local/bin/soc-server
COPY LICENSE /usr/share/doc/rust-soc/LICENSE
COPY config/soc.docker.toml /etc/soc/soc.toml
VOLUME /var/lib/soc
EXPOSE 8080 5514/udp
ENTRYPOINT ["soc-server", "--config", "/etc/soc/soc.toml"]
