# Dependencies are built in their own layer (cargo-chef), so a change to
# rust-soc's code rebuilds only the workspace crates when the layer is cached.
# 依赖在单独的层中构建（cargo-chef），层被缓存时，修改 rust-soc 代码只需重新构建工作区内的 crate。
FROM rust:1-bookworm AS chef
RUN cargo install cargo-chef --locked --version 0.1.78
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release -p soc-server --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked -p soc-server
# The release workflow generates the notices with cargo-about before building.
RUN test -f THIRD-PARTY-LICENSES.md || echo "Generate with: cargo about generate about.hbs" > THIRD-PARTY-LICENSES.md

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/soc-server /usr/local/bin/soc-server
COPY LICENSE /usr/share/doc/rust-soc/LICENSE
COPY --from=build /src/THIRD-PARTY-LICENSES.md /usr/share/doc/rust-soc/THIRD-PARTY-LICENSES.md
COPY config/soc.docker.toml /etc/soc/soc.toml
VOLUME /var/lib/soc
EXPOSE 8080 5514/udp
ENTRYPOINT ["soc-server", "--config", "/etc/soc/soc.toml"]
