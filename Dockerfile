# Dependencies are built in their own layer (cargo-chef), so a change to
# rust-soc's code rebuilds only the workspace crates when the layer is cached.
# 依赖在单独的层中构建（cargo-chef），层被缓存时，修改 rust-soc 代码只需重新构建工作区内的 crate。
#
# The toolchain file comes first, and the toolchain it names is installed here,
# so the dependencies and the workspace crates are compiled by the same
# compiler. Without this, `COPY . .` brings the file in after the dependency
# layer, rustup installs a newer stable, and every dependency is compiled again.
# 工具链文件最先复制，并在这里安装它指定的工具链，使依赖和工作区 crate 由同一个编译器编译。
# 否则 `COPY . .` 会在依赖层之后才带入该文件，rustup 安装更新的 stable，所有依赖都会重新编译。
# Base images are pinned by digest: a tag can be moved to another image.
# Dependabot (.github/dependabot.yml) proposes newer ones, which bring the
# distribution's security fixes.
# 基底映像以摘要固定：標籤可能被改指向其他映像。Dependabot 會提議更新，帶來發行版的安全修補。
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS chef
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup toolchain install
RUN cargo install cargo-chef --locked --version 0.1.78

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked -p soc-server --recipe-path recipe.json
COPY . .
# The commit shown in the web page. Empty: read from the few files of .git that
# .dockerignore lets in, or "unknown" without them. After the dependency layer,
# so a new commit does not build the dependencies again.
# 網頁上顯示的提交。留空時讀取 .dockerignore 放行的少數 .git 檔案，沒有這些檔案則為「未知」。
# 置於依賴層之後，因此新的提交不會重新編譯依賴。
ARG SOC_BUILD_COMMIT=
RUN SOC_BUILD_COMMIT="$SOC_BUILD_COMMIT" cargo build --release --locked -p soc-server
# The release workflow generates the notices with cargo-about before building.
RUN test -f THIRD-PARTY-LICENSES.md || echo "Generate with: cargo about generate about.hbs" > THIRD-PARTY-LICENSES.md

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --user-group --no-create-home --home-dir /var/lib/soc soc \
 && install -d -o soc -g soc -m 700 /var/lib/soc \
 && install -d -m 755 /etc/soc
COPY --from=build /src/target/release/soc-server /usr/local/bin/soc-server
COPY LICENSE /usr/share/doc/rust-soc/LICENSE
COPY --from=build /src/THIRD-PARTY-LICENSES.md /usr/share/doc/rust-soc/THIRD-PARTY-LICENSES.md
# /etc/soc is made above: COPY would give a new folder the file's mode, 644,
# and only root could look into it.
# /etc/soc 已在上方建立：否則 COPY 會讓新資料夾沿用檔案的 644 權限，只有 root 能進入。
COPY --chmod=644 config/soc.docker.toml /etc/soc/soc.toml
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
VOLUME /var/lib/soc
EXPOSE 8080 5514/udp
# Starts as root to hand over the data volume, then runs as the user "soc".
# 以 root 啟動以移交資料磁碟區，隨後以使用者 "soc" 執行。
ENTRYPOINT ["docker-entrypoint.sh", "--config", "/etc/soc/soc.toml"]
