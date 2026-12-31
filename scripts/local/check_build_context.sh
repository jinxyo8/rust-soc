#!/usr/bin/env bash
# Checks that credentials cannot reach an image layer: copies .dockerignore
# to an empty folder, plants made-up secrets there, and lists what a build
# would receive. Needs docker with buildx; pulls no image.
# 檢查憑證不會進入映像檔層：把 .dockerignore 複製到空資料夾、放入虛構的機密檔案，
# 再列出建置時實際會收到的檔案。需要 docker（含 buildx），不會下載任何映像檔。
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/ctx" "$tmp/out"
cp "$root/.dockerignore" "$tmp/ctx/"
cd "$tmp/ctx"

secret="synthetic-secret-$$"
hidden=(
  .env .env.local deploy/prod.env .envrc
  .aws/credentials .config/gcloud/application_default_credentials.json .kube/config
  .ssh/id_ed25519 .docker/config.json .netrc id_rsa
  certs/server.pem certs/server.key certs/client.p12
  my-credentials.json gcp-service-account.json secrets.json
  data/master.key data/secrets.json private/adapter.toml backups/soc.tgz
  config/pilot.private.toml compose.local.yaml
  .git/config .git/logs/HEAD .git/objects/ab/cdef .git/refs/remotes/origin/main
)
kept=(Cargo.toml crates/soc-api/src/lib.rs config/soc.docker.toml scripts/docker-entrypoint.sh
  .git/HEAD .git/packed-refs .git/refs/heads/main)
for f in "${hidden[@]}" "${kept[@]}"; do
  mkdir -p "$(dirname "$f")"
  echo "$secret" > "$f"
done

printf 'FROM scratch\nCOPY . /\n' |
  docker buildx build --quiet --file - --output "type=local,dest=$tmp/out" . >/dev/null

bad=0
for f in "${hidden[@]}"; do
  [ ! -e "$tmp/out/$f" ] || { echo "FAIL: $f reaches the build"; bad=1; }
done
for f in "${kept[@]}"; do
  [ -e "$tmp/out/$f" ] || { echo "FAIL: $f is needed by the build but excluded"; bad=1; }
done
extra=$(grep -rl "$secret" "$tmp/out" | wc -l)
[ "$extra" -eq "${#kept[@]}" ] || { echo "FAIL: $extra files hold the secret, expected ${#kept[@]}"; bad=1; }
[ "$bad" -eq 0 ] || exit 1
echo "PASS: ${#hidden[@]} planted files stay out of the build, ${#kept[@]} source files get in"
