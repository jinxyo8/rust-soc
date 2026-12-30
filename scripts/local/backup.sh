#!/usr/bin/env bash
# Backs up the data volume of the on-demand checks (docs/local-on-demand.md)
# and restores it into a NEW one. It never writes to an existing volume.
# 備份按需檢查的資料磁碟區（docs/local-on-demand.md），並還原到「新的」磁碟區；絕不寫入既有磁碟區。
#
#   scripts/local/backup.sh save  [FILE]           stop, copy, start again / 停止、複製、再啟動
#   scripts/local/backup.sh check FILE             restore into a throwaway volume, compare, start, remove
#                                                  還原到暫用磁碟區、比對、啟動，然後移除
#   scripts/local/backup.sh restore FILE PROJECT   restore into the volume of a new project
#                                                  還原到新專案的磁碟區
#
# SOC_PROJECT names the project to back up (default rust-soc-pilot);
# SOC_CHECK_PORT the port `check` uses on 127.0.0.1 (default 18081).
# SOC_MASTER_KEY must be the key the data was written with. The key is not in
# the backup: keep it apart, a backup without it is of no use.
# SOC_PROJECT 指定要備份的專案（預設 rust-soc-pilot）；SOC_CHECK_PORT 為 check 使用的連接埠
# （預設 18081）。SOC_MASTER_KEY 必須是寫入資料時的金鑰。備份不含金鑰：請另外保存，沒有金鑰的備份無法使用。
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077

say() { printf '%s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '6,11p' "$0" | cut -c3- >&2; exit 2; }
dc() { local p="$1"; shift; docker compose -p "$p" -f compose.local.yaml "$@"; }
# Tells two keys apart without telling either.
key_id() { printf 'rust-soc backup %s' "$SOC_MASTER_KEY" | openssl dgst -sha256 | sed 's/.* //' | cut -c1-16; }
# tar inside the image, as root, on the project's volume. Reads no terminal.
in_volume() { local p="$1"; shift; dc "$p" run --rm --no-deps -T --entrypoint "$1" soc "${@:2}"; }

save() {
  local project="${SOC_PROJECT:-rust-soc-pilot}" file="${1:-}" was
  [ -n "$file" ] || { mkdir -p backups; file="backups/$project-$(date +%Y%m%d-%H%M%S).tgz"; }
  [ ! -e "$file" ] || die "$file exists already"
  docker volume inspect "${project}_soc-pilot-data" >/dev/null 2>&1 || die "project $project has no data volume"
  was="$(dc "$project" ps -q --status running soc)"
  # Copied while stopped, so no file changes halfway.
  dc "$project" stop soc
  if [ -n "$was" ]; then trap 'dc "'"$project"'" start soc' EXIT; fi
  in_volume "$project" tar -C /var/lib/soc --numeric-owner -czf - . < /dev/null > "$file.part"
  gzip -t "$file.part"
  key_id > "$file.key-id"
  mv "$file.part" "$file"
  say "Saved $file ($(wc -c < "$file" | tr -d ' ') bytes). Try it: scripts/local/backup.sh check $file
$file.key-id only tells whether a key is the right one; keep it beside the backup."
}

restore() {
  local file="$1" project="$2"
  [ -s "$file" ] || die "no backup at $file"
  gzip -t "$file" || die "$file is damaged"
  if [ ! -e "$file.key-id" ]; then
    say "NOTE: no $file.key-id, so whether this is the right SOC_MASTER_KEY is not checked."
  elif [ "$(cat "$file.key-id")" != "$(key_id)" ]; then
    die "SOC_MASTER_KEY is not the key this backup was written with"
  fi
  if docker volume inspect "${project}_soc-pilot-data" >/dev/null 2>&1; then
    die "project $project has a data volume already; name a new project"
  fi
  in_volume "$project" tar -C /var/lib/soc --numeric-owner -xzf - < "$file"
  # Every file as it is in the backup.
  in_volume "$project" tar -C /var/lib/soc --numeric-owner -dzf - < "$file" || die "the restored files differ from the backup"
  say "Restored into the volume ${project}_soc-pilot-data; every file matches."
}

check() {
  local file="$1" port="${SOC_CHECK_PORT:-18081}" up=""
  # Global: the trap runs after this function is gone.
  tmp="rust-soc-restore-check-$$"
  # Removes this throwaway project only.
  trap 'dc "$tmp" down -v >/dev/null 2>&1' EXIT
  restore "$file" "$tmp"
  SOC_LOCAL_PORT="$port" dc "$tmp" up -d
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; then up=1; break; fi
    sleep 1
  done
  if [ -z "$up" ]; then
    dc "$tmp" logs --no-color --tail 20 soc >&2
    die "the restored server does not start"
  fi
  say "PASS: the backup restores, every file matches, the key is the right one, and the server starts."
}

[ -n "${SOC_MASTER_KEY:-}" ] || die "set SOC_MASTER_KEY, see docs/local-on-demand.md"
case "${1:-}" in
  save) [ $# -le 2 ] || usage; save "${2:-}" ;;
  check) [ $# -eq 2 ] || usage; check "$2" ;;
  restore) [ $# -eq 3 ] || usage; restore "$2" "$3" ;;
  *) usage ;;
esac
