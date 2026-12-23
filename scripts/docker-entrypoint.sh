#!/bin/sh
# Container entry point: runs soc-server as the user "soc", not as root.
# The container starts as root only to hand over the data volume: images up to
# 0.6 ran as root, and their files must stay readable after an upgrade.
# SOC_RUN_AS_ROOT=1 keeps the old behaviour (a config or rule file that only
# root can read). With `user:` set in compose, that user is kept.
# 容器進入點：以使用者 "soc" 而非 root 執行 soc-server。容器以 root 啟動只為了移交資料
# 磁碟區的擁有權（0.6 以前的映像以 root 執行，升級後檔案仍須可讀）。
# SOC_RUN_AS_ROOT=1 保留舊行為；在 compose 設定 `user:` 時沿用該使用者。
set -eu

data=/var/lib/soc
if [ "$(id -u)" = 0 ] && [ "${SOC_RUN_AS_ROOT:-}" != 1 ]; then
    find "$data" ! -user soc -exec chown -h soc:soc {} +
    exec setpriv --reuid=soc --regid=soc --clear-groups --no-new-privs \
        env HOME="$data" soc-server "$@"
fi
exec soc-server "$@"
