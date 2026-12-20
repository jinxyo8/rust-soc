#!/bin/sh
# Prints audit watches (key rust-soc-cred) on the credential files of every
# account with a home folder, for /etc/audit/rules.d/rust-soc-cred.rules.
# 為每個有家目錄的帳號印出憑證檔的稽核監看規則（標籤 rust-soc-cred），
# 可寫入 /etc/audit/rules.d/rust-soc-cred.rules。
#
#   sh agent-cred-watches.sh > /etc/audit/rules.d/rust-soc-cred.rules
#   augenrules --load
#
# A watched file need not exist yet, but its folder must: lines for missing
# folders are left out, so run it again after new accounts log in.
# 被監看的檔案可以還不存在，但資料夾必須存在：缺少的資料夾會略過，
# 新帳號登入後請再執行一次。
set -eu

FILES='.aws/credentials .aws/config .ssh/id_rsa .ssh/id_ecdsa .ssh/id_ed25519
.config/gcloud/credentials.db .config/gcloud/application_default_credentials.json
.azure/msal_token_cache.json .docker/config.json .kube/config .netrc
.git-credentials .npmrc .pypirc .config/gh/hosts.yml .claude/.credentials.json
.codex/auth.json .gemini/oauth_creds.json'

awk -F: '$3 == 0 || $3 >= 1000 { print $6 }' /etc/passwd | sort -u | while read -r home; do
    case "$home" in
        "" | / | /nonexistent | /dev/null) continue ;;
    esac
    for f in $FILES; do
        dir=$(dirname "$home/$f")
        [ -d "$dir" ] && echo "-w $home/$f -p r -k rust-soc-cred"
    done
done
exit 0
