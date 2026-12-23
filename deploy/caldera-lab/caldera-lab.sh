#!/usr/bin/env bash
# Caldera lab for rust-soc on one fresh Linux host (Ubuntu 22.04+/Debian 12+,
# x86_64 or arm64). See deploy/caldera-lab/README.md and docs/caldera-lab.md.
# 在一台全新 Linux 主機上建立 rust-soc 的 Caldera 實驗環境，說明見 README.md。
#
#   sudo ./caldera-lab.sh install            # everything / 全部安裝
#   sudo ./caldera-lab.sh status
#   sudo ./caldera-lab.sh operation Discovery # start an operation / 開始演練
#   sudo ./caldera-lab.sh score <operation-id>
#   sudo ./caldera-lab.sh remove-agent       # after the run / 演練後移除代理
#   sudo ./caldera-lab.sh uninstall [--purge]
#
# Settings come from the environment (or LAB_DIR/lab.conf once installed).
# 設定來自環境變數（安裝後保存在 LAB_DIR/lab.conf）。
set -euo pipefail

LAB_DIR="${LAB_DIR:-/opt/caldera-lab}"
CONF="$LAB_DIR/lab.conf"
# shellcheck disable=SC1090
[ -f "$CONF" ] && . "$CONF"

SOC_VERSION="${SOC_VERSION:-v0.6.0}"           # rust-soc release tag / 版本
SOC_REPO="${SOC_REPO:-jinxyo8/rust-soc}"
SOC_URL="${SOC_URL:-}"                         # empty: run rust-soc here / 空值：在本機執行 rust-soc
SOC_AUDIT_TOKEN="${SOC_AUDIT_TOKEN:-}"         # remote rust-soc: token of its "audit" source
SOC_AUTH_TOKEN="${SOC_AUTH_TOKEN:-}"           # remote rust-soc: token of its "auth" source
GREPTIME_IMAGE="${GREPTIME_IMAGE:-greptime/greptimedb:v1.3.1}"
CALDERA_VERSION="${CALDERA_VERSION:-5.3.0}"
CALDERA_REPO="${CALDERA_REPO:-https://github.com/apache/caldera.git}"
CALDERA_GROUP="${CALDERA_GROUP:-red}"
TARGET_MODE="${TARGET_MODE:-host}"             # host | container | none
AGENT_IMAGE="${AGENT_IMAGE:-ubuntu:24.04}"     # runs soc-agent (needs glibc 2.38+)

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo) / 請以 root 執行"; }
compose() { docker compose --project-directory "$LAB_DIR" -f "$LAB_DIR/docker-compose.yml" "$@"; }
local_soc() { [ -z "$SOC_URL" ]; }
rand_hex() { openssl rand -hex "$1"; }

arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo amd64 ;;
    aarch64 | arm64) echo arm64 ;;
    *) die "unsupported CPU $(uname -m) / 不支援的 CPU" ;;
  esac
}
rust_target() { [ "$(arch)" = arm64 ] && echo aarch64-unknown-linux-gnu || echo x86_64-unknown-linux-gnu; }

save_conf() {
  umask 077
  cat >"$CONF" <<EOF
# Written by caldera-lab.sh install. Holds no secrets.
SOC_VERSION="$SOC_VERSION"
SOC_REPO="$SOC_REPO"
SOC_URL="$SOC_URL"
CALDERA_VERSION="$CALDERA_VERSION"
CALDERA_GROUP="$CALDERA_GROUP"
TARGET_MODE="$TARGET_MODE"
EOF
}

# --- checks -----------------------------------------------------------------

preflight() {
  need_root
  command -v apt-get >/dev/null || die "only apt-based systems (Ubuntu, Debian) are supported / 只支援 Ubuntu、Debian"
  arch >/dev/null
  case "$TARGET_MODE" in host | container | none) ;; *) die "TARGET_MODE must be host, container or none" ;; esac
  if [ -n "$SOC_URL" ]; then
    [ -n "$SOC_AUDIT_TOKEN" ] || die "SOC_URL is set: also set SOC_AUDIT_TOKEN (and SOC_AUTH_TOKEN) / 請設定 SOC_AUDIT_TOKEN"
    case "$SOC_URL" in https://*) ;; *) die "SOC_URL must be https:// for a remote rust-soc / 遠端 rust-soc 必須使用 https://" ;; esac
  fi
  local free_gb
  free_gb=$(df -Pk / | awk 'NR==2 {print int($4/1048576)}')
  [ "$free_gb" -ge 8 ] || warn "only ${free_gb} GB free on /; the Caldera image build needs about 6 GB / 可用空間不足"
}

# --- packages ----------------------------------------------------------------

install_packages() {
  log "Installing packages / 安裝套件"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl git openssl python3 auditd rsyslog logrotate >/dev/null
  if ! command -v docker >/dev/null; then
    apt-get install -y -qq docker.io >/dev/null
  fi
  if ! docker compose version >/dev/null 2>&1; then
    apt-get install -y -qq docker-compose-v2 >/dev/null 2>&1 ||
      apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 ||
      die "install the Docker Compose plugin (docker compose) / 請安裝 Docker Compose 外掛"
  fi
  systemctl enable --now docker >/dev/null
  # The scorecard allows 10 s of clock difference. / 評分表允許 10 秒時差。
  timedatectl set-ntp true 2>/dev/null || warn "could not turn on NTP; keep the clock in sync / 請確保時鐘同步"
}

# --- rust-soc release archive (rules, agent, config) --------------------------

fetch_release() {
  local name dir
  name="rust-soc-${SOC_VERSION}-$(rust_target)"
  dir="$LAB_DIR/release"
  if [ -x "$dir/$name/soc-agent" ]; then return; fi
  log "Downloading rust-soc $SOC_VERSION ($(arch)) / 下載 rust-soc"
  rm -rf "$dir" && mkdir -p "$dir"
  local base="https://github.com/$SOC_REPO/releases/download/$SOC_VERSION"
  curl -fsSL -o "$dir/$name.tar.gz" "$base/$name.tar.gz"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS"
  (cd "$dir" && grep " $name.tar.gz\$" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum mismatch / 校驗失敗"
  tar -xzf "$dir/$name.tar.gz" -C "$dir"
}
release_dir() { echo "$LAB_DIR/release/rust-soc-${SOC_VERSION}-$(rust_target)"; }

# --- host logs: auditd and auth ------------------------------------------------

setup_auditd() {
  log "Loading auditd rules (every program start, persistence files) / 載入 auditd 規則"
  install -m 0640 "$(release_dir)/deploy/auditd/rust-soc.rules" /etc/audit/rules.d/rust-soc.rules
  # Let soc-agent (group adm) read the log. / 讓 adm 群組可讀稽核記錄。
  if grep -q '^log_group' /etc/audit/auditd.conf; then
    sed -i 's/^log_group.*/log_group = adm/' /etc/audit/auditd.conf
  else
    echo 'log_group = adm' >>/etc/audit/auditd.conf
  fi
  augenrules --load >/dev/null 2>&1 || true
  systemctl restart auditd 2>/dev/null || service auditd restart
  grep -q rust-soc-exec <<<"$(auditctl -l)" || die "auditd rules did not load / auditd 規則未載入"
}

setup_auth_log() {
  # rust-soc's syslog parser needs <PRI>, which /var/log/auth.log lacks, so
  # rsyslog writes a copy of auth messages in RFC 5424 for soc-agent.
  # syslog 解析器需要 <PRI>，/var/log/auth.log 沒有，因此由 rsyslog 另寫一份 RFC 5424 格式。
  log "Writing auth messages to /var/log/rust-soc/auth.log (RFC 5424) / 設定 auth 記錄"
  local owner=root
  id syslog >/dev/null 2>&1 && owner=syslog
  install -d -m 2750 -o "$owner" -g adm /var/log/rust-soc
  cat >/etc/rsyslog.d/60-rust-soc.conf <<EOF
# rust-soc lab: auth messages with <PRI> for soc-agent (caldera-lab.sh)
auth,authpriv.* action(type="omfile" file="/var/log/rust-soc/auth.log"
                       template="RSYSLOG_SyslogProtocol23Format"
                       fileGroup="adm" fileCreateMode="0640")
EOF
  cat >/etc/logrotate.d/rust-soc-lab <<'EOF'
/var/log/rust-soc/auth.log {
    size 50M
    rotate 3
    missingok
    notifempty
    compress
    delaycompress
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate 2>/dev/null || systemctl kill -s HUP rsyslog.service
    endscript
}
EOF
  systemctl restart rsyslog
}

# --- rust-soc (local) ---------------------------------------------------------

write_soc_config() {
  mkdir -p "$LAB_DIR/soc"
  cp "$(release_dir)/config/soc.docker.toml" "$LAB_DIR/soc/soc.toml"
  cat >>"$LAB_DIR/soc/soc.toml" <<'EOF'

# --- caldera-lab.sh: host logs from soc-agent / 來自 soc-agent 的主機記錄 ---
[[sources]]
name = "audit"
type = "http"
parser = "auditd"
token_secret = "SOC_AUDIT_TOKEN"

[[sources]]
name = "auth"
type = "http"
parser = "syslog"
token_secret = "SOC_AUTH_TOKEN"
EOF
  # The server does not run as root in its container. The file holds no secrets.
  # 伺服器在容器中不以 root 執行；此檔案不含機密。
  chmod 644 "$LAB_DIR/soc/soc.toml"
}

local_secrets() {
  # Generated once, kept in files only root can read. / 只產生一次，只有 root 可讀。
  umask 077
  if [ ! -f "$LAB_DIR/soc/.env" ]; then
    cat >"$LAB_DIR/soc/.env" <<EOF
SOC_API_TOKEN=$(rand_hex 24)
SOC_MASTER_KEY=$(rand_hex 32)
SOC_AI_API_KEY=
EOF
  fi
  # The docker config's "vector" source needs its own token (0.6 and later).
  # docker 配置的 "vector" 資料源需要自己的令牌（0.6 起）。
  grep -q '^SOC_VECTOR_TOKEN=' "$LAB_DIR/soc/.env" \
    || printf 'SOC_VECTOR_TOKEN=%s\n' "$(rand_hex 24)" >>"$LAB_DIR/soc/.env"
  if [ ! -f "$LAB_DIR/agent.env" ]; then
    printf 'SOC_AUDIT_TOKEN=%s\nSOC_AUTH_TOKEN=%s\n' "$(rand_hex 24)" "$(rand_hex 24)" >"$LAB_DIR/agent.env"
  fi
}

remote_secrets() {
  umask 077
  printf 'SOC_AUDIT_TOKEN=%s\nSOC_AUTH_TOKEN=%s\n' "$SOC_AUDIT_TOKEN" "$SOC_AUTH_TOKEN" >"$LAB_DIR/agent.env"
}

store_source_tokens() {
  # Each source gets its own push-only token. / 每個來源有自己的只可推送令牌。
  log "Storing the source tokens in rust-soc's secret store / 儲存來源令牌"
  local name value
  for name in SOC_AUDIT_TOKEN SOC_AUTH_TOKEN; do
    value=$(sed -n "s/^$name=//p" "$LAB_DIR/agent.env")
    compose run --rm -T -e SOC_SECRET_VALUE="$value" soc secret set "$name" >/dev/null
  done
  # First admin for the web UI, with a generated password. / 產生第一個管理員帳號。
  if [ ! -f "$LAB_DIR/soc/admin-password" ]; then
    (umask 077 && rand_hex 12 >"$LAB_DIR/soc/admin-password")
    compose run --rm -T -e SOC_ADMIN_PASSWORD="$(cat "$LAB_DIR/soc/admin-password")" soc create-admin admin >/dev/null
  fi
}

# --- Caldera image --------------------------------------------------------------

build_caldera() {
  if docker image inspect "caldera-lab:$CALDERA_VERSION" >/dev/null 2>&1; then return; fi
  log "Building Caldera $CALDERA_VERSION for $(arch) (10-20 minutes) / 建置 Caldera 映像"
  local src="$LAB_DIR/caldera-src"
  if [ ! -d "$src/caldera" ]; then
    mkdir -p "$src"
    git clone -q --recursive --depth 1 --shallow-submodules --branch "$CALDERA_VERSION" "$CALDERA_REPO" "$src/caldera"
  fi
  cp "$(dirname "$(readlink -f "$0")")/Dockerfile.caldera" "$src/Dockerfile" 2>/dev/null ||
    die "Dockerfile.caldera must sit next to this script / Dockerfile.caldera 必須與腳本放在一起"
  printf 'caldera/.git\ncaldera/**/.git\ncaldera/plugins/magma/node_modules\n' >"$src/.dockerignore"
  docker build -q -t "caldera-lab:$CALDERA_VERSION" "$src" >/dev/null
  docker builder prune -f >/dev/null 2>&1 || true
}

# --- compose file -----------------------------------------------------------------

write_compose() {
  local f="$LAB_DIR/docker-compose.yml" host
  host=$(hostname)
  cat >"$f" <<EOF
# Written by caldera-lab.sh. Every port is on 127.0.0.1 only; use an SSH tunnel.
# 由 caldera-lab.sh 產生。所有連接埠只綁定 127.0.0.1，請用 SSH 通道存取。
name: caldera-lab
services:
  caldera:
    image: caldera-lab:$CALDERA_VERSION
    command: ["--log", "INFO"]
    ports: ["127.0.0.1:8888:8888"]
    volumes:
      - caldera-conf:/usr/src/app/conf     # conf/local.yml: generated logins / 隨機產生的帳密
      - caldera-data:/usr/src/app/data
    networks: [lab]
    restart: unless-stopped

  soc-agent:
    image: $AGENT_IMAGE
    entrypoint: ["/opt/soc-agent/soc-agent", "--config", "/opt/soc-agent/soc-agent.toml"]
    user: "65534:4"          # nobody:adm, reads the audit and auth logs
    network_mode: host
    env_file: ./agent.env
    read_only: true
    volumes:
      - ./soc-agent:/opt/soc-agent:ro
      - /var/log/audit:/var/log/audit:ro
      - /var/log/rust-soc:/var/log/rust-soc:ro
      - /etc/ssl/certs:/etc/ssl/certs:ro
      - soc-agent-state:/var/lib/soc-agent
    restart: unless-stopped
EOF
  if local_soc; then
    cat >>"$f" <<EOF

  greptimedb:
    image: $GREPTIME_IMAGE
    command: standalone start --http-addr 0.0.0.0:4000 --rpc-bind-addr 0.0.0.0:4001 --mysql-addr 0.0.0.0:4002 --postgres-addr 0.0.0.0:4003
    volumes: [greptime-data:/greptimedb_data]
    networks: [soc]
    restart: unless-stopped

  soc:
    image: ghcr.io/$SOC_REPO:$SOC_VERSION
    depends_on: [greptimedb]
    env_file: ./soc/.env
    ports: ["127.0.0.1:8080:8080", "127.0.0.1:5514:5514/udp"]
    volumes:
      - soc-data:/var/lib/soc
      - ./soc/soc.toml:/etc/soc/soc.toml:ro
    networks: [soc]
    restart: unless-stopped
EOF
  fi
  if [ "$TARGET_MODE" = container ]; then
    cat >>"$f" <<EOF

  # Target container. Host auditd records its commands under this machine's
  # name, so it takes the same host name. 目標容器沿用本機名稱。
  target:
    image: ubuntu:22.04
    hostname: $host
    command: ["sleep", "infinity"]
    networks: [lab]
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 512
    mem_limit: 1g
EOF
  fi
  cat >>"$f" <<EOF

networks:
  lab: {}
  soc: {}
volumes:
  caldera-conf: {}
  caldera-data: {}
  soc-agent-state: {}
  soc-data: {}
  greptime-data: {}
EOF
}

write_agent_config() {
  local server="${SOC_URL:-http://127.0.0.1:8080}"
  mkdir -p "$LAB_DIR/soc-agent"
  install -m 0755 "$(release_dir)/soc-agent" "$LAB_DIR/soc-agent/soc-agent"
  cat >"$LAB_DIR/soc-agent/soc-agent.toml" <<EOF
# Written by caldera-lab.sh / 由 caldera-lab.sh 產生
server = "$server"
state_file = "/var/lib/soc-agent/state.json"
host = "$(hostname)"

[[inputs]]
source = "audit"
paths = ["/var/log/audit/audit.log*"]
token_env = "SOC_AUDIT_TOKEN"
format = "auditd"

EOF
  if local_soc || [ -n "$SOC_AUTH_TOKEN" ]; then
    cat >>"$LAB_DIR/soc-agent/soc-agent.toml" <<'EOF'

[[inputs]]
source = "auth"
paths = ["/var/log/rust-soc/auth.log*"]
token_env = "SOC_AUTH_TOKEN"
EOF
  fi
}

wait_http() { # url seconds
  local i
  for i in $(seq 1 "$2"); do
    curl -fsS -o /dev/null "$1" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

caldera_key() {
  compose exec -T caldera python3 -c \
    'import yaml;print(yaml.safe_load(open("conf/local.yml"))["api_key_red"])'
}

caldera_api() { # method path [json]
  local key
  key=$(caldera_key)
  if [ $# -ge 3 ]; then
    curl -fsS -X "$1" -H "KEY: $key" -H 'Content-Type: application/json' --data-binary "$3" "http://127.0.0.1:8888$2"
  else
    curl -fsS -X "$1" -H "KEY: $key" "http://127.0.0.1:8888$2"
  fi
}

# --- Caldera agent on the target ------------------------------------------------

deploy_agent() {
  log "Deploying the Caldera agent (sandcat, group $CALDERA_GROUP, target $TARGET_MODE) / 部署 Caldera 代理"
  local dl=(-fsS -X POST -H 'file:sandcat.go' -H 'platform:linux' -H "architecture:$(arch)")
  case "$TARGET_MODE" in
    host)
      install -d -m 0700 /opt/caldera-agent
      curl "${dl[@]}" http://127.0.0.1:8888/file/download -o /opt/caldera-agent/sandcat
      chmod 0700 /opt/caldera-agent/sandcat
      cat >/etc/systemd/system/caldera-agent.service <<EOF
# Caldera agent for the rust-soc lab. Runs commands from Caldera as root.
# Remove after the run: caldera-lab.sh remove-agent
[Unit]
Description=Caldera sandcat agent (rust-soc lab)
After=docker.service
[Service]
ExecStart=/opt/caldera-agent/sandcat -server http://127.0.0.1:8888 -group $CALDERA_GROUP
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
      systemctl enable --now caldera-agent.service >/dev/null
      ;;
    container)
      compose up -d target >/dev/null
      compose exec -T target sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl procps >/dev/null'
      compose exec -T target sh -c "curl ${dl[*]} http://caldera:8888/file/download -o /root/sandcat && chmod 700 /root/sandcat && (nohup /root/sandcat -server http://caldera:8888 -group $CALDERA_GROUP >/dev/null 2>&1 &)"
      ;;
    none) return ;;
  esac
  local _
  for _ in $(seq 1 30); do
    grep -q '"paw"' <<<"$(caldera_api GET /api/v2/agents)" && return 0
    sleep 2
  done
  warn "no agent has called in yet; check with: caldera-lab.sh status"
}

# --- commands -----------------------------------------------------------------------

cmd_install() {
  preflight
  mkdir -p "$LAB_DIR/runs" && chmod 0750 "$LAB_DIR"
  save_conf
  install_packages
  fetch_release
  setup_auditd
  setup_auth_log
  if local_soc; then
    local_secrets
    write_soc_config
  else
    remote_secrets
  fi
  write_agent_config
  write_compose
  compose up --no-start soc-agent >/dev/null 2>&1
  docker run --rm -v caldera-lab_soc-agent-state:/s "$AGENT_IMAGE" chown 65534:4 /s
  if local_soc; then
    log "Starting rust-soc $SOC_VERSION / 啟動 rust-soc"
    compose pull -q soc greptimedb
    store_source_tokens
    compose up -d greptimedb soc >/dev/null
    wait_http http://127.0.0.1:8080/api/v1/health 120 || die "rust-soc did not start: docker compose logs soc"
  fi
  log "Checking soc-agent's address, sources and tokens / 檢查 soc-agent"
  compose run --rm -T --entrypoint /opt/soc-agent/soc-agent soc-agent check --config /opt/soc-agent/soc-agent.toml
  compose up -d soc-agent >/dev/null
  build_caldera
  log "Starting Caldera / 啟動 Caldera"
  compose up -d caldera >/dev/null
  wait_http http://127.0.0.1:8888/ 600 || die "Caldera did not start: docker compose logs caldera"
  deploy_agent
  summary
}

summary() {
  local ip
  ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  cat <<EOF

Done. / 完成。
  Caldera UI   : ssh -L 8888:127.0.0.1:8888 <user>@${ip:-this-host}  then http://localhost:8888
  Caldera login: generated on first start; show with
                 sudo docker compose --project-directory $LAB_DIR exec caldera grep -A3 '^users:' conf/local.yml
EOF
  if local_soc; then
    cat <<EOF
  rust-soc UI  : ssh -L 8080:127.0.0.1:8080 <user>@${ip:-this-host}  then http://localhost:8080
  rust-soc login: user admin, password in $LAB_DIR/soc/admin-password (root only)
  rust-soc API token: SOC_API_TOKEN in $LAB_DIR/soc/.env (root only)
EOF
  else
    echo "  rust-soc     : $SOC_URL"
  fi
  cat <<EOF
  Run and score : sudo $0 operation Discovery ; wait ~10 min after it finishes ;
                  sudo $0 score <operation-id>
  After the run : sudo $0 remove-agent
No port is published beyond 127.0.0.1; only SSH needs to be open. 只需開放 SSH。
EOF
}

cmd_status() {
  need_root
  compose ps
  echo
  # The details of health need a sign-in; the token goes in on stdin, so it
  # is not in the process list.
  local_soc && sed -n 's/^SOC_API_TOKEN=\(.*\)/header = "authorization: Bearer \1"/p' "$LAB_DIR/soc/.env" \
    | curl -fsS -K - http://127.0.0.1:8080/api/v1/health | python3 -c \
    'import sys,json;d=json.load(sys.stdin);print("rust-soc:",d["status"],{k:v["events"] for k,v in d["sources"].items() if k in ("audit","auth")})' || true
  caldera_api GET /api/v2/agents | python3 -c \
    'import sys,json;[print("agent:",a["paw"],a["host"],a["platform"],a["architecture"],"trusted" if a["trusted"] else "untrusted") for a in json.load(sys.stdin)]' || true
}

cmd_operation() {
  need_root
  local adversary="${1:-Discovery}" body
  body=$(caldera_api GET /api/v2/adversaries | python3 -c '
import sys, json
name, group = sys.argv[1], sys.argv[2]
ids = [a["adversary_id"] for a in json.load(sys.stdin) if a["name"].strip() == name]
if not ids:
    sys.exit("no adversary named %r" % name)
print(json.dumps({"name": "lab-" + name.lower().replace(" ", "-"),
  "adversary": {"adversary_id": ids[0]},
  "planner": {"id": "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"},   # atomic
  "source": {"id": "ed32b9c3-9593-4c33-b0db-e2007315096b"},    # basic
  "group": group, "auto_close": True, "state": "running",
  "obfuscator": "plain-text", "jitter": "2/4", "visibility": 51}))
' "$adversary" "$CALDERA_GROUP")
  caldera_api POST /api/v2/operations "$body" | python3 -c \
    'import sys,json;d=json.load(sys.stdin);print("operation", d["id"], d["state"], "started", d["start"])'
}

cmd_score() {
  need_root
  local op="${1:?usage: score <operation-id>}" out
  out="$LAB_DIR/runs/$op.event-logs.json"
  caldera_api POST "/api/v2/operations/$op/event-logs" '{"enable_agent_output": false}' >"$out"
  log "Event logs: $out"
  if local_soc; then
    local c
    c=$(compose ps -q soc)
    docker cp "$out" "$c:/tmp/event-logs.json"
    docker exec "$c" soc-server harness caldera /tmp/event-logs.json \
      --config /etc/soc/soc.toml --json /tmp/scorecard.json >"$LAB_DIR/runs/$op.scorecard.md"
    docker cp "$c:/tmp/scorecard.json" "$LAB_DIR/runs/$op.scorecard.json"
    log "Scorecard: $LAB_DIR/runs/$op.scorecard.md"
    sed -n '/^| Measure/,/^$/p' "$LAB_DIR/runs/$op.scorecard.md"
  else
    echo "Copy it to the rust-soc host and run: soc-server harness caldera $op.event-logs.json --config /etc/soc/soc.toml"
  fi
}

cmd_remove_agent() {
  need_root
  if systemctl list-unit-files caldera-agent.service >/dev/null 2>&1; then
    systemctl disable --now caldera-agent.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/caldera-agent.service
    systemctl daemon-reload
  fi
  rm -rf /opt/caldera-agent
  compose rm -sf target >/dev/null 2>&1 || true
  log "Caldera agent removed / 已移除 Caldera 代理"
}

cmd_uninstall() {
  need_root
  cmd_remove_agent
  if [ "${1:-}" = "--purge" ]; then
    compose down -v
    rm -f /etc/audit/rules.d/rust-soc.rules /etc/rsyslog.d/60-rust-soc.conf /etc/logrotate.d/rust-soc-lab
    augenrules --load >/dev/null 2>&1 || true
    systemctl restart rsyslog
    rm -rf "$LAB_DIR"
    log "Removed the lab, its data and the host log settings / 已移除實驗環境與資料"
  else
    compose down
    log "Stopped; data volumes and $LAB_DIR kept (use --purge to delete) / 已停止，資料保留"
  fi
}

case "${1:-}" in
  install) cmd_install ;;
  status) cmd_status ;;
  operation) shift; cmd_operation "$@" ;;
  score) shift; cmd_score "$@" ;;
  remove-agent) cmd_remove_agent ;;
  uninstall) shift; cmd_uninstall "$@" ;;
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
