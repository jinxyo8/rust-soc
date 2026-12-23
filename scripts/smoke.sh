#!/usr/bin/env bash
# Smoke test of a running rust-soc: the first run a new user goes through.
# 冒烟测试：按新用户首次使用的流程检查正在运行的 rust-soc。
#
#   SOC_URL=http://127.0.0.1:8080 SOC_API_TOKEN=... SOC_SYSLOG=127.0.0.1:5514 \
#   SOC_HTTP_SOURCE=vector SOC_INGEST_TOKEN=... SOC_ADMIN=admin SOC_ADMIN_PASSWORD=... scripts/smoke.sh
#
# SOC_INGEST_TOKEN is the HTTP source's own token (default: the API token);
# when it differs, the script also checks that it cannot read events.
# SOC_INGEST_TOKEN 是 HTTP 数据源自己的令牌（默认为 API 令牌）；两者不同时，脚本还会检查它不能读取事件。
#
# Checks: health; sign-in; events over syslog (UDP) and HTTP reach storage;
# SQL, piped and Discover searches find them; an alert rule fires on them;
# triage and a case work; the search page loads. Needs curl, jq, python3.
# 检查：健康状态；登录；通过 syslog（UDP）和 HTTP 发送的事件写入存储；SQL、管道和浏览搜索能找到它们；
# 告警规则据此触发；分诊和案件可用；搜索页面可以打开。需要 curl、jq、python3。
set -euo pipefail

URL="${SOC_URL:-http://127.0.0.1:8080}"
API="$URL/api/v1"
TOKEN="${SOC_API_TOKEN:?set SOC_API_TOKEN}"
SYSLOG="${SOC_SYSLOG:-127.0.0.1:5514}"
HTTP_SOURCE="${SOC_HTTP_SOURCE:-vector}"
INGEST_TOKEN="${SOC_INGEST_TOKEN:-$TOKEN}"
ADMIN="${SOC_ADMIN:-}"
ADMIN_PASSWORD="${SOC_ADMIN_PASSWORD:-}"
ALERT_WAIT="${SOC_ALERT_WAIT_SECS:-300}"
RUN="smoke-$(date +%s)-$$"      # marks this run's events / 标记本次运行的事件

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
api() { # method path [json]
  local m="$1" p="$2"; shift 2
  curl -sS -X "$m" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
    ${1:+--data-binary "$1"} "$API$p"
}
sql() { api POST /query "$(jq -n --arg s "$1" '{sql: $s}')"; }

step "health"
for _ in $(seq 1 60); do curl -sf "$API/health" >/dev/null && break; sleep 2; done
anon=$(curl -sf "$API/health") || fail "the server does not answer at $URL"
[ "$(echo "$anon" | jq -c keys)" = '["status"]' ] || fail "health tells anyone more than its status: $anon"
health=$(api GET /health)
echo "$health" | jq -c '{status, store, detections: .detections.rules}'
[ "$(echo "$health" | jq -r .status)" = ok ] || fail "health is not ok: $(echo "$health" | jq -c .problems)"

if [ -n "$ADMIN" ]; then
  step "sign in as $ADMIN"
  r=$(curl -sS -H 'content-type: application/json' \
    -d "$(jq -n --arg u "$ADMIN" --arg p "$ADMIN_PASSWORD" '{username: $u, password: $p}')" "$API/auth/login")
  echo "$r" | jq -c '{result, mfa_setup_required}'
  # A fresh admin gets a session that must set up MFA; one with MFA gets a
  # challenge. Either way the password was accepted.
  case "$(echo "$r" | jq -r .result)" in session|mfa_required) ;; *) fail "sign-in: $r" ;; esac
fi

step "send events: 6 over syslog UDP, 2 over HTTP"
host="${SYSLOG%:*}"; port="${SYSLOG##*:}"
python3 - "$host" "$port" "$RUN" <<'PY'
import socket, sys, datetime
host, port, run = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
for i in range(5):
    s.sendto(f"<38>1 {now} {run} sshd {100+i} - - Failed password for root from 198.51.100.{i+1} port 5{i}022 ssh2".encode(), (host, port))
s.sendto(f"<38>1 {now} {run} sshd 200 - - Accepted publickey for smoke from 198.51.100.5 port 50999 ssh2".encode(), (host, port))
PY
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
r=$(curl -sS -X POST -H "authorization: Bearer $INGEST_TOKEN" -H 'content-type: application/json' \
  --data-binary "$(printf '{"time":"%s","user":"%s","message":"smoke http 1"}\n{"time":"%s","user":"%s","message":"smoke http 2"}' "$now" "$RUN" "$now" "$RUN")" \
  "$API/ingest/$HTTP_SOURCE")
echo "$r" | jq -c .
[ "$(echo "$r" | jq -r .accepted)" = 2 ] || fail "HTTP ingest: $r"
if [ "$INGEST_TOKEN" != "$TOKEN" ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $INGEST_TOKEN" \
    -H 'content-type: application/json' -d '{"sql":"SELECT 1"}' "$API/query")
  [ "$code" = 401 ] || fail "the ingest token can query (HTTP $code)"
  echo "the ingest token cannot query (401)"
fi

step "events reach storage"
q="SELECT count(*) AS n FROM events WHERE time > now() - INTERVAL '1 hour' AND (device_hostname = '$RUN' OR actor_user_name = '$RUN')"
for _ in $(seq 1 30); do
  n=$(sql "$q" | jq -r '.rows[0][0] // 0'); [ "$n" -ge 8 ] && break; sleep 2
done
echo "stored: $n of 8"; [ "$n" -ge 8 ] || fail "only $n of 8 events stored: $(api GET /health | jq -c .pipeline)"

step "searches: SQL, pipes, Discover"
r=$(sql "SELECT src_endpoint_ip, status FROM events WHERE time > now() - INTERVAL '1 hour' AND device_hostname = '$RUN' AND message LIKE 'Failed password%'")
[ "$(echo "$r" | jq '.rows | length')" = 5 ] || fail "SQL: $r"
r=$(api POST /query/pipe "$(jq -n --arg p "host=$RUN earliest=-1h | stats count by src | sort -count" '{pipe: $p}')")
[ "$(echo "$r" | jq '[.result.rows // .rows | .[] | .[1]] | add')" = 6 ] || fail "pipe: $r"
# python3 rather than `date -d`, which only GNU date has (not macOS).
utc() { python3 -c "import datetime,sys;print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$1"; }
from=$(utc -3600); to=$(utc 300)
r=$(api POST /discover/search "$(jq -n --arg q "device_hostname:$RUN" --arg f "$from" --arg t "$to" '{query: $q, from: $f, to: $t, limit: 10}')")
[ "$(echo "$r" | jq -r .total)" = 6 ] || fail "Discover: $(echo "$r" | jq -c '{error, total}')"
echo "SQL, pipes and Discover agree"

step "an alert rule fires"
rule=$(jq -n --arg run "$RUN" '{
  name: ("Smoke: root SSH failures " + $run), severity: "high", interval_secs: 60,
  sql: ("SELECT src_endpoint_ip, count(*) AS failures FROM events WHERE time > now() - INTERVAL '\''1 day'\'' AND received_time >= $window_start AND received_time < $window_end AND device_hostname = '\''" + $run + "'\'' AND message LIKE '\''Failed password%'\'' GROUP BY src_endpoint_ip")}')
r=$(api POST /alerts/rules "$rule"); rid=$(echo "$r" | jq -r .id)
[ -n "$rid" ] && [ "$rid" != null ] || fail "creating the rule: $r"
alert=""
for _ in $(seq 1 $((ALERT_WAIT / 5))); do
  alert=$(api GET "/alerts/fired?limit=200" | jq -r --arg rid "$rid" '[(if type == "object" then .items else . end)[] | (.alert // .) | select(.rule_id == $rid)][0].id // empty')
  [ -n "$alert" ] && break; sleep 5
done
[ -n "$alert" ] || fail "the rule did not fire within ${ALERT_WAIT}s"
echo "fired: alert $alert"

step "triage and a case"
r=$(api POST "/alerts/fired/$alert/triage" '{"status":"acknowledged","note":"smoke test"}')
[ "$(echo "$r" | jq -r .triage.status)" = acknowledged ] || fail "triage: $r"
r=$(api POST /cases "$(jq -n --arg a "$alert" '{title: "Smoke test case", description: "made by scripts/smoke.sh", alert_ids: [$a]}')")
case_id=$(echo "$r" | jq -r .id); [ -n "$case_id" ] && [ "$case_id" != null ] || fail "case: $r"
r=$(api PATCH "/cases/$case_id" '{"status":"closed","disposition":"benign"}')
[ "$(echo "$r" | jq -r .status)" = closed ] || fail "closing the case: $r"
api DELETE "/alerts/rules/$rid" >/dev/null || true
echo "case $case_id opened and closed"

step "search page"
# Read the whole page first: `curl | grep -q` fails under pipefail when grep
# stops at the first match and curl cannot write the rest (exit 23).
page=$(curl -sf "$URL/") || fail "the search page did not load"
grep -Eq "Source /[0-9a-f]{32} 原始碼" <<<"$page" || fail "the search page has no source link"
grep -q 'id="langbtn"' <<<"$page" || fail "the search page has no language switch"
echo "loads"

printf '\nSMOKE TEST PASSED / 冒烟测试通过 (%s)\n' "$RUN"
