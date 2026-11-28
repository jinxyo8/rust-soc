#!/usr/bin/env python3
"""Example response action: block the source IPs of an alert.

示例响应动作：封禁告警中的源 IP。

rust-soc runs this only in a playbook run an analyst approved. It sends one
JSON object on stdin:
rust-soc 只在分析员批准的剧本运行中执行本程序，并通过 stdin 发送一个 JSON 对象：

  {"run_id": ..., "playbook": ..., "approved_by": ...,
   "params": {...},                      # the step's params / 步骤参数
   "alert": {"rule_name": ..., "severity": ..., "columns": [...], "rows": [[...]], ...}}

Exit 0 for success, anything else for failure. Print a JSON object with
"detail" (and "ok": false to report a failure), or plain text; it is kept
with the run. Secrets listed in the action's `secrets` arrive as environment
variables; nothing else from the server's environment does.
退出码 0 表示成功，其他值表示失败。输出带 "detail" 的 JSON 对象（"ok": false 表示失败），
或纯文本，结果会和运行记录一起保存。动作 `secrets` 中列出的密钥以环境变量传入，
服务端的其他环境变量都不会传入。

Config / 配置:

  [[actions]]
  name = "block_ip"
  command = ["python3", "content/actions/example_block_ip.py"]
  timeout_secs = 30
  secrets = ["FIREWALL_TOKEN"]

  [[playbooks]]
  name = "block-scanner"
  when = { rule_name_contains = "scanner", min_severity = "high" }
  steps = [{ action = "run", name = "block_ip", params = { column = "src_endpoint_ip", dry_run = "true" } }]

This example does not call a firewall: with dry_run (the default) it reports
what it would block. Replace `block()` with your firewall's API.
本示例不会调用防火墙：dry_run（默认）时只报告将要封禁的地址。请把 `block()` 换成你的防火墙 API。
"""

import ipaddress
import json
import os
import sys


def block(ip, token):
    # Call your firewall here, e.g. with urllib.request and the token.
    # 在这里调用防火墙，例如用 urllib.request 和令牌。
    raise NotImplementedError("connect this to your firewall")


def main():
    req = json.load(sys.stdin)
    params = req.get("params", {})
    alert = req["alert"]
    column = params.get("column", "src_endpoint_ip")
    if column not in alert["columns"]:
        print(json.dumps({"ok": False, "detail": f"the alert has no column {column!r}"}))
        return 0
    i = alert["columns"].index(column)
    ips = []
    for row in alert["rows"]:
        try:
            ip = str(ipaddress.ip_address(row[i]))
        except (ValueError, TypeError):
            continue
        if ip not in ips:
            ips.append(ip)
    if not ips:
        print(json.dumps({"ok": False, "detail": "no IP addresses in the alert"}))
        return 0
    if params.get("dry_run", "true") != "false":
        print(json.dumps({"detail": f"dry run: would block {', '.join(ips)}"}))
        return 0
    token = os.environ.get("FIREWALL_TOKEN")
    if not token:
        print("FIREWALL_TOKEN is not set", file=sys.stderr)
        return 2
    for ip in ips:
        block(ip, token)
    print(json.dumps({"detail": f"blocked {', '.join(ips)} (approved by {req['approved_by']})"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
