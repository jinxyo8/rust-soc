#!/usr/bin/env python3
"""Response action: disable the GCP service-account keys named in an alert.

回應動作：停用告警中出現的 GCP 服務帳號金鑰。

rust-soc runs this only in a playbook run an analyst approved (see
example_block_ip.py for the stdin/stdout contract). Keys are disabled with
the IAM API's `keys.disable`, never deleted, so `keys.enable` undoes it.
rust-soc 只在分析員核准的劇本執行中呼叫本程式。金鑰以 IAM API 的 keys.disable 停用，
不會刪除，可用 keys.enable 恢復。

Needs google-auth (`pip install google-auth requests`). The responder's own
service-account key arrives as the secret GCP_RESPONDER_KEY (the JSON text).
需要 google-auth。回應用服務帳號金鑰以 secret GCP_RESPONDER_KEY（JSON 內容）傳入。

Config / 設定:

  [[actions]]
  name = "gcp_disable_key"
  command = ["python3", "content/actions/gcp_disable_sa_key.py"]
  timeout_secs = 60
  secrets = ["GCP_RESPONDER_KEY"]

Params / 參數: `column` (default: the first of `service_account_key_name`,
`protoPayload_authenticationInfo_serviceAccountKeyName`, `key_name` the
alert has; values look like
`//iam.googleapis.com/projects/P/serviceAccounts/SA/keys/ID` or
`projects/P/serviceAccounts/SA/keys/ID`), `dry_run` ("true" by default),
`keep` (comma-separated key ids never to touch). The responder's own key is
always kept.
`column`、`dry_run`（預設 "true"）、`keep`（永不停用的金鑰 id）。回應帳號自己的金鑰永遠保留。

Least privilege / 最小權限: a custom role with only

  iam.serviceAccountKeys.disable
  iam.serviceAccountKeys.get

granted on the project (or on single service accounts). Do not use
roles/iam.serviceAccountKeyAdmin: it can also create and delete keys.
建立只含上述兩個權限的自訂角色，授予專案（或個別服務帳號）。不要使用
roles/iam.serviceAccountKeyAdmin：它也能建立和刪除金鑰。

  gcloud iam roles create socKeyDisabler --project=P \\
    --permissions=iam.serviceAccountKeys.disable,iam.serviceAccountKeys.get
"""

import json
import os
import re
import sys

COLUMNS = ("service_account_key_name",
           "protoPayload_authenticationInfo_serviceAccountKeyName", "key_name")
KEY_NAME = re.compile(r"^(?://iam\.googleapis\.com/)?(projects/[^/\s]+/serviceAccounts/[^/\s]+/keys/([0-9a-f]{40}))$")


def main():
    req = json.load(sys.stdin)
    params = req.get("params", {})
    alert = req["alert"]
    cols = alert["columns"]
    column = params.get("column") or next((c for c in COLUMNS if c in cols), None)
    if column is None or column not in cols:
        print(json.dumps({"ok": False, "detail": f"the alert has no key column ({column or ', '.join(COLUMNS)})"}))
        return 0
    i = cols.index(column)
    names = {}
    for row in alert["rows"]:
        v = row[i] if i < len(row) else None
        m = KEY_NAME.match(v.strip()) if isinstance(v, str) else None
        if m:
            names[m.group(2)] = m.group(1)
    keep = {k.strip() for k in params.get("keep", "").split(",") if k.strip()}
    raw = os.environ.get("GCP_RESPONDER_KEY")
    info = None
    if raw:
        try:
            info = json.loads(raw)
            keep.add(info.get("private_key_id", ""))
        except ValueError:
            info = None
    skipped = [f"{k} (kept)" for k in names if k in keep]
    todo = {k: n for k, n in names.items() if k not in keep}
    note = f"; not touched: {', '.join(skipped)}" if skipped else ""
    if not todo:
        print(json.dumps({"ok": False, "detail": "no service-account key to disable" + note}))
        return 0
    if params.get("dry_run", "true") != "false":
        print(json.dumps({"detail": f"dry run: would disable {', '.join(todo.values())}{note}"}))
        return 0
    if info is None:
        print("GCP_RESPONDER_KEY is not set or not JSON", file=sys.stderr)
        return 2
    try:
        from google.oauth2 import service_account
        from google.auth.transport.requests import AuthorizedSession
    except ImportError:
        print("google-auth is not installed", file=sys.stderr)
        return 2
    creds = service_account.Credentials.from_service_account_info(
        info, scopes=["https://www.googleapis.com/auth/cloud-platform"])
    http = AuthorizedSession(creds)
    done, failed = [], []
    for name in todo.values():
        r = http.post(f"https://iam.googleapis.com/v1/{name}:disable", json={}, timeout=20)
        (done if r.ok else failed).append(name if r.ok else f"{name}: HTTP {r.status_code} {r.text[:200]}")
    detail = f"disabled {', '.join(done) or 'nothing'} (approved by {req['approved_by']}){note}"
    if failed:
        print(json.dumps({"ok": False, "detail": detail + "; failed: " + "; ".join(failed)}))
        return 1
    print(json.dumps({"detail": detail}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
