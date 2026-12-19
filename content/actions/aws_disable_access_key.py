#!/usr/bin/env python3
"""Response action: deactivate the AWS IAM access keys named in an alert.

回應動作：停用告警中出現的 AWS IAM 存取金鑰。

rust-soc runs this only in a playbook run an analyst approved (see
example_block_ip.py for the stdin/stdout contract). The key is set to
Inactive, never deleted, so it can be turned back on with
`aws iam update-access-key --status Active`.
rust-soc 只在分析員核准的劇本執行中呼叫本程式（stdin/stdout 格式見 example_block_ip.py）。
金鑰只會改為 Inactive，不會刪除，可用 `aws iam update-access-key --status Active` 恢復。

Needs boto3 (`pip install boto3`). Credentials arrive as the action's secrets.
需要 boto3。憑證以動作的 secrets 傳入。

Config / 設定:

  [[actions]]
  name = "aws_disable_key"
  command = ["python3", "content/actions/aws_disable_access_key.py"]
  timeout_secs = 60
  secrets = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]

  [[playbooks]]
  name = "cloud-key-leak"
  when = { rule_name_contains = "access key", min_severity = "high" }
  steps = [
    { action = "enrich", providers = ["lists"] },
    { action = "run", name = "aws_disable_key", params = { dry_run = "false" } },
  ]

Params / 參數: `column` (default: the first of `access_key_id`,
`actor_user_credential_uid`, `cloud_access_key_id` the alert has),
`dry_run` ("true" by default), `keep` (comma-separated key ids never to
touch: put the SOC's own key here). The responder's own key is always kept.
`column`（預設為告警中第一個存在的 access_key_id / actor_user_credential_uid /
cloud_access_key_id）、`dry_run`（預設 "true"）、`keep`（永不停用的金鑰 id，以逗號分隔：
請填入 SOC 自己的金鑰）。執行本動作所用的金鑰永遠不會被停用。

Least-privilege IAM policy for the responder's user / 回應帳號的最小權限政策:

  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["iam:GetAccessKeyLastUsed", "iam:UpdateAccessKey"],
      "Resource": "arn:aws:iam::<ACCOUNT_ID>:user/*"
    }]
  }

iam:GetAccessKeyLastUsed finds the key's user; iam:UpdateAccessKey sets it
Inactive. Narrow the Resource to a path (user/app/*) to protect admins.
iam:GetAccessKeyLastUsed 用來找出金鑰所屬使用者；iam:UpdateAccessKey 用來停用。
可把 Resource 縮小到某個路徑（user/app/*）以保護管理員帳號。
"""

import json
import os
import re
import sys

COLUMNS = ("access_key_id", "actor_user_credential_uid", "cloud_access_key_id")
KEY_ID = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")


def keys_in(alert, column):
    cols = alert["columns"]
    if column is None:
        column = next((c for c in COLUMNS if c in cols), None)
    if column is None or column not in cols:
        return None, column
    i = cols.index(column)
    found = []
    for row in alert["rows"]:
        v = row[i] if i < len(row) else None
        if isinstance(v, str) and KEY_ID.match(v.strip()) and v.strip() not in found:
            found.append(v.strip())
    return found, column


def main():
    req = json.load(sys.stdin)
    params = req.get("params", {})
    keys, column = keys_in(req["alert"], params.get("column"))
    if keys is None:
        print(json.dumps({"ok": False, "detail": f"the alert has no access key column ({column or ', '.join(COLUMNS)})"}))
        return 0
    keep = {k.strip() for k in params.get("keep", "").split(",") if k.strip()}
    own = os.environ.get("AWS_ACCESS_KEY_ID")
    if own:
        keep.add(own)
    # Temporary (ASIA) keys cannot be deactivated; revoke the role's sessions instead.
    skipped = [f"{k} (kept)" for k in keys if k in keep]
    skipped += [f"{k} (temporary)" for k in keys if k.startswith("ASIA") and k not in keep]
    keys = [k for k in keys if k not in keep and k.startswith("AKIA")]
    note = f"; not touched: {', '.join(skipped)}" if skipped else ""
    if not keys:
        print(json.dumps({"ok": False, "detail": "no access key to deactivate" + note}))
        return 0
    if params.get("dry_run", "true") != "false":
        print(json.dumps({"detail": f"dry run: would deactivate {', '.join(keys)}{note}"}))
        return 0
    try:
        import boto3
    except ImportError:
        print("boto3 is not installed", file=sys.stderr)
        return 2
    iam = boto3.client("iam")
    done, failed = [], []
    for k in keys:
        try:
            user = iam.get_access_key_last_used(AccessKeyId=k)["UserName"]
            iam.update_access_key(UserName=user, AccessKeyId=k, Status="Inactive")
            done.append(f"{k} ({user})")
        except Exception as e:  # noqa: BLE001 - reported with the run
            failed.append(f"{k}: {e}")
    detail = f"deactivated {', '.join(done) or 'nothing'} (approved by {req['approved_by']}){note}"
    if failed:
        print(json.dumps({"ok": False, "detail": detail + "; failed: " + "; ".join(failed)}))
        return 1
    print(json.dumps({"detail": detail}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
