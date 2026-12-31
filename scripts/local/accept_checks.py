#!/usr/bin/env python3
"""Acceptance run of the on-demand checks, offline, over made-up inventories.

Drives the HTTP API of a server started with config/soc.local.toml on a NEW,
empty data volume, and walks the scenario of the v0.10 plan: first run,
repeats, a restart, unread pages, denied access, a cancel, an agent installed
and removed, roles, and a search for a planted secret. It changes the fixture
files, so point the server and this script at the same copy. Python 3.9+,
no packages, no network beyond the server.

驗收腳本：離線、使用虛構清單。對以 config/soc.local.toml 啟動、且資料磁碟區為全新空白的
伺服器執行 v0.10 計畫的情境。腳本會改寫測試清單檔，因此伺服器與腳本必須指向同一份副本。

  SOC_ADMIN_PASSWORD=... scripts/local/accept_checks.py \\
      --url http://127.0.0.1:8080 --fixtures /path/to/copy \\
      --restart 'docker compose -p rust-soc-accept -f compose.local.yaml restart soc' \\
      --logs 'docker compose -p rust-soc-accept -f compose.local.yaml logs --no-color soc' \\
      --data 'docker compose -p rust-soc-accept -f compose.local.yaml exec -T soc grep -rlF {} /var/lib/soc' \\
      --read 'docker compose -p rust-soc-accept -f compose.local.yaml exec -T soc cat /etc/soc/fixtures/{}'

--restart, --logs and --data are optional; steps that need them are then NOT
RUN. --read prints a fixture file as the server sees it, and the script waits
until a change has arrived: folders shared with a container on a Mac can show
an old or cut-off file for a moment. Leave it out only when the server runs
on this computer without a container.
--read 會印出伺服器所看到的測試清單檔，腳本會等到變更已送達：在 Mac 上與容器共用的資料夾，可能會短暫
顯示舊的或被截斷的檔案。只有伺服器未使用容器、直接在本機執行時才可省略。
Exit code 0 when nothing failed. / 沒有失敗時結束碼為 0。
"""

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import shlex
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

CLOUD = "aws/111122223333/us-east-1"
HIDS = "hids/fixture-hids/production"
SECRET = "synthetic-secret-" + secrets.token_hex(8)
seen_answers = []
failed = []
not_run = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if not ok else ""))
    if not ok:
        failed.append(name)


class Api:
    def __init__(self, url):
        self.base, self.token = url.rstrip("/"), None

    def call(self, method, path, body=None):
        """(status, parsed body)"""
        req = urllib.request.Request(self.base + "/api/v1" + path, method=method)
        req.add_header("content-type", "application/json")
        if self.token:
            req.add_header("authorization", "Bearer " + self.token)
        data = None if body is None else json.dumps(body).encode()
        try:
            with urllib.request.urlopen(req, data, timeout=30) as r:
                status, text = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode()
        seen_answers.append(text)
        try:
            return status, json.loads(text) if text else None
        except ValueError:
            return status, text

    def get(self, path):
        s, v = self.call("GET", path)
        if s != 200:
            sys.exit(f"GET {path}: {s} {v}")
        return v

    def sign_in(self, user, password):
        """Signs in and sets up MFA for a user that has none yet."""
        s, v = self.call("POST", "/auth/login", {"username": user, "password": password})
        if s != 200 or v.get("result") != "session":
            sys.exit(f"cannot sign in as {user} without MFA ({s}): use a new, empty data volume")
        self.token = v["token"]
        _, setup = self.call("POST", "/auth/mfa/setup")
        s, v = self.call("POST", "/auth/mfa/confirm", {"code": totp(setup["secret"])})
        if s != 200:
            sys.exit(f"MFA setup for {user}: {s} {v}")
        self.token = v.get("token", self.token)
        return self


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[19] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def wait_up(url):
    for _ in range(120):
        try:
            with urllib.request.urlopen(url + "/health", timeout=5) as r:
                return json.load(r)["status"]
        except OSError:
            time.sleep(0.5)
    sys.exit("the server does not answer at " + url)


class Files:
    """The two fixture files, changed between runs."""

    def __init__(self, folder, read):
        self.dir, self.read = pathlib.Path(folder), read
        self.first = {n: json.loads((self.dir / n).read_text()) for n in ("cloud.json", "hids.json")}

    def write(self, name, value):
        # Put in place whole, so no reader finds half a file.
        path, new = self.dir / name, self.dir / (name + ".new")
        text = json.dumps(value, indent=1).encode()
        new.write_bytes(text)
        new.chmod(path.stat().st_mode & 0o777)
        os.replace(new, path)
        self.arrive(name, text)

    def arrive(self, name, text):
        """Waits, at most 15 s, until the server's side has these bytes."""
        if not self.read:
            return
        cmd = [x.replace("{}", name) for x in shlex.split(self.read)]
        end = time.monotonic() + 15
        while True:
            out = subprocess.run(cmd, capture_output=True, timeout=30)
            if out.returncode == 0 and out.stdout == text:
                return
            if time.monotonic() > end:
                sys.exit(f"{name} did not arrive at the server (--read: exit {out.returncode}, "
                         f"{len(out.stdout)} of {len(text)} bytes) {out.stderr.decode(errors='replace')[:200]}")
            time.sleep(0.1)

    def reset(self):
        for n, v in self.first.items():
            self.write(n, v)

    def edit(self, name, change):
        v = copy.deepcopy(self.first[name])
        change(v["pages"])
        self.write(name, v)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8080")
    p.add_argument("--fixtures", required=True)
    p.add_argument("--restart")
    p.add_argument("--logs")
    p.add_argument("--data")
    p.add_argument("--read")
    a = p.parse_args()
    password = os.environ.get("SOC_ADMIN_PASSWORD") or sys.exit("set SOC_ADMIN_PASSWORD")
    files = Files(a.fixtures, a.read)

    check("health answers ok", wait_up(a.url) == "ok")
    admin = Api(a.url).sign_in(os.environ.get("SOC_ADMIN", "admin"), password)
    for role in ("analyst", "viewer"):
        s, v = admin.call("POST", "/users", {"username": f"acc-{role}", "role": role, "password": password})
        if s not in (200, 201):
            sys.exit(f"creating the {role}: {s} {v}")
    ann = Api(a.url).sign_in("acc-analyst", password)
    vic = Api(a.url).sign_in("acc-viewer", password)

    def requests():
        return sum(c["requests_since_start"] for c in vic.get("/connectors")["connectors"])

    def run(scopes=(CLOUD, HIDS), cancel=False):
        s, r = ann.call("POST", "/runs", {"scopes": list(scopes)})
        if s != 202:
            sys.exit(f"starting a run: {s} {r}")
        if cancel:
            time.sleep(0.3)
            ann.call("POST", f"/runs/{r['id']}/cancel")
        for _ in range(300):
            r = vic.get(f"/runs/{r['id']}")
            if r["status"] != "running":
                return r
            time.sleep(0.1)
        sys.exit("a run did not end")

    def findings(state="open"):
        """{(check, asset name): finding}; no name for one about a whole scope. Without those of
        checks in test mode."""
        found = vic.get(f"/findings?state={state}")
        return {(f["check"], f["asset_name"]): f for f in found if not f["test"]}

    def alerts():
        return [x for x in vic.get("/alerts/fired?limit=500") if x["alert"]["rule_id"].startswith("check:")]

    def restart():
        subprocess.run(shlex.split(a.restart), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        wait_up(a.url)

    print("\n== before any run")
    o = vic.get("/checks/overview")
    check("state is never run, no provider call", o["state"] == "never_run" and requests() == 0, o["state"])
    s, v = admin.call("POST", "/query", {"sql": "SELECT count(*) FROM events WHERE time > now() - INTERVAL '7 days'"})
    check("no log event is stored", s == 200 and v["rows"] == [[0]], v)

    print("\n== first run")
    r = run()
    c = vic.get("/checks/overview")["totals"]
    n = c["counts"]
    got = [n[k] for k in ("healthy", "offline", "missing", "unresolved", "unknown", "excluded")]
    check("run is complete", r["status"] == "complete", r["status"])
    check("2 healthy, 1 offline, 1 missing, 1 unresolved, 1 excluded", got == [2, 1, 1, 1, 0, 1], got)
    check("3 verified of 5 eligible, and no percentage while one is unresolved",
          (c["verified"], c["eligible"], c["percent"]) == (3, 5, None)
          and [w["code"] for w in c["withheld"]] == ["identity_unresolved"], c)
    first = findings()
    want = {("HIDS-001", "batch-1"), ("HIDS-002", "db-1"), ("HIDS-004", None)}
    check("one HIDS-001, one HIDS-002, one HIDS-004 for the scope, no change finding", set(first) == want, set(first))
    check("three alerts", len(alerts()) == 3, len(alerts()))
    missing = first[("HIDS-001", "batch-1")]["id"]
    evidence = vic.get(f"/findings/{missing}")["occurrences"][0]["first"]

    print("\n== repeats, a case, a restart")
    s, case = ann.call("POST", f"/findings/{missing}/case")
    check("the finding gets a case", s == 200 and case["linked"], case)
    for _ in range(2):
        run()
    s, again = ann.call("POST", f"/findings/{missing}/case")
    check("asking again opens the same case", again["case_id"] == case["case_id"] and not again["linked"], again)
    if a.restart:
        restart()
        check("no provider call at startup or by looking", findings() is not None and requests() == 0, requests())
    else:
        not_run.append("restart (no --restart)")
    same = {k: v["id"] for k, v in findings().items()} == {k: v["id"] for k, v in first.items()}
    check("same finding ids", same)
    check("still three alerts and one case", len(alerts()) == 3 and len(vic.get("/cases")) == 1, len(alerts()))
    f = vic.get(f"/findings/{missing}")
    check("one occurrence, first evidence intact", len(f["occurrences"]) == 1 and f["occurrences"][0]["first"] == evidence)

    def still(name, r, status, withheld):
        o = vic.get("/checks/overview")
        check(f"{name}: run is {status}", r["status"] == status, r["status"])
        check(f"{name}: findings and alerts unchanged", set(findings()) == want and len(alerts()) == 3, set(findings()))
        check(f"{name}: old coverage shown as stale, no percentage",
              o["totals"]["percent"] is None and o["coverage"][0]["stale"] and o["coverage"][0]["verified"] == 3
              and any(w["code"] == withheld for w in o["totals"]["withheld"]) and o["state"] == "partial", o["totals"])

    print("\n== agent inventory page two fails")
    files.edit("hids.json", lambda pages: pages.__setitem__(1, {"error": "unreachable"}))
    still("page two", run(), "partial", "hids_not_current")
    check("page two: the finding says unknown", findings()[("HIDS-001", "batch-1")]["latest_outcome"] == "unknown")
    files.reset()

    print("\n== cloud access denied")
    files.edit("cloud.json", lambda pages: pages.__setitem__(0, {"error": "denied"}))
    before = requests()
    still("denied", run(), "partial", "cloud_not_current")
    check("denied: not tried again", requests() - before == 3, requests() - before)
    files.reset()

    print("\n== canceled")
    files.edit("cloud.json", lambda pages: pages[0].update(delay_ms=8000))
    still("canceled", run(cancel=True), "canceled", "cloud_not_current")
    files.reset()

    print("\n== evidence past its time")
    not_run.append("sleep past the freshness limit (the server's tests do it with a moved clock)")

    print("\n== agent installed, then removed")
    agent = copy.deepcopy(files.first["hids.json"]["pages"][0]["records"][0])
    agent.update(agent_id="agent-batch-1", hostname="batch-1", addresses=["10.20.2.31"])
    agent["cloud"]["instance_id"] = "i-0f1x000000000004"
    files.edit("hids.json", lambda pages: pages[1]["records"].append(agent))
    r = run()
    check("only that finding resolves", set(findings()) == want - {("HIDS-001", "batch-1")} and r["changes"]["resolved"] == 1, r["changes"])
    files.reset()
    r = run()
    f = vic.get(f"/findings/{missing}")
    check("it reopens as a second occurrence with its history",
          r["changes"]["reopened"] == 1 and len(f["occurrences"]) == 2 and f["occurrences"][0]["closed"]["how"] == "passed"
          and f["occurrences"][0]["first"] == evidence, r["changes"])
    check("one more alert", len(alerts()) == 4, len(alerts()))

    print("\n== a check from a file, on trial and then live")
    trial = [(f["check"], f["asset_name"]) for f in vic.get("/findings?state=open") if f["test"]]
    check("in test mode it finds the instance without an owner and raises no alert",
          trial == [("CLOUD-004", "api-1")] and not vic.get("/checks/overview")["open"].get("CLOUD-004"), trial)
    s, v = ann.call("PUT", "/checks/CLOUD-004", {"mode": "live"})
    check("live, its finding gets its alert", s == 200 and v["mode"] == "live" and len(alerts()) == 5, v)
    s, v = ann.call("PUT", "/checks/HIDS-001", {"mode": "off"})
    check("a built-in check cannot be switched off", s == 409, s)

    print("\n== roles")
    for who, m, path, body in [
        (vic, "POST", "/runs", {"scopes": [CLOUD]}),
        (vic, "POST", f"/findings/{missing}/case", None),
        (vic, "POST", f"/findings/{missing}/accept", {"reason": "x"}),
        (vic, "PUT", "/connectors/fixture-cloud", {"enabled": False}),
        (vic, "PUT", "/checks/CLOUD-004", {"mode": "off"}),
        (vic, "POST", "/connectors/fixture-cloud/test", {}),
        (ann, "PUT", "/connectors/fixture-cloud", {"enabled": False}),
        (ann, "POST", "/connectors/fixture-cloud/test", {}),
    ]:
        s, _ = who.call(m, path, body)
        check(f"{'viewer' if who is vic else 'analyst'} is refused {m} {path.split('/')[1]}", s == 403, s)
    s, _ = Api(a.url).call("GET", "/findings")
    check("no sign-in, no answer", s == 401, s)

    print("\n== a planted secret")
    # A provider's answer that holds a secret where no field is kept, and in
    # a tag that is not approved.
    files.edit("cloud.json", lambda pages: pages[0]["records"][0]["tags"].update({"db-password": SECRET}))
    run()
    files.edit("cloud.json", lambda pages: pages[0]["records"][0].update({"user_data": SECRET}))
    r = run()
    check("an answer of the wrong shape is refused", r["status"] == "partial", r["status"])
    files.reset()
    run()
    for path in ("/assets", "/findings", "/runs", "/alerts/fired"):
        admin.get(path)
    check("it is in no API answer", not any(SECRET in t for t in seen_answers))
    if a.logs:
        out = subprocess.run(shlex.split(a.logs), check=True, capture_output=True, text=True)
        logs = out.stdout + out.stderr
        check("it is not in the logs", bool(logs) and SECRET not in logs, "empty log" if not logs else "")
        check("no password or master key in the logs", password not in logs and os.environ.get("SOC_MASTER_KEY", SECRET) not in logs)
    else:
        not_run.append("secret in the logs (no --logs)")

    if a.data:
        out = subprocess.run([x.replace("{}", SECRET) for x in shlex.split(a.data)], capture_output=True, text=True)
        check("it is not in the stored data", out.returncode == 1 and not out.stdout, out.stdout or out.stderr)
    else:
        not_run.append("secret in the stored data (no --data)")

    print()
    for x in not_run:
        print("NOT RUN  " + x)
    print(f"{len(failed)} failed" if failed else "all checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
