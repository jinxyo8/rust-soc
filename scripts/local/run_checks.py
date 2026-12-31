#!/usr/bin/env python3
"""Starts one run of the on-demand checks, waits for its end and says how it went.
For a schedule: docs/local-on-demand.md, "On a schedule". Python 3.9, nothing to install.
啟動一次按需檢查、等待結束並回報結果，供排程使用（見 docs/local-on-demand.md「定時執行」）。需要 Python 3.9，無須安裝套件。

    run_checks.py [--scope ID]... [--reports FOLDER]
                  [--aws CONNECTOR=PROFILE] [--gcloud CONNECTOR=SERVICE_ACCOUNT]

--scope    read only this scope; without it, every scope of the connectors that are on
           只讀取此範圍；未指定時讀取所有已啟用連接器的範圍
--reports  save the run's report in this folder, readable by you alone
           將執行報告存入此資料夾，僅限本人讀取
--aws, --gcloud   take keys for this run only from the CLI you are signed in to on this
           computer; they go to the server's memory and are saved nowhere
           由這台電腦上已登入的 CLI 取得僅用於本次執行的金鑰；只進入伺服器記憶體，不會儲存

The personal API key (role analyst) comes from the macOS login keychain, item
"rust-soc-checks-key", or from SOC_API_KEY where there is no keychain.
個人 API 金鑰（analyst 角色）取自 macOS 登入鑰匙圈的「rust-soc-checks-key」項目；沒有鑰匙圈時取自 SOC_API_KEY。

SOC_URL is the server, http://127.0.0.1:8080 unless set.
What it prints may end up in a log, so it never repeats what the aws, gcloud or security programs say.
輸出內容可能會寫入日誌，因此不會轉述 aws、gcloud 或 security 程式的任何訊息。

Exit code: 0 every scope was read in full; 1 some were not; 2 no run was started or its end is not known;
3 every scope was read, but the report asked for was not saved.
結束代碼：0 所有範圍均完整讀取；1 部分範圍未完整讀取；2 未能啟動執行，或不知道其結果；3 已完整讀取，但未能儲存所要求的報告。
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KEYCHAIN_ITEM = "rust-soc-checks-key"


class Stop(Exception):
    """No run was started, or its end is not known."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def output_of(*cmd):
    """What a program prints. Neither that nor its error text is ever shown: a debug
    setting or a sign-in helper may put keys, accounts and addresses into it."""
    no = subprocess.DEVNULL
    try:
        return subprocess.run(cmd, stdin=no, stdout=subprocess.PIPE, stderr=no, check=True, timeout=60).stdout.decode()
    except subprocess.CalledProcessError as e:
        why = f"ended with code {e.returncode}"
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as e:
        why = f"gave nothing ({type(e).__name__})"
    raise Stop(f"{cmd[0]} {why}; run it by hand to see why") from None


class Server:
    def __init__(self, url, key):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")):
            raise Stop("SOC_URL must be https://, or http:// on this computer")
        self.url, self.key = url.rstrip("/"), key
        # The key goes to this address only: past no proxy and no redirect.
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def ask(self, path, body=None, secret=False):
        """`secret`: the body holds keys, so words of the answer are not repeated."""
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"}
        try:
            with self.http.open(urllib.request.Request(self.url + path, data, headers), timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(e.read())["error"]
            except (OSError, ValueError, KeyError, TypeError):
                why = e.reason
            if secret:
                why = "(start a run on the Checks page to see why)"
            raise Stop(f"the server refused {path}: {e.code} {why}") from None

    def json(self, path, body=None, secret=False):
        return json.loads(self.ask("/api/v1" + path, body, secret))

    def wait_until_up(self, secs):
        """After the computer wakes, Docker takes a moment."""
        end = time.monotonic() + secs
        while True:
            try:
                return self.ask("/health")
            except OSError as e:
                if time.monotonic() > end:
                    raise Stop(f"no answer from {self.url}: {e}") from None
                time.sleep(2)


def pair(text):
    name, _, value = text.partition("=")
    if not name or not value:
        raise argparse.ArgumentTypeError("must be CONNECTOR=NAME")
    return name, value


def credentials(args):
    out = {}
    for connector, profile in args.aws:
        try:
            c = json.loads(output_of("aws", "configure", "export-credentials", "--profile", profile))
            out[connector] = {"access_key_id": c["AccessKeyId"], "secret_access_key": c["SecretAccessKey"]}
        except (ValueError, KeyError, TypeError):
            raise Stop("aws gave no credentials") from None
        if c.get("SessionToken"):
            out[connector]["session_token"] = c["SessionToken"]
    for connector, account in args.gcloud:
        token = output_of("gcloud", "auth", "print-access-token", f"--impersonate-service-account={account}")
        out[connector] = {"access_token": token.strip()}
    return out


def save_report(server, run, folder):
    if not run.get("report"):
        raise Stop("the server kept none for this run")
    page = server.ask(f"/api/v1/runs/{run['id']}/report")
    if hashlib.sha256(page).hexdigest() != run["report"]:
        raise Stop("it is not the one the run names")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, f"rust-soc-{run['started_at'][:10]}-{run['id']}.html")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(page)
    return path


def main():
    ap = argparse.ArgumentParser(description="Runs the on-demand checks once.")
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--reports")
    ap.add_argument("--aws", action="append", type=pair, default=[], metavar="CONNECTOR=PROFILE")
    ap.add_argument("--gcloud", action="append", type=pair, default=[], metavar="CONNECTOR=SERVICE_ACCOUNT")
    args = ap.parse_args()

    key = os.environ.get("SOC_API_KEY")
    if not key and sys.platform != "darwin":
        raise Stop("SOC_API_KEY is not set")
    key = key or output_of("security", "find-generic-password", "-s", KEYCHAIN_ITEM, "-w")
    server = Server(os.environ.get("SOC_URL", "http://127.0.0.1:8080"), key.strip())
    server.wait_until_up(60)
    scopes = args.scope or [
        s["id"] for c in server.json("/connectors")["connectors"] if c["enabled"] for s in c["scopes"]
    ]
    if not scopes:
        raise Stop("no connector is switched on")
    budget = server.json("/runs/preview", {"scopes": scopes})["budget"]
    keys = credentials(args)
    run = server.json("/runs", {"scopes": scopes, "credentials": keys}, secret=bool(keys))
    print(f"{run['started_at'][:19]}Z run {run['id']} started, {len(scopes)} scope(s)", flush=True)

    # The server ends a run at its own limit; this only stops waiting for a stuck one.
    end = time.monotonic() + budget["run_timeout_secs"] + 60
    while run["status"] == "running":
        if time.monotonic() > end:
            raise Stop("the run did not end in time")
        time.sleep(2)
        run = server.json(f"/runs/{run['id']}")

    for s in run["scopes"]:
        why = f": {s['error']['kind']}" if s.get("error") else ""
        print(f"  {s['scope']} {s['status']}, {s['records']} record(s){why}")
    c = run["changes"]
    print(f"  {run['status']}: {c['opened'] + c['reopened']} finding(s) opened, {c['resolved']} resolved, {c['retired']} retired")
    saved = True
    if args.reports:
        try:
            print("  report: " + save_report(server, run, args.reports))
        except (Stop, OSError) as e:
            saved = False
            print(f"FAIL: the report was not saved: {e}", file=sys.stderr)
    if run["status"] != "complete":
        return 1
    return 0 if saved else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Stop, OSError) as e:
        print(f"FAIL: {e}", file=sys.stderr)
    except Exception as e:  # Its text may hold what was sent, the API key included.
        print(f"FAIL: the API key or an answer of the server could not be used: {type(e).__name__}", file=sys.stderr)
    sys.exit(2)
