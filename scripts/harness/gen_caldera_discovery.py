#!/usr/bin/env python3
"""Generates the Caldera Discovery replay for the emulation harness.

Writes content/harness/caldera-discovery/:

* event-logs.json: what Caldera's sandcat agent ran, in the layout of
  Caldera's operation event logs (the ground truth);
* logs/audit.log: the auditd records soc-agent would send from the two lab
  hosts during the run: the agent's commands *and* the normal activity
  around them (an administrator's SSH session, a monitoring agent, cron, an
  Ansible run and a Jenkins build), so the scorecard also counts alerts that
  belong to no step - false positives.

The operation is modelled on the first real Discovery run in the Oracle A1
lab (2026-12-04: Caldera 5.3.0, Discovery adversary, atomic planner, one
command per beacon, sandcat running as root with no login session) and on
the Linux discovery abilities of Caldera's stockpile plugin, plus three
cloud-credential steps for the environment rust-soc is deployed in. The
real export could not be copied out of the lab, so command texts follow
the stockpile abilities and are not a byte-for-byte copy of that run.
Every value is synthetic: private IPs, reserved host names. Deterministic.

產生 Caldera Discovery 重播資料：event-logs.json 是 sandcat 代理執行的指令
（標準答案），logs/audit.log 是兩台實驗主機在演練期間送出的 auditd 記錄，
包含攻擊指令與周邊正常活動（管理員 SSH、監控代理、cron、Ansible、Jenkins），
因此評分也會計算誤報。所有值皆為虛構。

Usage: python3 scripts/harness/gen_caldera_discovery.py
"""

import json
import os
from datetime import datetime, timedelta, timezone

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
OUT = os.path.join(ROOT, "content", "harness", "caldera-discovery")
BASE = datetime(2026, 12, 3, 6, 0, 0, tzinfo=timezone.utc)
RS, GS = "\x1e", "\x1d"
UNSET = 4294967295
UIDS = {"root": 0, "alice": 1000, "deploy": 1002, "jenkins": 112, "zabbix": 113}
SANDCAT_PID = 1450
TARGET = "lab01"


def at(t):
    return BASE + timedelta(seconds=t)


def caldera_time(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_arg(i, a):
    if any(c in a for c in " \"'") or any(ord(c) < 0x21 or ord(c) > 0x7E for c in a):
        return f"a{i}=" + a.encode().hex().upper()
    return f'a{i}="{a}"'


class Audit:
    def __init__(self):
        self.lines = []
        self.serial = 20000
        self.pid = 30000

    def next_pid(self):
        self.pid += 1
        return self.pid

    def execve(self, host, t, user, login, argv, exe, pid, ppid, cwd="/"):
        """One program start. `login` is the login user, or None for none."""
        self.serial += 1
        uid = UIDS[user]
        auid = UIDS[login] if login else UNSET
        ses = 4 if login else UNSET
        msg = f"audit({t.timestamp():.3f}:{self.serial}):"
        comm = os.path.basename(exe)[:15]
        records = [
            f"node={host} type=SYSCALL msg={msg} arch=c00000b7 syscall=221 success=yes exit=0 "
            f"a0=aaaad1e0a8b0 a1=aaaad1e0a900 a2=aaaad1e0a920 a3=0 items=2 ppid={ppid} pid={pid} "
            f"auid={auid} uid={uid} gid={uid} euid={uid} ses={ses} comm=\"{comm}\" exe=\"{exe}\" "
            f'key="rust-soc-exec"{GS}ARCH=aarch64 SYSCALL=execve AUID="{login or "unset"}" UID="{user}"',
            f"node={host} type=EXECVE msg={msg} argc={len(argv)} "
            + " ".join(audit_arg(i, a) for i, a in enumerate(argv)),
            f'node={host} type=CWD msg={msg} cwd="{cwd}"',
            f"node={host} type=EOE msg={msg}",
        ]
        self.lines.append(RS.join(records))

    def shell(self, host, t, user, login, command, ppid, children, cwd="/"):
        """`sh -c command` and the programs the shell starts, 10 ms apart."""
        sh = self.next_pid()
        self.execve(host, t, user, login, ["sh", "-c", command], "/usr/bin/dash", sh, ppid, cwd)
        for i, (argv, exe) in enumerate(children, 1):
            self.execve(host, t + timedelta(milliseconds=10 * i), user, login, argv, exe,
                        self.next_pid(), sh, cwd)
        return sh


# (ability id, name, tactic, technique id, technique name, command, programs the shell starts)
STEPS = [
    ("c0da588f", "Identify active user", "discovery", "T1033", "System Owner/User Discovery",
     "whoami", [(["whoami"], "/usr/bin/whoami")]),
    ("335cea7b", "Find local users", "discovery", "T1087.001", "Account Discovery: Local Account",
     "cut -d: -f1 /etc/passwd | grep -v '_' | grep -v '#'",
     [(["cut", "-d:", "-f1", "/etc/passwd"], "/usr/bin/cut"),
      (["grep", "-v", "_"], "/usr/bin/grep"), (["grep", "-v", "#"], "/usr/bin/grep")]),
    ("c1cd6388", "Discover system information", "discovery", "T1082", "System Information Discovery",
     "uname -a", [(["uname", "-a"], "/usr/bin/uname")]),
    ("13379ae1", "Find OS version", "discovery", "T1082", "System Information Discovery",
     "cat /etc/os-release", [(["cat", "/etc/os-release"], "/usr/bin/cat")]),
    ("e8017c46", "Find network interfaces", "discovery", "T1016",
     "System Network Configuration Discovery",
     "ip -4 addr show", [(["ip", "-4", "addr", "show"], "/usr/sbin/ip")]),
    ("85341c8c", "Collect ARP details", "discovery", "T1018", "Remote System Discovery",
     "arp -a", [(["arp", "-a"], "/usr/sbin/arp")]),
    ("5c4dd985", "Find network connections", "discovery", "T1049",
     "System Network Connections Discovery",
     "ss -tunap", [(["ss", "-tunap"], "/usr/bin/ss")]),
    ("3b5db901", "Find user processes", "discovery", "T1057", "Process Discovery",
     "ps aux | grep root", [(["ps", "aux"], "/usr/bin/ps"), (["grep", "root"], "/usr/bin/grep")]),
    ("3b5db901", "Find user processes", "discovery", "T1057", "Process Discovery",
     "ps aux | grep alice", [(["ps", "aux"], "/usr/bin/ps"), (["grep", "alice"], "/usr/bin/grep")]),
    ("3b5db901", "Find user processes", "discovery", "T1057", "Process Discovery",
     "ps aux | grep www-data",
     [(["ps", "aux"], "/usr/bin/ps"), (["grep", "www-data"], "/usr/bin/grep")]),
    ("9b0e8ae9", "Security software discovery", "discovery", "T1518.001",
     "Software Discovery: Security Software Discovery",
     "ps aux | egrep -i 'wazuh|osquery|falcon|auditd' | grep -v egrep",
     [(["ps", "aux"], "/usr/bin/ps"),
      (["egrep", "-i", "wazuh|osquery|falcon|auditd"], "/usr/bin/egrep"),
      (["grep", "-v", "egrep"], "/usr/bin/grep")]),
    ("5a5f1cd6", "Discover running services", "discovery", "T1007", "System Service Discovery",
     "systemctl --type=service --state=running --no-pager",
     [(["systemctl", "--type=service", "--state=running", "--no-pager"], "/usr/bin/systemctl")]),
    ("ee54384f", "Find writable directories", "discovery", "T1083", "File and Directory Discovery",
     "find / -type d -user root \\( -perm -g+w -or -perm -o+w \\) 2>/dev/null",
     [(["find", "/", "-type", "d", "-user", "root", "(", "-perm", "-g+w", "-or", "-perm", "-o+w", ")"],
       "/usr/bin/find")]),
    ("lab-0001", "Ask the metadata service for the instance role's keys", "credential-access",
     "T1552.005", "Unsecured Credentials: Cloud Instance Metadata API",
     "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/",
     [(["curl", "-s", "http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
       "/usr/bin/curl")]),
    ("lab-0002", "Search for private keys and cloud credentials", "credential-access",
     "T1552.004", "Unsecured Credentials: Private Keys",
     "find / -name 'id_*' -o -path '*/.aws/credentials' -o -path '*/.kube/config' 2>/dev/null",
     [(["find", "/", "-name", "id_*", "-o", "-path", "*/.aws/credentials", "-o", "-path",
        "*/.kube/config"], "/usr/bin/find")]),
    ("lab-0003", "Scan the local network for SSH and databases", "discovery", "T1046",
     "Network Service Discovery",
     "nmap -sT -Pn -p 22,5432,3306 10.0.0.0/24",
     [(["nmap", "-sT", "-Pn", "-p", "22,5432,3306", "10.0.0.0/24"], "/usr/bin/nmap")]),
]


def background(audit):
    """Normal activity on lab01 and lab02 during the run (35 minutes)."""
    # A monitoring agent on lab01 (no login): its three checks every 6 minutes.
    for k in range(6):
        t = 30 + k * 360
        for j, (cmd, children) in enumerate([
            ("df -P", [(["df", "-P"], "/usr/bin/df")]),
            ("netstat -tulpn | sed 's/ +/ /g' | sort",
             [(["netstat", "-tulpn"], "/usr/bin/netstat"), (["sed", "s/ +/ /g"], "/usr/bin/sed"),
              (["sort"], "/usr/bin/sort")]),
            ("last -n 20", [(["last", "-n", "20"], "/usr/bin/last")]),
        ]):
            audit.shell(TARGET, at(t + j), "root", None, cmd, 612, children)
    # cron on both hosts every 5 minutes: each job has its own cron child.
    for k in range(7):
        for host in (TARGET, "lab02"):
            cron = audit.next_pid()
            audit.shell(host, at(60 + k * 300), "root", None,
                        "command -v debian-sa1 > /dev/null && debian-sa1 1 1", cron,
                        [(["debian-sa1", "1", "1"], "/usr/lib/sysstat/debian-sa1")])
    # An administrator's SSH session on lab01 (login alice, then sudo).
    t = 400
    for argv, exe in [
        (["uname", "-r"], "/usr/bin/uname"), (["df", "-h"], "/usr/bin/df"),
        (["ps", "aux"], "/usr/bin/ps"), (["ss", "-tlnp"], "/usr/bin/ss"),
        (["systemctl", "status", "nginx"], "/usr/bin/systemctl"),
        (["journalctl", "-u", "nginx", "-n", "50"], "/usr/bin/journalctl"),
        (["grep", "-r", "server_name", "/etc/nginx/sites-enabled"], "/usr/bin/grep"),
        (["find", "/etc/letsencrypt/live", "-name", "*.pem"], "/usr/bin/find"),
        (["nginx", "-t"], "/usr/sbin/nginx"),
        (["systemctl", "reload", "nginx"], "/usr/bin/systemctl"),
    ]:
        audit.execve(TARGET, at(t), "root", "alice", argv, exe, audit.next_pid(), 5120, "/root")
        t += 25
    # Ansible gathers facts on lab02 over SSH (login deploy).
    t = 900
    for cmd, children in [
        ("echo ~deploy && sleep 0", [(["sleep", "0"], "/usr/bin/sleep")]),
        ("( umask 77 && mkdir -p \"` echo /home/deploy/.ansible/tmp `\" ) && sleep 0",
         [(["mkdir", "-p", "/home/deploy/.ansible/tmp"], "/usr/bin/mkdir")]),
        ("/usr/bin/python3 /home/deploy/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py && sleep 0",
         [(["/usr/bin/python3", "/home/deploy/.ansible/tmp/ansible-tmp-1/AnsiballZ_setup.py"],
           "/usr/bin/python3.10")]),
    ]:
        audit.shell("lab02", at(t), "deploy", "deploy", cmd, 7001, children, "/home/deploy")
        t += 3
    py = audit.pid
    for argv, exe in [(["lsblk", "--list", "--noheadings", "--paths"], "/usr/bin/lsblk"),
                      (["/usr/bin/lsb_release", "-a"], "/usr/bin/lsb_release"),
                      (["hostname", "-f"], "/usr/bin/hostname")]:
        audit.execve("lab02", at(t), "deploy", "deploy", argv, exe, audit.next_pid(), py,
                     "/home/deploy")
        t += 1
    # A Jenkins build on lab02 (agent started by systemd: no login).
    t = 1500
    for cmd in [
        "git rev-parse --is-inside-work-tree", "git fetch --tags --force --progress origin",
        "git checkout -f 3f2a9c1", "cargo fmt --check", "cargo clippy --workspace -- -D warnings",
        "cargo test --workspace", "cargo build --release", "sha256sum target/release/app",
        "tar czf app.tar.gz -C target/release app", "rm -rf target/tmp",
    ]:
        audit.shell("lab02", at(t), "jenkins", None, cmd, 2100,
                    [([cmd.split()[0]] + cmd.split()[1:], "/usr/bin/" + cmd.split()[0])],
                    "/var/lib/jenkins/workspace/app")
        t += 40


def main():
    audit = Audit()
    background(audit)
    entries = []
    t = 120  # the agent's first beacon after the operation starts
    for i, (aid, name, tactic, tid, tname, cmd, children) in enumerate(STEPS):
        # Caldera queues the link, the agent collects it on its next beacon
        # (30 to 60 s later) and runs it at once.
        delegated = at(t)
        collected = at(t + 30 + (i * 7) % 31)
        audit_t = collected + timedelta(milliseconds=300)
        sh = audit.shell(TARGET, audit_t, "root", None, cmd, SANDCAT_PID, children)
        finished = audit_t + timedelta(seconds=1 if "find /" not in cmd and "nmap" not in cmd else 20)
        entries.append({
            "command": cmd,
            "plaintext_command": cmd,
            "delegated_timestamp": caldera_time(delegated),
            "collected_timestamp": caldera_time(collected),
            "finished_timestamp": caldera_time(finished),
            "status": 0,
            "platform": "linux",
            "executor": "sh",
            "pid": sh,
            "agent_metadata": {
                "paw": "qvzkmx", "group": "red", "architecture": "arm64", "username": "root",
                "location": "/opt/caldera-lab/sandcat", "pid": SANDCAT_PID, "ppid": 1,
                "privilege": "Elevated", "host": TARGET, "contact": "HTTP",
                "created": caldera_time(BASE - timedelta(minutes=5)),
            },
            "ability_metadata": {
                "ability_id": aid, "ability_name": name,
                "ability_description": name + " (replay modelled on Caldera's Discovery adversary).",
            },
            "operation_metadata": {
                "operation_name": "lab-discovery-replay",
                "operation_start": caldera_time(BASE),
                "operation_adversary": "Discovery (Caldera stockpile) + 3 cloud credential steps",
            },
            "attack_metadata": {"tactic": tactic, "technique_name": tname, "technique_id": tid},
        })
        t = (finished - BASE).total_seconds() + 5

    os.makedirs(os.path.join(OUT, "logs"), exist_ok=True)
    lines = sorted(audit.lines, key=lambda l: float(l.split("audit(")[1].split(":")[0]))
    with open(os.path.join(OUT, "logs", "audit.log"), "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(OUT, "event-logs.json"), "w", newline="\n") as f:
        json.dump(entries, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
