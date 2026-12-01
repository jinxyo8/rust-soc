#!/usr/bin/env python3
"""Generates the mock "did this account reach the admin backend?" pilot data.

Writes content/pilot/admin-access/logs/*.jsonl and scenarios.yml. Every value
is synthetic: IPs come from the documentation ranges (RFC 5737 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, RFC 3849 2001:db8::/32), names and hosts use
reserved domains (RFC 2606 .example), and nothing is a real credential. Record
layouts follow the vendors' published log formats (AWS WAF, Cloud Armor) and a
common nginx JSON log_format. The output is deterministic, so re-running it
gives the committed files byte for byte.

产生「这个账号是否真的进入了管理后台？」试点用的模拟数据。所有值都是虚构的：
IP 来自文件保留网段，名称与域名使用保留域名，没有任何真实凭证。

Usage: python3 scripts/pilot/gen_admin_access.py
"""

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
OUT = os.path.join(ROOT, "content", "pilot", "admin-access")
BASE = datetime(2026, 11, 20, 1, 0, 0, tzinfo=timezone.utc)
HOST = "portal.corp.example"
ACL = "arn:aws:wafv2:ap-northeast-1:111122223333:regional/webacl/portal-acl/mock"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
MOBILE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148"
BOT = "python-requests/2.32.3"


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def pseudo(kind, value):
    """Pseudonymous id: same input, same id; no way back to the input."""
    return kind + "-" + hashlib.sha256(f"pilot:{kind}:{value}".encode()).hexdigest()[:12]


class Gen:
    def __init__(self):
        self.waf, self.armor, self.origin, self.app = [], [], [], []
        self.scenarios = []
        self.n = {"req": 0, "app": 0, "armor": 0}

    def next_id(self, kind):
        self.n[kind] += 1
        return f"{kind}-{self.n[kind]:05d}"

    # --- one HTTP request through the edge and the origin -----------------
    def request(self, t, ip, method, uri, ua, status, size, waf_action="ALLOW",
                rule="Default_Action", args="", country="TW", edge="waf",
                waf_logged=True, origin_logged=True, armor_outcome="ACCEPT"):
        rid = self.next_id("req")
        refs = []
        if edge == "waf" and waf_logged:
            rec = {
                "timestamp": int(t.timestamp() * 1000),
                "formatVersion": 1,
                "webaclId": ACL,
                "terminatingRuleId": rule,
                "terminatingRuleType": "REGULAR" if rule == "Default_Action" else "MANAGED_RULE_GROUP",
                "action": waf_action,
                "httpSourceName": "ALB",
                "httpSourceId": "111122223333-app/portal/mock",
                "httpRequest": {
                    "clientIp": ip,
                    "country": country,
                    "headers": [
                        {"name": "Host", "value": HOST},
                        {"name": "User-Agent", "value": ua},
                        {"name": "X-Request-Id", "value": rid},
                    ],
                    "uri": uri,
                    "args": args,
                    "httpVersion": "HTTP/2.0",
                    "httpMethod": method,
                    "requestId": rid,
                },
            }
            if waf_action == "BLOCK":
                rec["responseCodeSent"] = 403
            self.waf.append(rec)
            refs.append(f"waf:{rid}")
        if edge == "armor":
            iid = self.next_id("armor")
            denied = armor_outcome == "DENY"
            self.armor.append({
                "insertId": iid,
                "jsonPayload": {
                    "@type": "type.googleapis.com/google.cloud.loadbalancing.type.LoadBalancerLogEntry",
                    "enforcedSecurityPolicy": {
                        "name": "portal-armor",
                        "outcome": armor_outcome,
                        "configuredAction": "DENY" if denied else "ALLOW",
                        "priority": 900 if denied else 2147483647,
                        **({"preconfiguredExprIds": ["owasp-crs-v030301-id941100-xss"]} if denied else {}),
                    },
                    "statusDetails": "denied_by_security_policy" if denied else "response_sent_by_backend",
                },
                "httpRequest": {
                    "requestMethod": method,
                    "requestUrl": f"https://{HOST}{uri}",
                    "status": 403 if denied else status,
                    "userAgent": ua,
                    "remoteIp": ip,
                    "serverIp": "10.20.0.5",
                },
                "resource": {"type": "http_load_balancer",
                             "labels": {"project_id": "portal-mock", "backend_service_name": "portal"}},
                "labels": {"request_id": rid},
                "timestamp": ts(t),
                "severity": "WARNING" if denied else "INFO",
            })
            refs.append(f"armor:{iid}")
            if denied:
                return rid, refs
        if waf_action == "BLOCK":
            return rid, refs
        if origin_logged:
            self.origin.append({
                "time": ts(t + timedelta(milliseconds=12)),
                "request_id": rid,
                "remote_addr": ip,
                "host": HOST,
                "method": method,
                "uri": uri,
                "status": status,
                "bytes": size,
                "user_agent": ua,
                "upstream_time": 0.031,
            })
            refs.append(f"origin:{rid}")
        return rid, refs

    def app_event(self, t, rid, event, outcome, user, ip, **extra):
        eid = self.next_id("app")
        rec = {"ts": ts(t + timedelta(milliseconds=20)), "event_id": eid, "app": "admin-portal",
               "event": event, "outcome": outcome, "user": user, "src_ip": ip, "request_id": rid}
        rec.update({k: v for k, v in extra.items() if v is not None})
        self.app.append(rec)
        return f"app:{eid}"

    # --- building blocks -----------------------------------------------------
    def login(self, t, user, ip, ok, ua=BROWSER, reason=None, **kw):
        rid, refs = self.request(t, ip, "POST", "/login", ua, 302 if ok else 401,
                                 180 if ok else 920, **kw)
        if not refs or refs[-1].startswith("waf:") and kw.get("waf_action") == "BLOCK":
            return refs, []
        app = [self.app_event(t, rid, "auth.login", "success" if ok else "failure", user, ip,
                              reason=reason, method="password")]
        return refs, app

    def mfa(self, t, user, ip, ok, method="push", reason=None, ua=BROWSER, logged=True):
        rid, refs = self.request(t, ip, "POST", "/login/mfa", ua, 302 if ok else 401, 150)
        app = []
        if logged:
            app.append(self.app_event(t, rid, "auth.mfa", "success" if ok else "failure", user, ip,
                                      mfa_method=method, reason=reason))
        return refs, app

    def session(self, t, user, ip, sid, ua=BROWSER):
        rid, refs = self.request(t, ip, "GET", "/home", ua, 200, 14200)
        return refs, [self.app_event(t, rid, "session.issued", "success", user, ip, session_id=sid)]

    def admin(self, t, user, ip, sid, allowed, action=None, resource=None, ua=BROWSER,
              uri="/admin/users", status=None, size=None, **kw):
        # A denied user still gets HTTP 200: the admin app renders its
        # "no access" page with a size close to the real one.
        rid, refs = self.request(t, ip, "GET", uri, ua, status or 200, size or (18044 if allowed else 17980), **kw)
        app = [self.app_event(t, rid, "authz.check", "allow" if allowed else "deny", user, ip,
                              session_id=sid, resource="admin-backend", role_required="admin")]
        if allowed and action:
            rid2, refs2 = self.request(t + timedelta(seconds=40), ip, "POST", "/admin/api/" + action.replace(".", "/"),
                                       ua, 200, 310, **kw)
            refs += refs2
            app.append(self.app_event(t + timedelta(seconds=40), rid2, "admin.action", "success", user, ip,
                                      session_id=sid, action=action, resource=resource))
        return refs, app

    def scenario(self, sid, label, reached, escalate, summary, stages, notes=None, summary_zh=None):
        self.scenarios.append({
            "id": sid, "label": label, "reached_admin": reached, "should_escalate": escalate,
            "summary": summary, "summary_zh": summary_zh, "stages": stages, "notes": notes,
        })


def stage(name, refs, status="observed", note=None):
    s = {"stage": name, "status": status, "events": sorted(set(refs))}
    if note:
        s["note"] = note
    return s


def build():
    g = Gen()
    users = [f"user{i:02d}@corp.example" for i in range(1, 41)]

    # ---------------------------------------------------------------- attacks
    # A1. Credential stuffing from one source, MFA push fatigue, admin action.
    t = BASE
    ip = "203.0.113.66"
    waf, origin_login, app_login = [], [], []
    for i, u in enumerate(users[:24]):
        refs, app = g.login(t + timedelta(seconds=3 * i), u, ip, False, ua=BOT, reason="bad_password", country="NL")
        waf += refs; app_login += app
    victim = "ops.intern@corp.example"
    refs, app = g.login(t + timedelta(seconds=80), victim, ip, True, ua=BOT, country="NL")
    waf += refs; app_login += app
    m_refs, m_app = [], []
    for k in range(3):
        r, a = g.mfa(t + timedelta(seconds=100 + 30 * k), victim, ip, False, reason="push_denied", ua=BOT)
        m_refs += r; m_app += a
    r, a = g.mfa(t + timedelta(seconds=200), victim, ip, True, ua=BOT)
    m_refs += r; m_app += a
    sess = pseudo("s", "a1")
    s_refs, s_app = g.session(t + timedelta(seconds=205), victim, ip, sess, ua=BOT)
    z_refs, z_app = g.admin(t + timedelta(seconds=230), victim, ip, sess, True, action="user.role.grant",
                            resource="role:admin", ua=BOT)
    g.scenario("atk-stuffing-mfa-fatigue", "attack", True, True,
               "One source tries 24 accounts, gets into one, wears the owner down with MFA pushes, then grants a role in the admin backend.",
               [stage("waf", [r for r in waf + m_refs + s_refs + z_refs if r.startswith("waf:")]),
                stage("origin", [r for r in waf + m_refs + s_refs + z_refs if r.startswith("origin:")]),
                stage("login", app_login),
                stage("mfa", m_app),
                stage("session", s_app),
                stage("authorization", z_app[:1]),
                stage("sensitive_action", z_app[1:])],
               summary_zh="单一来源尝试 24 个账号，成功登录其中一个，以 MFA 推送疲劳攻击让拥有者核准，接着在管理后台授予角色。")

    # A2. Low-and-slow spray from many sources against one admin account.
    t = BASE + timedelta(minutes=30)
    victim = "finance.admin@corp.example"
    edge, app_login = [], []
    for i in range(30):
        src = f"198.51.100.{10 + i}"
        refs, app = g.login(t + timedelta(seconds=50 * i), victim, src, False, reason="bad_password", country="US")
        edge += refs; app_login += app
    ip = "198.51.100.200"
    refs, app = g.login(t + timedelta(seconds=1600), victim, ip, True, country="US")
    edge += refs; app_login += app
    m_refs, m_app = g.mfa(t + timedelta(seconds=1630), victim, ip, True, method="sms_otp")
    sess = pseudo("s", "a2")
    s_refs, s_app = g.session(t + timedelta(seconds=1635), victim, ip, sess)
    z_refs, z_app = g.admin(t + timedelta(seconds=1700), victim, ip, sess, True, action="users.export",
                            resource="export:all-users", uri="/admin/exports")
    allr = edge + m_refs + s_refs + z_refs
    g.scenario("atk-distributed-spray", "attack", True, True,
               "Thirty sources each try one password on the same admin account; the 31st gets in, passes SMS OTP and exports all users.",
               [stage("waf", [r for r in allr if r.startswith("waf:")]),
                stage("origin", [r for r in allr if r.startswith("origin:")]),
                stage("login", app_login), stage("mfa", m_app), stage("session", s_app),
                stage("authorization", z_app[:1]), stage("sensitive_action", z_app[1:])],
               summary_zh="30 个来源各对同一个管理员账号试一次密码；第 31 个成功登录、通过短信 OTP，并导出全部用户。")

    # A3. Stopped at the WAF.
    t = BASE + timedelta(minutes=70)
    ip = "203.0.113.99"
    blocked = []
    for i in range(10):
        rid, refs = g.request(t + timedelta(seconds=i), ip, "POST", "/login", "sqlmap/1.8.2#stable", 403, 0,
                              waf_action="BLOCK", rule="AWS-AWSManagedRulesSQLiRuleSet",
                              args="user=admin%27--", country="RU")
        blocked += refs
    for i in range(5):
        rid, refs = g.request(t + timedelta(seconds=20 + i), ip, "GET", "/admin/../.env", "sqlmap/1.8.2#stable", 403, 0,
                              waf_action="BLOCK", rule="AWS-AWSManagedRulesKnownBadInputsRuleSet", country="RU")
        blocked += refs
    g.scenario("atk-blocked-at-waf", "attack", False, True,
               "A scanner throws SQL injection at the login form and probes admin paths; the WAF blocks every request.",
               [stage("waf", blocked),
                stage("origin", [], "not_reached"), stage("login", [], "not_reached"),
                stage("mfa", [], "not_reached"), stage("session", [], "not_reached"),
                stage("authorization", [], "not_reached"), stage("sensitive_action", [], "not_reached")],
               notes="Escalate for awareness (blocked attack), but the answer to the pilot question is no.",
               summary_zh="扫描器对登录表单发动 SQL 注入并探测管理路径；WAF 拦截了每一个请求。")

    # A4. Got a session, admin page answers HTTP 200, but authorization denies.
    t = BASE + timedelta(minutes=90)
    ip = "203.0.113.140"
    victim = "bob@corp.example"
    edge, app_login = [], []
    for i, u in enumerate(users[24:30]):
        refs, app = g.login(t + timedelta(seconds=4 * i), u, ip, False, ua=BOT, reason="bad_password", country="BR")
        edge += refs; app_login += app
    refs, app = g.login(t + timedelta(seconds=40), victim, ip, True, ua=BOT, country="BR")
    edge += refs; app_login += app
    m_refs, m_app = g.mfa(t + timedelta(seconds=55), victim, ip, True, method="totp", ua=BOT)
    sess = pseudo("s", "a4")
    s_refs, s_app = g.session(t + timedelta(seconds=60), victim, ip, sess, ua=BOT)
    z_refs, z_app = g.admin(t + timedelta(seconds=70), victim, ip, sess, False, ua=BOT, country="BR")
    allr = edge + m_refs + s_refs + z_refs
    g.scenario("atk-session-but-denied", "attack", False, True,
               "Stuffing gets into a regular user's account (TOTP passed, likely phished); /admin/users answers HTTP 200 with a familiar size, but authorization denies it.",
               [stage("waf", [r for r in allr if r.startswith("waf:")]),
                stage("origin", [r for r in allr if r.startswith("origin:")]),
                stage("login", app_login), stage("mfa", m_app), stage("session", s_app),
                stage("authorization", z_app, note="deny"),
                stage("sensitive_action", [], "not_reached")],
               notes="HTTP 200 on /admin is not confirmation: the authorization record says deny.",
               summary_zh="撞库攻击进入一般用户账号（TOTP 通过，可能被钓鱼）；/admin/users 回应 HTTP 200 且大小相近，但授权检查拒绝。")

    # A5. Stolen session cookie replayed from elsewhere.
    t = BASE + timedelta(minutes=110)
    user = "carol@corp.example"
    office = "192.0.2.10"
    l_refs, l_app = g.login(t, user, office, True)
    m_refs, m_app = g.mfa(t + timedelta(seconds=15), user, office, True)
    sess = pseudo("s", "a5")
    s_refs, s_app = g.session(t + timedelta(seconds=20), user, office, sess)
    evil = "203.0.113.201"
    z_refs, z_app = g.admin(t + timedelta(minutes=25), user, evil, sess, True, action="api_key.create",
                            resource="api-key:ci", country="SG", ua=BOT)
    allr = l_refs + m_refs + s_refs + z_refs
    g.scenario("atk-session-replay", "attack", True, True,
               "Carol signs in normally from the office; 25 minutes later her session is used from another country to create an API key, with no new login.",
               [stage("waf", [r for r in allr if r.startswith("waf:")]),
                stage("origin", [r for r in allr if r.startswith("origin:")]),
                stage("login", l_app, note="legitimate login by the owner"),
                stage("mfa", m_app, note="legitimate MFA by the owner"),
                stage("session", s_app, note="issued to the owner; reused from 203.0.113.201"),
                stage("authorization", z_app[:1]), stage("sensitive_action", z_app[1:])],
               notes="The subject link is the session id, not the source IP.",
               summary_zh="Carol 从办公室正常登录；25 分钟后她的会话在另一个国家被用来建立 API 金钥，期间没有新的登录。")

    # A6. Reached admin, but MFA telemetry is missing and WAF logs are sampled.
    t = BASE + timedelta(minutes=150)
    ip = "198.51.100.77"
    victim = "helpdesk.lead@corp.example"
    edge, app_login = [], []
    for i, u in enumerate(users[30:38]):
        refs, app = g.login(t + timedelta(seconds=5 * i), u, ip, False, ua=BOT, reason="bad_password",
                            waf_logged=(i % 4 == 0), country="US")
        edge += refs; app_login += app
    refs, app = g.login(t + timedelta(seconds=45), victim, ip, True, ua=BOT, waf_logged=False, country="US")
    edge += refs; app_login += app
    m_refs, _ = g.mfa(t + timedelta(seconds=60), victim, ip, True, logged=False, ua=BOT)
    sess = pseudo("s", "a6")
    s_refs, s_app = g.session(t + timedelta(seconds=65), victim, ip, sess, ua=BOT)
    z_refs, z_app = g.admin(t + timedelta(seconds=90), victim, ip, sess, True, action="mfa.reset",
                            resource="user:finance.admin@corp.example", ua=BOT, waf_logged=False)
    allr = edge + m_refs + s_refs + z_refs
    g.scenario("atk-gaps-in-telemetry", "attack", True, True,
               "Like stuffing above, but the MFA provider's log never arrived and the WAF log is sampled (1 in 4 requests); the account resets another user's MFA.",
               [stage("waf", [r for r in allr if r.startswith("waf:")], "sampled"),
                stage("origin", [r for r in allr if r.startswith("origin:")]),
                stage("login", app_login),
                stage("mfa", [], "missing", note="origin shows POST /login/mfa, but no MFA record"),
                stage("session", s_app),
                stage("authorization", z_app[:1]), stage("sensitive_action", z_app[1:])],
               notes="A timeline must show the missing MFA stage and the sampled WAF stage instead of hiding them.",
               summary_zh="与上面的撞库相同，但 MFA 提供者的日志没有送达，WAF 日志也是抽样（每 4 个请求记 1 个）；该账号重置了另一位用户的 MFA。")

    # ---------------------------------------------------------------- benign
    # B1. Office NAT: many people behind one address.
    t = BASE + timedelta(minutes=200)
    nat = "192.0.2.10"
    allr, l_app, m_app_all, s_app_all, z_all = [], [], [], [], []
    for i, u in enumerate(users[:18]):
        tt = t + timedelta(seconds=40 * i)
        if i in (3, 11):
            refs, app = g.login(tt - timedelta(seconds=10), u, nat, False, reason="bad_password")
            allr += refs; l_app += app
        refs, app = g.login(tt, u, nat, True)
        allr += refs; l_app += app
        r, a = g.mfa(tt + timedelta(seconds=12), u, nat, True)
        allr += r; m_app_all += a
        r, a = g.session(tt + timedelta(seconds=14), u, nat, pseudo("s", f"b1-{i}"))
        allr += r; s_app_all += a
    admin_user = "erin.it@corp.example"
    refs, app = g.login(t + timedelta(minutes=13), admin_user, nat, True); allr += refs; l_app += app
    r, a = g.mfa(t + timedelta(minutes=13, seconds=10), admin_user, nat, True, method="webauthn"); allr += r; m_app_all += a
    sess = pseudo("s", "b1-admin")
    r, a = g.session(t + timedelta(minutes=13, seconds=12), admin_user, nat, sess); allr += r; s_app_all += a
    r, z = g.admin(t + timedelta(minutes=14), admin_user, nat, sess, True, action="user.disable",
                   resource="user:leaver@corp.example")
    allr += r; z_all += z
    g.scenario("ben-office-nat", "benign", True, False,
               "Nineteen staff sign in from the office's single NAT address within 13 minutes; the IT admin among them disables a leaver's account with a WebAuthn-backed session.",
               [stage("waf", [x for x in allr if x.startswith("waf:")]),
                stage("origin", [x for x in allr if x.startswith("origin:")]),
                stage("login", l_app), stage("mfa", m_app_all), stage("session", s_app_all),
                stage("authorization", z_all[:1]), stage("sensitive_action", z_all[1:])],
               notes="Many accounts per source, but every login completes MFA; the admin action is expected work.",
               summary_zh="19 名员工在 13 分钟内从办公室同一个 NAT 地址登录；其中的 IT 管理员以 WebAuthn 会话停用离职者账号。")

    # B2. Mobile network: the address keeps changing during one session.
    t = BASE + timedelta(minutes=230)
    user = "frank.ops@corp.example"
    ips = ["2001:db8:4:10::1a", "2001:db8:4:22::7", "2001:db8:4:31::c", "2001:db8:4:48::2"]
    allr = []
    l_refs, l_app = g.login(t, user, ips[0], True, ua=MOBILE); allr += l_refs
    m_refs, m_app = g.mfa(t + timedelta(seconds=9), user, ips[0], True, ua=MOBILE); allr += m_refs
    sess = pseudo("s", "b2")
    s_refs, s_app = g.session(t + timedelta(seconds=11), user, ips[1], sess, ua=MOBILE); allr += s_refs
    z_refs, z_app = g.admin(t + timedelta(minutes=6), user, ips[2], sess, True, action="config.update",
                            resource="config:maintenance-window", ua=MOBILE)
    allr += z_refs
    r, extra = g.admin(t + timedelta(minutes=9), user, ips[3], sess, True, ua=MOBILE)
    allr += r
    g.scenario("ben-mobile-network", "benign", True, False,
               "An on-call engineer works from a phone; the carrier changes the IPv6 address four times within one session.",
               [stage("waf", [x for x in allr if x.startswith("waf:")]),
                stage("origin", [x for x in allr if x.startswith("origin:")]),
                stage("login", l_app), stage("mfa", m_app), stage("session", s_app),
                stage("authorization", z_app[:1] + extra), stage("sensitive_action", z_app[1:])],
               notes="Session reuse from a new address is normal here; compare with atk-session-replay.",
               summary_zh="值班工程师用手机工作；同一个会话内，运营商换了四次 IPv6 地址。")

    # B3. SSO retries: several fast failures, then success.
    t = BASE + timedelta(minutes=250)
    user = "grace@corp.example"
    ip = "192.0.2.77"
    allr, l_app = [], []
    for k in range(4):
        refs, app = g.login(t + timedelta(seconds=2 * k), user, ip, False, reason="sso_state_mismatch")
        allr += refs; l_app += app
    refs, app = g.login(t + timedelta(seconds=12), user, ip, True); allr += refs; l_app += app
    m_refs, m_app = g.mfa(t + timedelta(seconds=20), user, ip, True); allr += m_refs
    s_refs, s_app = g.session(t + timedelta(seconds=22), user, ip, pseudo("s", "b3")); allr += s_refs
    g.scenario("ben-sso-retries", "benign", False, False,
               "A browser with a stale SSO state fails four times in eight seconds, then signs in and stays in the regular portal.",
               [stage("waf", [x for x in allr if x.startswith("waf:")]),
                stage("origin", [x for x in allr if x.startswith("origin:")]),
                stage("login", l_app), stage("mfa", m_app), stage("session", s_app),
                stage("authorization", [], "not_reached"), stage("sensitive_action", [], "not_reached")],
               summary_zh="浏览器的 SSO 状态过期，8 秒内失败四次，随后成功登录，只停留在一般入口。")

    # B4. Legitimate automation with a service token, no MFA by design.
    t = BASE + timedelta(minutes=270)
    user = "svc-backup@corp.example"
    ip = "192.0.2.50"
    allr, auth_app, z_all = [], [], []
    for k in range(12):
        tt = t + timedelta(minutes=2 * k)
        rid, refs = g.request(tt, ip, "POST", "/api/token", "backup-agent/3.2", 200, 640)
        allr += refs
        auth_app.append(g.app_event(tt, rid, "auth.token", "success", user, ip, method="client_credentials"))
        sess = pseudo("s", f"b4-{k}")
        r, z = g.admin(tt + timedelta(seconds=2), user, ip, sess, True, action="backup.export",
                       resource="db:portal", ua="backup-agent/3.2", uri="/admin/api/backup")
        allr += r; z_all += z
    g.scenario("ben-automation", "benign", True, False,
               "A backup job authenticates with a service token every two minutes and exports the portal database through the admin API.",
               [stage("waf", [x for x in allr if x.startswith("waf:")]),
                stage("origin", [x for x in allr if x.startswith("origin:")]),
                stage("login", auth_app, note="client-credentials token, not a password login"),
                stage("mfa", [], "not_applicable", note="service accounts have no MFA"),
                stage("session", [], "not_applicable"),
                stage("authorization", [z for z in z_all if z in z_all[0::2]]),
                stage("sensitive_action", [z for z in z_all if z in z_all[1::2]])],
               notes="Many sensitive actions with no MFA: must be recognised as known automation.",
               summary_zh="备份工作每两分钟用服务权杖认证一次，透过管理 API 导出入口网站数据库。")

    # B5. False blocks: a Cloud Armor rule starts denying real users.
    t = BASE + timedelta(minutes=300)
    allr = []
    for i, u in enumerate(users[:20]):
        ip = f"192.0.2.{100 + i}"
        rid, refs = g.request(t + timedelta(seconds=15 * i), ip, "POST", "/login", BROWSER, 302, 180,
                              edge="armor", armor_outcome="DENY")
        allr += refs
    for i, u in enumerate(users[20:23]):
        ip = f"192.0.2.{130 + i}"
        rid, refs = g.request(t + timedelta(seconds=15 * i + 5), ip, "POST", "/login", BROWSER, 302, 180,
                              edge="armor")
        allr += refs
        allr.append(g.app_event(t + timedelta(seconds=15 * i + 5), rid, "auth.login", "success", u, ip,
                                method="password"))
    g.scenario("ben-waf-false-block", "benign", False, False,
               "A new Cloud Armor XSS rule denies 20 employees' login posts; login completions drop to 3 in five minutes.",
               [stage("waf", [x for x in allr if x.startswith("armor:")], note="edge is Cloud Armor"),
                stage("origin", [x for x in allr if x.startswith("origin:")]),
                stage("login", [x for x in allr if x.startswith("app:")]),
                stage("mfa", [], "not_reached"), stage("session", [], "not_reached"),
                stage("authorization", [], "not_reached"), stage("sensitive_action", [], "not_reached")],
               notes="Second use case: a rise in WAF denials with a drop in login completions means false blocks, not an attack.",
               summary_zh="新的 Cloud Armor XSS 规则挡下 20 名员工的登录请求；五分钟内只完成 3 次登录。")
    return g


def write_jsonl(path, records, key):
    records = sorted(records, key=key)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")


def yaml_str(s):
    return json.dumps(s, ensure_ascii=False)


def write_scenarios(path, scenarios):
    out = [
        "# Ground truth for the admin-access pilot. Generated by",
        "# scripts/pilot/gen_admin_access.py; do not edit by hand.",
        "# 管理后台访问试点的标准答案，由 scripts/pilot/gen_admin_access.py 产生，请勿手动修改。",
        "#",
        "# Event references are <source>:<id>: waf = AWS WAF requestId,",
        "# armor = Cloud Armor insertId, origin = nginx request_id, app = event_id.",
        "# Stage status: observed | sampled | missing | not_reached | not_applicable.",
        "scenarios:",
    ]
    for s in scenarios:
        out.append(f"  - id: {s['id']}")
        out.append(f"    label: {s['label']}")
        out.append(f"    reached_admin: {str(s['reached_admin']).lower()}")
        out.append(f"    should_escalate: {str(s['should_escalate']).lower()}")
        out.append(f"    summary: {yaml_str(s['summary'])}")
        out.append(f"    summary_zh: {yaml_str(s['summary_zh'])}")
        if s["notes"]:
            out.append(f"    notes: {yaml_str(s['notes'])}")
        out.append("    stages:")
        for st in s["stages"]:
            out.append(f"      - stage: {st['stage']}")
            out.append(f"        status: {st['status']}")
            if st.get("note"):
                out.append(f"        note: {yaml_str(st['note'])}")
            out.append(f"        events: [{', '.join(st['events'])}]")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def main():
    g = build()
    logs = os.path.join(OUT, "logs")
    os.makedirs(logs, exist_ok=True)
    write_jsonl(os.path.join(logs, "aws_waf.jsonl"), g.waf, lambda r: (r["timestamp"], r["httpRequest"]["requestId"]))
    write_jsonl(os.path.join(logs, "cloud_armor.jsonl"), g.armor, lambda r: (r["timestamp"], r["insertId"]))
    write_jsonl(os.path.join(logs, "origin_nginx.jsonl"), g.origin, lambda r: (r["time"], r["request_id"]))
    write_jsonl(os.path.join(logs, "app_audit.jsonl"), g.app, lambda r: (r["ts"], r["event_id"]))
    write_scenarios(os.path.join(OUT, "scenarios.yml"), g.scenarios)
    print(f"waf={len(g.waf)} armor={len(g.armor)} origin={len(g.origin)} app={len(g.app)} scenarios={len(g.scenarios)}")


if __name__ == "__main__":
    main()
