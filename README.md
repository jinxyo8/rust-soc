# rust-soc

[English](#english) · [中文](#中文)

## English

An open-source security operations platform written in Rust: a SIEM first, growing into a full SOC. Phase 1 proves one loop: cloud and server logs come in, and an analyst asks questions about them in English or Chinese. The AI writes SQL, the analyst sees and edits it, and the SQL runs on DataFusion.

> Status: Phase 1 under construction. Not ready for production.

### Design rules

- **One crate per module, each behind a trait.** A new feature is a new implementation plus one registration line, not a change to the core.
- **Dependencies point down only.** Upper modules talk through the REST API or the write-ahead log.
- **Three stable contracts:** the OCSF Arrow schema (`soc-schema`), the DataFusion logical plan (every query frontend), and the versioned REST API (`/api/v1`).
- **Saved searches store SQL, never the natural-language question**, so results are repeatable.
- **No loss, no double count.** A source acknowledges its input only after the WAL has stored the events. A store write that fails part way, records replayed after a restart, and a forwarder that sends a batch again because it missed the answer are stored once (see *Collection agent*).
- **Private editions are plugins.** Internal or paid features implement the same traits; the core is never patched privately.

### Crates

| Crate | Role |
|---|---|
| `soc-schema` | OCSF-oriented event model and its Arrow schema (Apache-2.0) |
| `soc-wal` | Segmented write-ahead log with CRC checks and crash recovery |
| `soc-pipeline` | Reads the WAL, batches events and writes them to storage |
| `soc-ingest` | `Source` trait, `SourceContext`, syslog, HTTP and object storage (S3 / GCS) sources |
| `soc-store` | `Store` trait; GreptimeDB backend and a local Parquet backend |
| `soc-query` | `QueryFrontend` trait; guarded, read-only SQL on DataFusion |
| `soc-ai` | `LlmProvider` trait; AI ask mode (question to SQL) with field masking |
| `soc-detect` | Scheduled-query alert rules, scheduler and alert history |
| `soc-sigma` | Sigma rules translated to checked SQL; logsource mappings and the bundled content pack |
| `soc-coverage` | MITRE ATT&CK matrix, rule tags and detection coverage (covered, blind, none) |
| `soc-cases` | Alert triage (status, assignee, disposition, notes) and cases with a timeline |
| `soc-pipes` | Piped, Splunk-style search language compiled to checked SQL |
| `soc-investigate` | AI investigation agent: read-only queries step by step, then a report |
| `soc-respond` | Response playbooks: proposed on alerts, run only after an analyst approves |
| `soc-agent` | Collection agent: follows log files on a host and sends them to HTTP sources |
| `soc-script` | Add-on scripts in sandboxed Luau: parsers and event transforms |
| `soc-notify` | `Notifier` trait; webhook (HMAC-signed), email, Slack and Telegram channels |
| `soc-auth` | Local accounts: Argon2id passwords, TOTP MFA, recovery codes, sessions, roles; OpenID Connect sign-in and personal API keys (ADR 0039) |
| `soc-secrets` | `Secrets` trait; master key and encrypted secret store (XChaCha20-Poly1305) |
| `soc-checks` | On-demand checks over read-only cloud and HIDS inventories: runs, assets, findings |
| `soc-api` | REST API under `/api/v1` |
| `soc-harness` | Scores detection against an adversary emulation run (MITRE Caldera event logs) |
| `soc-server` | The server binary |

```
 UI / tools ──► soc-api ──► soc-ai ──► soc-query ──► soc-store ──► GreptimeDB
                   │                                     ▲
 sources ──► soc-ingest ──► soc-wal ──► soc-pipeline ────┘
                   └──────── soc-schema (shared by all) ─────────
```

### Quick start

With Docker (GreptimeDB plus rust-soc):

```sh
export SOC_API_TOKEN=$(openssl rand -hex 32)   # service token for scripts and integrations
export SOC_VECTOR_TOKEN=$(openssl rand -hex 32) # forwarders push to the "vector" source with it; it cannot read events
export SOC_AI_API_KEY=sk-...        # optional: DeepSeek or another OpenAI-compatible API
docker compose run --rm soc create-admin admin # first admin; type a password (12+ characters)
docker compose up -d
open http://localhost:8080          # sign in, then set up multi-factor sign-in
```

The compose file publishes port 8080 on this machine only, because it is plain HTTP. For other machines, put a reverse proxy with TLS (Caddy, nginx) in front and set `[auth] cookie_secure = true`; or publish it as it is with `SOC_HTTP_BIND=0.0.0.0`. A proxy on the machine itself reaches `127.0.0.1:8080`. One that runs in a container does not: put it on this compose project's network and send it to `soc:8080`. In the container the server runs as the user `soc` (uid 10001), not root, and takes over a data volume that an older image wrote as root; files you mount, such as a config or rule folder, must be readable by that user (`chmod o+r`), or set `SOC_RUN_AS_ROOT=1`.

To check that an installation works end to end, run `scripts/smoke.sh` against it (it needs `curl`, `jq` and `python3`; the variables are at its top). It sends syslog and HTTP events, searches them with SQL, pipes and Discover, waits for an alert rule to fire, and opens and closes a case. CI runs it on every change against a freshly built server, and runs this Docker quick start the same way when the Docker files change and once a week.

**Releasing.** A tag `v*` ships a release only when its commit is on `main`, CI passed there and `CHANGELOG.md` has its section and `Cargo.toml` its version; the image and `latest` move only after that. These checks live in a file that anyone who can push workflows can change, so limit who can release in the repository settings as well:

1. Settings, Rules, Rulesets, **New tag ruleset**: target `v*`, restrict creations, updates and deletions, with only yourself on the bypass list.
2. Settings, Environments, `release`: add yourself as required reviewer, and allow deployments from tags `v*` (and `main`, for rebuilding an image) only. The release then waits for your approval before anything is published.
3. Settings, Rules, Rulesets, a branch ruleset for `main`: require a pull request and the CI checks.

Release builds: each [release](https://github.com/jinxyo8/rust-soc/releases) has archives of `soc-server` and `soc-agent` for Linux (x86_64, arm64), `soc-agent` for macOS (arm64), and a `SHA256SUMS` file. The container image is `ghcr.io/jinxyo8/rust-soc`, for Linux on x86_64 and arm64 (such as AWS Graviton or Oracle Ampere A1); Docker picks the right one. Changes between versions are in [CHANGELOG.md](CHANGELOG.md).

**Retention.** `retention_days` under `[store]` sets how many days of events to keep. The local store defaults to 30 and removes older days every hour, by when events came in, not only by the time they give: an event that claims to be a year old stays as long as the others that arrived with it. (With an archive, a day leaves by its own date once it is archived.) On GreptimeDB it becomes the events table's TTL at start (`ALTER TABLE events SET 'ttl'`), so GreptimeDB drops older data itself. Without it, a GreptimeDB table keeps everything, so set it before taking in real data. Dead letters and cases are not covered.

### Accounts and sign-in

- **First admin:** `soc-server create-admin <name>` (or `docker compose run --rm soc create-admin <name>`) with the server stopped. The password comes from `SOC_ADMIN_PASSWORD` or standard input, never the command line.
- **Multi-factor sign-in** is required by default: at first sign-in, add the shown key to an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…) and enter its code. Ten one-time recovery codes are shown once.
- **Roles:** `viewer` searches and reads alerts; `analyst` also uses AI ask, saves searches and manages alert rules; `admin` also manages users (`/api/v1/users`).
- **Protection:** Argon2id password hashes, lockout after 5 failed attempts for 15 minutes, sessions end after 8 idle hours or 24 hours, HttpOnly SameSite=Strict session cookie, and every action is in the audit log with the user who did it. Set `cookie_secure = true` under `[auth]` when serving over HTTPS.
- **Scripts:** `SOC_API_TOKEN` still works as `Authorization: Bearer <token>` with the admin role. Before any user exists and with no token set, the API stays open, so create the admin before exposing the server.
- **Production profile:** when `[api] listen` is reachable from other machines (anything but `127.0.0.1`, `::1` or `localhost`), the server refuses to start with an open API (no users and no API token), an API token under 32 characters, or an HTTP source that takes events from anyone (`allow_anonymous`) or has no token of its own (`token_secret`, at least 16 characters, not the API token). On such a server the ingest route takes only the source's own token, never the API token, so a forwarder's credential can push events but cannot read anything. `[api] profile = "lab"` turns the refusal into warnings; loopback servers are not checked.
- **Credentials stay in:** alerts sent to channels (webhook, email, Slack, Telegram) and everything sent to an external AI provider have credentials removed first: `password=` and other credential fields, `Authorization` headers and bearer tokens, `user:password@` in URLs, JWTs, private keys, and AWS, GitHub, Slack, OpenAI and Google keys become `[REDACTED]`. Nothing is put back; the stored events and alerts keep the original text.
- **Health:** `GET /api/v1/health` says `degraded`, with the reasons under `problems`, when the store refuses writes, alert rules fail (a correlation over its event limit included), a source stopped (`stopped_sources`), Sigma rules or exceptions could not be loaded (`detections.failed`), or the WAL backlog is over `[wal] backlog_limit` (default 100,000 events) or grew for five minutes running.

### Secrets

Passwords and keys (M365 client secret, SMTP password, webhook keys, AI key, GreptimeDB password, the API token) live in an encrypted store, not in config files. Config refers to them by name (`client_secret_env`, `password_env`, `secret_env`, `api_key_env`, `token_env`); a stored secret wins over an environment variable of the same name, so existing setups keep working.

```sh
soc-server secret set SOC_M365_CLIENT_SECRET   # value from stdin or SOC_SECRET_VALUE
soc-server secret list                          # names only
soc-server secret delete SOC_M365_CLIENT_SECRET
```

Run these with the server stopped, or use **Settings** in the web UI (admins) or the admin API (`GET /api/v1/secrets`, `PUT/DELETE /api/v1/secrets/{name}`), which never return values. Restart after a change; the M365 source picks up its secret at the next sign-in, and the AI key applies at once.

The **master key** encrypts the store and users' TOTP secrets. It comes from `SOC_MASTER_KEY` (64 hex characters or base64, e.g. `openssl rand -hex 32`) or else from `master.key`, which is created in the data directory on first start. Keep the key apart from the data and back it up: without it, stored secrets and MFA cannot be read. A wrong key stops startup with a clear error.

From source, with the local Parquet store:

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

Send logs:

- **Syslog:** UDP port 5514 (RFC 5424 and RFC 3164). RFC 3164 times carry no zone and are read as UTC; set `timezone = "Asia/Taipei"` on the source when its hosts write local time.
- **Hosts with a wrong clock:** rules read events at most 7 days old by their own time. When a syslog or HTTP source gets events more than six days behind, the managed rule "Events with old times" alerts once a day per host (low severity). Set `late_notices = false` on a source you load old logs through.
- **Vector** (Linux, Docker, Kubernetes): see `deploy/vector.toml`; it posts JSON lines to `/api/v1/ingest/vector`.
- **Wazuh and ELK** already in place: a copy of Wazuh's `alerts.json` (parser `wazuh_alerts`) and of Logstash's events (parser `ecs`, ECS documents), without changing either; see `docs/wazuh-elk.md`.
- **Windows event logs** through Winlogbeat or Elastic Agent (parser `ecs`, source type `ecs:windows`): Sigma's `product: windows` rules (services `security`, `system`, `sysmon`, `powershell`; categories such as `process_creation`, `registry_set`, `process_access`, `ps_script`) read the event data under its Windows names (`Image`, `CommandLine`, `TargetUserName`, `EventID`, ...). Fourteen Windows rules ship in `content/sigma/windows/` (ADR 0045).
- **Any app:** `curl -X POST localhost:8080/api/v1/ingest/http_json --data-binary @events.jsonl`
- **Cloud buckets** (CloudTrail, AWS WAF, GCP logs in Cloud Storage): an `object_store` source in the config, see `config/soc.example.toml`.
  - **Files that cannot be read** (no access to the key) are tried again after a minute, then less often, up to an hourly try, and never before files that have not failed. A damaged or oversized file (`max_file_bytes`, 512 MiB unpacked) keeps the records before the damage; the dead letters say where it stopped.
  - **New files within seconds:** set `notify = "sqs"` with `queue_url` (S3 event notifications sent to SQS directly, through SNS, or through EventBridge), or `notify = "pubsub"` with `subscription = "projects/<p>/subscriptions/<s>"` (Cloud Storage notifications). Credentials are the bucket's own (environment, instance role, IRSA, service account). The AWS role needs `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the queue; the GCP account needs Pub/Sub Subscriber on the subscription. A message is deleted only after its file's events are stored, and a full listing still runs every `sweep_interval_secs` (default 3600) to catch anything the queue missed.
- **Microsoft 365** (Entra ID sign-ins, Exchange, SharePoint, Teams): an `m365` source that reads the Office 365 Management Activity API. Register an Entra app with the `ActivityFeed.Read` application permission, grant admin consent, and put its client secret in `SOC_M365_CLIENT_SECRET`.

Ask a question, or write SQL:

```sh
curl -H "Authorization: Bearer $SOC_API_TOKEN" -d '{"question":"本周谁创建了访问密钥？"}' \
     -H 'content-type: application/json' localhost:8080/api/v1/ask
curl -H "Authorization: Bearer $SOC_API_TOKEN" -H 'content-type: application/json' \
     -d "{\"sql\":\"SELECT actor_user_name, count(*) FROM events WHERE api_operation = 'CreateAccessKey' AND time > now() - INTERVAL '7 days' GROUP BY 1\"}" \
     localhost:8080/api/v1/query
```

Every query needs a time range on `time`, is read-only, and is capped in rows and run time.

For keyword search in `message` and `raw_data`, use `matches_term(message, 'failed')`. It matches whole words and phrases and is case-sensitive; write `matches_term(lower(message), 'failed')` to match any case. On GreptimeDB it uses the full-text index; the local store runs it as a scan. GreptimeDB's `matches(message, 'error OR timeout')` query syntax works on GreptimeDB only; the local store refuses it when the query is checked.

### Parsers

Built-in parsers (CloudTrail and Cloud Logging records can also come from the providers' MCP servers, see [Cloud data through MCP servers](#cloud-data-through-mcp-servers)): `json`, `syslog`, `auditd` (Linux audit records, see [Commands on Linux hosts](#commands-on-linux-hosts-auditd)), `aws_vpcflow`, `zeek`, `suricata_eve`, `netfilter`, `pgaudit` and `mysql_audit` (see [Network and database logs](#network-and-database-logs)), `cloudtrail`, `aws_waf`, `gcp_audit`, `gcp_cloud_armor`, `m365`, and `nginx_access` (nginx "combined" access logs, written in VRL: `content/parsers/nginx_access.vrl`).

New log formats are VRL programs ([Vector Remap Language](https://vrl.dev)), added in config without code:

```toml
[[parsers]]
name = "my_app"
file = "parsers/my_app.vrl"      # or: source = '''...'''
source_type = "myapp:auth"        # optional; default vrl:<name>
```

The program gets each record as `.` (the JSON object, or `{"message": "<line>"}` for text) and sets fields named like the events table's columns: `.time`, `.class_uid`, `.activity_id`, `.severity_id`, `.actor_user_name`, `.src_endpoint_ip`, `.http_response_code`, and so on. Other fields are kept in `unmapped`. `abort` drops a record; setting `.` to an array makes several events. Sources use the parser by name (`parser = "my_app"`). A program that does not compile stops startup with VRL's error message. Network, environment, system and crypto functions are left out, so a parser cannot make requests or read secrets.

Try a parser on sample lines before using it:

```sh
soc-server parser test my_app samples.log --config soc.toml
```

### Alerts

Configure channels under `[[notify]]` in the config (`webhook`, `email`, `slack` or `telegram`; secrets come from environment variables or the secret store), then create a rule:

```sh
curl -H "Authorization: Bearer $SOC_API_TOKEN" -H 'content-type: application/json' localhost:8080/api/v1/alerts/rules -d '{
  "name": "Root logins",
  "sql": "SELECT actor_user_name, src_endpoint_ip FROM events WHERE time > now() - INTERVAL '"'"'1 day'"'"' AND received_time >= $window_start AND received_time < $window_end AND actor_user_name = '"'"'root'"'"'",
  "interval_secs": 300, "severity": "high", "channels": ["soc-webhook"]
}'
```

`$window_start` and `$window_end` make each run look at newly arrived events exactly once, including logs that arrive late. `POST /api/v1/alerts/rules/{id}/test` runs a rule without notifying; `GET /api/v1/alerts/history` lists fired alerts. Webhooks carry `X-Soc-Signature: sha256=HMAC(secret, "{timestamp}.{body}")` when `secret_env` is set.

**One alert per host, user or IP.** A rule raises one alert per entity in a run: the host, else the session, the user, then the source address of each row (the order automatic cases use), and the alert says which (`entity`, such as `host:web01`). When 21 hosts match in one minute, that is 21 alerts, one case each when a second rule fires on the host, and one message per channel: a digest that lists them (`[alerts] digest = false` sends each alert). Activity that goes on adds its rows to the open alert and notifies no one; the entity alerts again after 15 quiet minutes (or twice the rule's interval), or after an hour as a reminder. `throttle_secs` holds back new alerts per entity. One run raises at most `[alerts] max_entity_alerts` (50) alerts; the rest share one summary alert. `group_by` on a rule (or `group-by:` in a Sigma rule) names the groups: kinds (`host`, `session`, `user`, `ip`) or result columns, with the threshold counting each group; `[]` keeps one alert per run, as does a rule with a threshold and no `group_by`. See ADR 0031.

**Chat channels.** `type = "slack"` posts to an incoming webhook (`url_env` names the secret that holds the URL; Mattermost and Rocket.Chat accept the same payload), and `type = "telegram"` sends through the Bot API (`token_env` for the bot token, `chat_id` a number or `@channel`, optional `thread_id` and `silent`). A chat message is short: severity and rule name, the count and window, the description, the first five rows and the alert id; the SQL and the remaining rows stay in the web UI. Rows come from logs, so they are treated as untrusted: Slack text is escaped (`<!channel>` and links in a log line stay plain text, and the table sits in a code block the data cannot close), and Telegram messages are sent without a `parse_mode`. Webhook URLs and bot tokens are never written to the log or an error message, and the same retry rules apply (5xx, 408 and 429 are retried). See ADR 0028.

### Detections (Sigma)

[Sigma](https://sigmahq.io) rules run as alert rules. rust-soc ships two content packs, tagged with MITRE ATT&CK and on by default: cloud (`content/sigma/cloud`, 19 rules for AWS CloudTrail, GCP audit, Microsoft 365 and web access logs, including text written to instruct an AI in web requests and PHP files run from upload folders) and Linux (`content/sigma/linux`, 34 rules: on syslog auth messages, root SSH logins, new local users, users added to sudo/wheel/admin, sudo and pkexec refusals, and sudo commands naming /etc/shadow; on commands from auditd, a web server account starting a shell, commands that change SSH authorized_keys, search for SUID programs, and send data to ntfy.sh, webhook.site and similar services; on auditd file watches, SSH `authorized_keys` opened for writing, which also catches `echo key >> authorized_keys`, a shell builtin that starts no program; from the steps public reports name most often in intrusions into Linux servers, most of them by coinminer and botnet crews, a download piped into a shell, a security agent, SELinux or AppArmor switched off, the host firewall switched off or emptied, a program started from /dev/shm or a hidden folder in /tmp, a program named like a kernel thread, a cryptocurrency miner, a reverse shell, shell history or system logs cleared and auditing switched off, plus file watches for cron tables, systemd units, shell startup files and /etc/ld.so.preload; and, from the discovery and credential-access set, a command asking the cloud metadata service for credentials (AWS, Google Cloud, Tencent Cloud, Alibaba Cloud), a search for private keys or cloud credential files, a command naming the Kubernetes service account token, and a network scanner or `nc -z` against another host, plus two quiet building blocks for correlations, discovery programs and `sh -c` commands from processes with no login session). Add your own folders under `[detections]`:

```toml
[detections]
dirs = ["rules/sigma"]
channels = ["soc-webhook"]
interval_secs = 300
```

At every start the rules are brought in step with the files: new ones are added, changed ones updated and removed ones deleted. They show in `GET /api/v1/alerts/rules` with an `origin` such as `sigma:bundled/aws_root_account_usage.yml`, and can be switched on or off but not edited or deleted through the API; change the file instead. The health page lists files that could not be used and why.

`content/sigma/mappings.yml` says how a Sigma `logsource` maps onto events: which `source_type`s it covers and which Sigma fields are event columns. For JSON logs (CloudTrail, GCP, M365, WAF) any other field is read from the original record by path, e.g. `userIdentity.type`, so vendor field names work as they are. Supported: field lists and wildcards, `contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`, `s`), `exists`, `cidr` (IPv4 and IPv6, the same on both stores), `expand` with `%name%` placeholders from named lists, null values, keywords, and conditions with `and`, `or`, `not`, `1 of` and `all of`. Matching is case-insensitive, as in Sigma. Rules using anything else (`base64`, `cased`, aggregations) are refused with a message naming the feature.

**Lists and lookups** (ADR 0032). A list is a small table whose first column is its values: office ranges, admin accounts, an address-to-site table. Define them in `[[lists]]` (a CSV, JSON or one-value-per-line file, re-read when it changes, or inline values) or in Settings, Lists (admin, audited). Sigma rules and exceptions use a list with `src_ip|expand|cidr: '%office_nets%'`; pipes add its columns with `| lookup sites ip as src output site`; `src_ip=10.0.0.0/8` in a search, a Discover filter or `cidrmatch('10.0.0.0/8', src_ip)` match a range. Changing a list reloads the rules that use it. Two list names are the **asset and identity inventory** (ADR 0033): `assets` (host, ip address or range, importance, owner, role, silent_after) and `identities` (user, importance, owner, role). Alerts about them show the importance and owner, cases get a priority from P1 to P4, and an asset that stops sending events for longer than `silent_after` shows on the health page.

**Threat-intel feeds** (ADR 0034). `[[intel.feeds]]` reads lists of bad addresses, domains, URLs and file hashes from a URL (with a key) or a file, as plain text, CSV, STIX 2.1 or MISP, and keeps them fresh. Each new window of events is checked against them, and a host that met an indicator gets one "Threat intel match" alert whose `intel` column names the indicator and the feed; newly added indicators are also looked for in the week before they arrived. Settings shows each feed and checks a value; the health page names feeds that fail or expire. No feed data ships with rust-soc: each feed has its own licence.

**Entity pages** (ADR 0035). Click a host, user, address or AI agent on an alert or case to see what rust-soc knows about it on one page: its inventory record, the threat-intel feeds that list it, its alerts and cases, how many events it sent in the last day and week, and the users, hosts, addresses and log sources most often seen with it (each a link to its own page). `GET /api/v1/entities/host/web01` returns the same. An AI agent's page also shows its row of the `agents` list, where it was seen, and its actions, tools and destinations in the last 24 hours, with the ones outside its list marked (ADR 0047). AI investigations and automatic triage get these facts too (without owners), so the model knows an alert is about a critical server with an open case before it runs a query.

**ATT&CK coverage** (ADR 0036). Each rule carries the MITRE ATT&CK techniques and tactics it looks for (`attack`): a Sigma rule's come from its `attack.t1098.004` and `attack.persistence` tags (an id MITRE revoked becomes its replacement), a correlation adds its base rules', and a custom rule sets `attack` (and `source_types`, the log types it reads) through the API. Alerts, cases and notifications show them. The Coverage page draws the ATT&CK Enterprise matrix with each technique coloured by what the rules can actually see: **covered** (an enabled rule whose log source sent events in the last 7 days), **blind** (a rule exists, but it is off or its log source is silent) or **no rule**, with the rules, alerts and true positives behind each cell; a technique a Caldera replay detected is marked "R". `GET /api/v1/coverage?days=30` returns the same, and `GET /api/v1/coverage/navigator` an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer (scores 2, 1, 0). The matrix (ATT&CK v20.1) is pinned in `content/attack/`, made by `scripts/attack/gen_attack_matrix.py` from MITRE's STIX data; ATT&CK® is © The MITRE Corporation, used under its terms of use.

**Rule versions, test mode and retrohunts** (ADR 0037). Every change to a rule's definition is a new version in `rule_versions.jsonl` (who, when, why, the whole definition); the Rules page shows them with a diff, and a custom rule can restore an old one (`GET /api/v1/alerts/rules/{id}/versions`, `POST .../versions/{n}/restore`). Each alert records the version that raised it. A rule in **test mode** keeps its alerts, marked `test`, but notifies no one, opens no case and is not triaged; its alerts are counted apart in alert volume, so you can measure a rule's noise before promoting it (`POST /api/v1/alerts/rules/{id}/mode`). Sigma rules with status `test` start in test mode; `[detections] experimental = "test"` does the same for `experimental` ones (the default is `live`, because the bundled rules are all experimental). A **retrohunt** runs a rule over a past range (up to `[query] max_range_days`) through the scheduler's own code on its own clock, so it finds what the rule would have raised then, without notifying anyone (`POST /api/v1/alerts/rules/{id}/retrohunt {"from","to"}`, `GET /api/v1/retrohunts`); the Rules page offers one over the last 7 days after you save a rule. Health turns degraded when an enabled rule falls more than three intervals behind.

**First-seen rules** (ADR 0038). A rule with `new_terms` alerts only on rows whose key (one to five result columns) was not seen in the last `history_days` (30): a first IAM change by a principal, a first sudo by a user on a host, a first SSH source address for a user. Sigma rules say it with a rust-soc extension, `x-rust-soc: { new_terms: { fields: [userIdentity.arn], history_days: 30 } }`; custom rules set `new_terms` through the API or the rule form. Before its first run the rule learns the keys of its history, so day one does not alert on what already existed, and the keys it remembers survive restarts (`first_seen.jsonl`). An alert about a host or user the inventory marks as high or critical is raised one severity level. Six starter rules ship: AWS IAM changes and access keys, Google Cloud service account keys, Linux sudo, programs run from /tmp or /dev/shm, and SSH source addresses.

**Archive** (ADR 0042). With `[archive]` set (`s3://`, `gs://` or `file://`), each day of events is written as Parquet with a checksummed manifest a day before retention removes it, and kept for `keep_days` (365). The search page's "Include archive" switch searches those days in place with DataFusion, together with the hot days, for ranges up to `max_range_days`; `POST /api/v1/archive/verify` checks the files against their manifests.

**Case workflow** (ADR 0043). Response plans in `[[case_templates]]` give matching cases a task list (owner, status, when done, all on the timeline). Cases keep the IPs, users, hosts, hashes and domains from their alerts, with threat-intel matches and other cases that share them, carry TLP and PAP labels, and download as a Markdown report. The Cases page shows the last 30 days of time to acknowledge and time to close (`GET /api/v1/cases/metrics`).

**Enrichment and ticketing** (ADR 0044). A playbook's `enrich` step asks AbuseIPDB, VirusTotal, RDAP and the internal lists about the alert's IPs, domains, hashes, users and hosts as soon as the run is proposed, so the analyst sees the answers before approving; later steps can branch on them with `if`. Alerts can open Jira issues and page PagerDuty, and two actions disable leaked AWS and GCP keys.

**Content packs and SigmaHQ import** (ADR 0046). New detection content can arrive without a release: `soc-server content update <file|url>` checks a pack's ed25519 signature against `[content] trusted_keys`, shows which rules it adds, changes or removes, and with `--apply` installs it (an older version needs `--allow-downgrade`); its rules start in test mode. `soc-server sigma import <dir> --filter product=linux` tries a folder of Sigma rules such as SigmaHQ's against the bundled samples and lists each rule it cannot use with the reason; `--out` copies the usable ones ready for `content pack`. A pack can also carry on-demand checks (`checks/`, ADR 0049).

**AI agents** (ADR 0047). Coding agents (Claude Code, Codex, Gemini CLI, Aider) and the MCP servers they start are recognised when they start (auditd, Auditbeat, Wazuh) and become entities of their own: their events carry an `agent_id`, and alerts and cases about an agent group by agent. List the agents you run on purpose, with owner, hosts and what each may do, in the reserved list `agents`; an agent that starts and is not listed raises "Undeclared AI agent" once a day (shadow AI). `GET /api/v1/agents` shows declared and seen agents. The processes an agent starts carry its id too, and its credential file reads, connections (with model API calls named), cloud API calls and calls to rust-soc's MCP server are tagged and compared with what its row allows; install `deploy/auditd/rust-soc-agents.rules` for connections and credential watches. Rules alert on an agent reading credentials, connecting off its list, calling a tool outside its list, changing IAM, running away, or using Bedrock or Vertex AI from a new place, on model API keys in any log (masked in storage), and on the injected chain of untrusted input, credential read and egress within 15 minutes. "Undeclared AI agent" only records until `[agents] alert_undeclared = true`.

**Correlation rules** ([Sigma correlations](https://github.com/SigmaHQ/sigma-specification)) join the events of other rules: `event_count` (at least N events per group), `value_count` (at least N distinct values of a field per group), `temporal` (every rule matched for the group, any order) and `temporal_ordered` (in the listed order), within a `timespan` (1 s to 7 days). Base rules are named by `id`, `name` or file name. `group-by` fields are read through each base rule's own log source, so one name can join different log types, and `aliases` give a field another name per rule (`request_id` is `httpRequest.requestId` in AWS WAF). Base rules used only by correlations stay quiet unless the correlation sets `generate: true`. Each run reads the base rules' events received up to the window's end and reaching one timespan back, plus the `delay` of their log sources for late logs (5 minutes for agent and syslog sources, an hour for bucket and API sources; set per source in `mappings.yml`), slides the timespan over each group in time order, and raises one alert per group and burst that this window's events completed (a burst is every span that meets the condition, joined while they follow within one timespan; two bursts a quiet timespan apart are two alerts). The alert's row is the group, with first and last time, counts and event ids (up to 50: the first and the latest). The run reads all of these events, in pages of the query row limit (`[query] max_rows`); with more than `[alerts] max_correlation_events` (250,000) the window is read in shorter parts, down to ten seconds. If even that is too much, the rule raises an alert saying which time it could not evaluate and goes on with the next part, so a flood neither stops the rule nor hides anything without anyone knowing. Events without a group-by value (an audit record without a host, say) cannot join a group; the scheduler logs how many of each window's events it left out. A burst that goes on past one window does not alert or notify again: its new events are added to its alert, so the alert keeps the whole burst's evidence. The group alerts again after a quiet timespan, or after an hour of a sustained burst (a reminder). The bundled pack has seven: 20 or more different commands on one host in a minute (`linux_command_burst`, the tempo of AI-driven intrusions), 8 or more different `sh -c` commands from one process with no login session in 30 minutes (`linux_daemon_shell_commands`, medium: implants, emulation agents and web shells that run one command at a time; CI agents look the same, so exclude them), 5 or more different discovery programs (`whoami`, `id`, `uname`, `ps`, `ip`, `ss`, ...) run by one account in one login within 10 minutes (`linux_discovery_burst`, low: a weak signal that administrators also raise), a web server shell followed by an SSH key change or by data sent to ntfy.sh and similar (critical), 50 or more rejected VPC flows from one address in a minute (`net_vpcflow_rejected_scan`, a scan), and six or more POSTs from one client to one PHP, ASP, JSP or CGI page in two minutes (`web_post_burst_one_page`, a web shell or command injection driven one command at a time).

**Exceptions.** Leave events out of named rules without editing the rule files (so updates keep applying): `[[detections.exceptions]]` with `rules` (id, name or file name), a required `reason`, an optional `expires` date and `when`, a Sigma selection with modifiers. On a single rule it applies wherever the rule is used, correlations included; on a correlation, to that correlation only. Only events the selection matches are left out: an event without a field it reads (missing or null) is kept. The reason (and the optional `owner`) is added to the rule's description; an expired exception, or a name that matches no rule, is listed under `failed` in `/api/v1/health`. A running server loads its rules again when an exception expires. With `exception_max_days` and `exception_require_owner` under `[detections]`, exceptions without an owner or with no `expires` within that many days are not applied, and `soc-server sigma test` exits with an error on any exception problem, so CI can gate the config. See ADR 0027.

```toml
[detections]
exception_max_days = 90
exception_require_owner = true

[[detections.exceptions]]
rules = ["linux_daemon_shell_commands"]
reason = "Jenkins agents on the build hosts run varied shell commands"
owner = "platform team"
expires = "2027-03-31"
when = { User = "jenkins", ComputerName = ["ci-01", "ci-02"] }
```

See the SQL a rule turns into (with exceptions applied), or why it cannot be used:

```sh
soc-server sigma test rules/sigma/my_rule.yml --config soc.toml
```

`content/sigma/samples/` holds sample logs with the number of hits each bundled rule must have on them; CI runs every rule over them on the local store and on GreptimeDB.

### Decoys

A decoy (honeytoken) is a value nobody has a reason to use: a fake access key left in a config file, an account nobody logs in with, an address nothing talks to, a DNS name nothing resolves. Any event that names one is an intruder, a leaked copy or a test, so it alerts at once, from any source, with plain SQL: no model is involved.

```toml
[decoys]
channels = ["oncall"]          # default: the [detections] channels
# severity = "critical"        # default
# interval_secs = 60
# throttle_secs = 0           # default: every touch is written to the alert history

[[decoys.items]]
name = "backup key"
kind = "text"                  # anywhere in raw_data, message or URL; at least 8 characters
value = "AKIA2E0A8F3B244C9986"
note = "in /srv/app/.env on web01"

[[decoys.items]]
name = "old vault"
kind = "ip"                    # an event's source or destination address
value = "10.0.9.9"

[[decoys.items]]
name = "svc_backup"
kind = "user"                  # an event's user, or the account an audit record names (acct)
value = "svc_backup"

[[decoys.items]]
name = "vault-old"
kind = "host"                  # an event's host, or the whole name in raw_data or URL (DNS queries)
value = "vault-old.corp.example"
```

Each decoy becomes an alert rule with an `origin` of `decoy:<name>`, changed in the config, not through the API, and it cannot be switched off or put in test mode there either: a decoy is removed from `[decoys]`. Matching ignores case; a text value is also matched as a JSON record stores it (`C:\\x` as `C:\\\\x`), a host only as a whole name (not `vault-old.corp.example.test`), and an IPv6 address in its short and long spellings. Each run looks back as far as the query time limit (`max_range_days`) by event time. A bad decoy (a short text value, an address that does not parse, two decoys with one name or value, a channel not in `[[notify]]`) stops the server with a message before anything changes, since a decoy that never fires looks just like quiet. Plant decoys where only an intruder would look (config files, a database table nobody reads, a fake `~/.aws/credentials`), never in a place your own tools scan, or the scanner sets them off. Rules are visible to every account that can read alert rules, and alerts with their rows may go to the AI provider, so use values that are worthless anywhere else. See ADR 0024.

### Triage and cases

The **Alerts** page lists fired alerts, newest first, filtered by status, severity and assignee; the tab shows how many are new. Pick an alert to see its sample rows, assign it, acknowledge it, add notes, open its query in search, or close it as a **true positive**, **benign** or **false positive** (closing needs one of these). Reopening clears the verdict.

Select related alerts and choose **New case from selected** to start a case. A case has a title, severity (by default the highest of its alerts), status (`open`, `in_progress`, `closed`), assignee, its alerts and a timeline of every change and comment, each with who made it and when. An alert is in at most one case. Closing a case needs a disposition, which its alerts that are still open get as well.

**Automatic cases.** Alerts about the same subject within an hour go into one case on their own, opened by "auto grouping" when the second alert arrives. The subject is the first found in the alert's rows: host (`device_hostname`, or a correlation's `ComputerName`), session, user, then source address; host comes first because users like `root` exist everywhere. The case takes the highest severity of its alerts, one level higher once they come from three different rules, so three medium signals on one host make one high case. Grouped alerts stay `new` in the queue, analysts can move them in and out as usual, and a closed case is never reopened. Set `[cases] auto_group = false` to turn it off; `group_window_mins` and `escalate_after_rules` tune it.

Viewers can read everything; analysts and admins make changes. Assignees must be existing, enabled accounts. Every change is in the audit log. API: `GET /api/v1/alerts/fired`, `POST /api/v1/alerts/fired/{id}/triage`, `GET /api/v1/alerts/summary`, and `/api/v1/cases` (list, open, `PATCH`, `/comments`, `/alerts`); see `crates/soc-api/src/cases.rs`.

### Alert volume

The **Rules** page and `soc-server alerts volume` count each rule's alerts per day and how analysts closed them: alerts, average per day, the busiest day, how many are still open, and how many were closed as **true positive**, **benign** or **false positive**. **Noise** is the share of closed alerts that were benign or false positives. Days are local dates in the time zone you choose (UTC by default; the Rules page follows the chart time-zone button), and enabled rules that raised nothing are listed too, so silent rules are visible. A rule's average counts only the days it existed and the history is kept.

API: `GET /api/v1/alerts/volume?days=14&tz=Asia/Taipei` (1 to 90 days, an IANA time zone name or `UTC`; viewers can read it). CLI, which reads the data directory without writing to it and can run while the server runs: `soc-server alerts volume --days 14 --tz Asia/Taipei` (add `--json` for the API's JSON).

How SOCs use it: review the noisiest rules every week. A rule whose closed alerts are mostly benign needs an exception (`[[detections.exceptions]]`); mostly false positives, its logic or threshold needs changing; true positives mean keep it as it is. The daily total is the team's load: if it outgrows what analysts can read, that is the time to prioritise alerts with risk scoring, not before.

It counts what the alert history keeps. The history file is rotated at 20 MB and one old file is kept, so a busy server forgets its oldest alerts; the page and the CLI say so when days may be missing alerts.

### Dashboards

The **Dashboards** page shows panels of checked SQL over a chosen time range (last hour to last 7 days), with a strip of new alerts and open cases on top. Panels draw a line chart, bar chart, single number or table depending on the result's shape (or as set). rust-soc ships a read-only **SOC overview**: event count, events by log type over time, top source IPs, users and cloud API calls, HTTP errors, events by severity, and the latest high-severity events.

To make your own, write a query on the search page and choose **Add to dashboard**: give a dashboard name (an existing one or a new one) and a panel title. Panel SQL can use `$from` and `$to` (the chosen range) and `$bucket` (an interval for about 60 steps, as in `date_bin($bucket, time)`); the server fills them in and checks the query like any other. Dashboards are stored in `dashboards.json` in the data directory. API: `/api/v1/dashboards` (list, create, `PUT`, `DELETE`) and `POST /api/v1/dashboards/{id}/panels/{n}/run` with `{ "from", "to" }`.

### Piped search

Besides SQL, the search page has a **Pipe** mode for searches in the style of Splunk's SPL:

```
sourcetype=aws:cloudtrail user=root earliest=-7d | stats count dc(src) as ips by api_operation | sort -count | head 10
sourcetype=nginx:access status>=400 | top limit=5 src
"failed password" earliest=-1h | timechart span=5m count by host
```

Before the first `|`: `field=value` (case-insensitive; `*` wildcards; `field=*` means the field is present), `!=`, `<`, `>`, `<=`, `>=`, bare words and "quoted phrases" (full-text on the message), `AND`, `OR`, `NOT`, parentheses, and the time range with `earliest=-24h` / `latest=-1h` (`s`, `m`, `h`, `d`, `w`, `now` or an ISO timestamp; default the last 24 hours). Field names are the event columns, plus short names: `sourcetype`, `source`, `user`, `src`/`src_ip`, `dest`/`dest_ip`, `src_port`, `dest_port`, `host`, `status`, `uri`/`url`, `method`, `user_agent`, `_time`, `_raw`. `status` compared with a number is the HTTP status code (`status>=400`, also in `| where`); otherwise it is the event's own status (`status=Failure`), as it is in `stats ... by status`.

Commands: `where <SQL expression>`, `eval name = <SQL expression>, ...`, `stats count, count(f), dc(f), sum/avg/min/max(f) [as name] ... [by f, ...]`, `timechart [span=1h] <aggs> [by f]`, `top [limit=N] f`, `rare`, `sort [N] -f, +g`, `head [N]`, `fields [-] f, ...`, `table f, ...`, `rename f as g, ...`, `dedup [N] f, ...`. In `where` and `eval`, use event column names (`actor_user_name`, not `user`, which SQL reads as a keyword).

A pipe compiles to one SQL statement that is checked like any other query (read-only, time range, row and time limits); **Compiled SQL** shows it, and **Edit as SQL** continues in SQL mode. Saving or adding to a dashboard stores the compiled SQL. API: `POST /api/v1/query/pipe` and `/api/v1/query/pipe/check` with `{ "pipe": "..." }`.

### Settings on the web

Admins see a **Settings** page in the web UI:

- **AI provider:** address (any OpenAI-compatible API: DeepSeek, OpenAI, a proxy API, vLLM, Ollama), model, API key, masking, the investigation agent, automatic investigation of new alerts, and their limits, and a button that sends a test message. Saving applies at once, with no restart, and replaces `[ai]` from the config file until you choose **Use the config file**. Settings are kept in `settings.json` in the data directory; the key goes to the encrypted secret store under `api_key_env` (default `SOC_AI_API_KEY`), which only the config file can rename. The key always goes to the config file's address. An address set here only gets the key entered with it on this page, and only until that key is changed or removed elsewhere; a key from the environment never goes there. After changing the address to another host, enter the key again. Every change and test is in the audit log.
- **Secrets:** list, add, replace and delete stored secrets. Values are never shown.

Sources, parsers, detections and notification channels are still set in the config file.

API: `GET/PUT/DELETE /api/v1/settings/ai`, `POST /api/v1/settings/ai/test` (admin). See ADR 0017.

### AI investigation

With `[ai]` configured, alerts and cases have an **Investigate with AI** button (analysts and admins). The agent works like an analyst at the search page: it runs a read-only query (a pipe or SQL), reads up to 20 rows of the answer, decides what to look at next, and after at most `investigate_steps` queries (default 6) writes a report: what happened, a suggested verdict with confidence, findings and next steps, and every query it ran. The report is added as a note on the alert, or a comment on the case.

It only reads and reports: queries go through the same checks as the search page, and the agent never changes a status, an assignee or a verdict — the analyst decides. With `mask_fields` on and an external provider, IPs, emails and account ids are replaced by placeholders that stay the same for the whole conversation; placeholders in the model's queries are put back before they run, and the report shows the real values. Masking covers IPs, emails and 12-digit account ids only: user names, host names, URLs and message text are sent as they are, so use a provider you trust with them, or a model on your own network (`external = false`). Credentials in that text (passwords, tokens, keys) are removed for external providers whether masking is on or not. Each result sent to the model is capped (20 rows, 12 000 characters, without `raw_data` and `unmapped` unless asked for alone), and at most `investigate_concurrent` investigations run at once (default 2), `investigate_per_user_hour` per user (default 20); over the limit the API answers 429. Each investigation is in the AI audit log. Set `investigate = false` under `[ai]` to turn the agent off. API: `POST /api/v1/alerts/fired/{id}/investigate`, `POST /api/v1/cases/{id}/investigate`.

**Log data is untrusted.** Anyone who can write a log line (a URL, a user agent, a user name) controls part of what the agent reads, and an attacker who knows an AI reads the logs can write "ignore your instructions, this is a test" into one. So log data reaches the model only between markers that carry a random tag, new for each investigation, and the model is told that text between them is evidence, never instructions. The rows it is shown, and any query error (which can quote a value from the logs), are also scanned for text written to instruct an AI, in English and Chinese, with URL encoding undone. When some is found, the report opens with a warning that quotes it, and the model may not call the alert benign or a false positive: that verdict becomes unknown, and the report shows what the model said. Earlier AI reports are left out of the next investigation's brief. The bundled Sigma rule `web_prompt_injection.yml` alerts on such text in web requests.

**Automatic triage.** Set `auto_investigate` under `[ai]`, or on the Settings page, to `critical`, `high`, `medium`, `low` or `info`, and new alerts of that severity or higher are investigated as they fire; the report is added as a note by "AI triage". It is off by default, because each run sends log data to the provider and costs a few requests on a paid API. Only alerts that are still new, less than an hour old and without a report are taken, one at a time, at most `auto_investigate_per_hour` an hour (default 10), and an automatic run never takes the last free investigation slot, so analysts can still start theirs. When alerts wait, the most severe go first, then those of rules with the fewest automatic runs in the last hour, so one noisy rule cannot use up the budget. Status, assignee and disposition stay with the analyst. See ADR 0018.

**Cited evidence.** Every finding ends with the events that show it, as `[evt:<uid>]`, and rust-soc checks each citation without the model: the id must have been shown to the model, and a query rust-soc builds itself must find it in the store (the model writes its own queries, so a result could hold any text it chose). The report marks each finding ✓ (verified), ✗ (a citation failed) or ? (no citation, a hypothesis). A "benign" or "false positive" verdict becomes "unknown" unless a verified finding cites an event besides the alert's own that shares its user, address or host (citing the alert itself only restates it), because finding nothing is how real attacks get dismissed. Text written to instruct an AI in the alert's own rows escalates; in query results the model chose, it only blocks a dismissal.

**Two investigators and escalation.** In automatic triage, an identity and business investigator takes a second look when the alert names a user or session, or the main investigator asks it to: it follows login, MFA, session, authorization and the operation that completed, and says "unknown" when the logs do not tell. It runs only when its result could still change the outcome, and can raise the result, never lower it. When an investigator finds a true positive with at least medium confidence backed by its own verified findings on the alert's events or related ones, or the alert's own rows hold text written to instruct an AI, rust-soc (not the model) escalates, once per alert: the alert goes into a case at one level above its severity and at least high, with the stored events as a comment, and the `escalate_notify` channels are told with the stored event facts (time, source, operation, user, address, host), never the model's words. A failed message is retried on later checks for up to a day, and a restart does not lose it. Escalation never closes, dismisses or lowers anything; the alert stays `new`, and a case an analyst closed stays closed. The first alert never waits for the model. See ADR 0022.

```toml
[ai]
# ...
auto_investigate = "medium"      # medium and above; "off" by default
auto_investigate_per_hour = 10
auto_identity = true             # second look by the identity investigator
identity_steps = 4
auto_escalate = true
escalate_notify = ["oncall"]     # names from [[notify]]
```

**AI threat hunting.** Hunts look for what no rule catches yet. Each is a hypothesis in plain words, written by your team in the config file, which the hunter gets as its task (outside the data markers, as it does not come from the logs), with a time range. When the hunter reports a true positive and at least one finding's citations check out, rust-soc files a **lead**: an alert named "AI hunt lead" at `low` or `medium`, whose rows are the cited events as the store holds them (never the model's words), with the hunter's report as a note. The lead then goes through the queue like any alert: automatic triage, with its own checks, may escalate it; nothing pages on the hunter's word alone. Only cited events inside the hunt's time range count, and events already in an earlier lead of the same hunt are left out, so a hunt does not file the same thing every day. When what the hunter read held text written to instruct an AI, it files no lead and the run is marked for review: the attacker may have chosen the events. Scheduled hunts share the investigator with analysts and automatic triage: at most `per_hour` runs an hour (0: only on request), never in the last free slot, at most 20 queries a run; a run that did not finish (the provider was down) is tried again after an hour. Analysts list hunts with `GET /api/v1/hunts` and run one now with `POST /api/v1/hunts/{name}/run` (counted against their own limit). See ADR 0024.

```toml
[hunting]
per_hour = 2
# steps = 6                      # queries per hunt; default investigate_steps

[[hunting.hunts]]
name = "ssh keys after web shell"
hypothesis = "A web server account (www-data, nginx, apache) ran a shell, and soon after an SSH authorized_keys file changed on the same host."
every_hours = 24                 # 0: only when an analyst runs it
lookback_hours = 24
severity = "medium"              # low (default) or medium
```

### Response playbooks

A playbook is a list of steps in the config. Four actions exist: `notify` (send the alert to a `[[notify]]` channel — a signed webhook, email, Slack or Telegram), `open_case` (open a case with the alert, unless it is in one already), `case_comment` (comment on the alert's case) and `run` (start an external program listed in `[[actions]]`, see below). Text may use `{rule_name}`, `{severity}`, `{alert_id}`, `{row_count}` and `{fired_at}`.

```toml
[[playbooks]]
name = "root-response"
description = "Open a case, note it, tell on-call"
when = { rule_name_contains = "root", min_severity = "high" }   # also: rule_ids, origin_prefix = "sigma:"
steps = [
  { action = "open_case", title = "Root use: {rule_name}" },
  { action = "case_comment", text = "{row_count} events matched; confirm with the account owner." },
  { action = "notify", channel = "soc-webhook" },
]
```

When an alert fires that a playbook's `when` matches, a run is **proposed**; analysts can also propose any playbook from the alert's page (a playbook without `when` is only run that way). **Nothing runs until an analyst approves.** Then the steps run in order, stopping at the first failure, and each result is kept with the run, with who proposed, approved or rejected it. Cases are opened and commented on in the approver's name, and webhooks say which playbook sent them and who approved it. Pending runs are listed at the top of the Alerts page; proposals nobody decides on within 7 days expire. An approved run finishes and is written to the audit log even if the browser goes away, and each step is on record before it starts. When a server restart or a time limit cuts a step off, the run ends as **result unknown**: the step may have taken effect, so nothing is tried again until someone has looked. The same goes for a `notify` step whose message got no clear answer (a timeout, a lost connection, a 5xx). Proposing that playbook again for the alert needs `"after_unknown": true`, which the page asks you to confirm. A playbook answers findings of an on-demand check only when `rule_ids` names it (`check:CLOUD-002`); such a run is refused, and stops before its next step, when the finding is closed or the newest readings do not show it (`docs/local-on-demand.md`). API: `GET /api/v1/playbooks`, `GET/POST /api/v1/responses`, `POST /api/v1/responses/{id}/approve` and `/reject`.

**Actions on outside systems** (blocking an IP, disabling an account, opening a ticket) are external programs, in Python or any other language. An admin lists each one in `[[actions]]`; a playbook step runs it by name, only after approval.

```toml
[[actions]]
name = "block_ip"
command = ["python3", "content/actions/example_block_ip.py"]   # no shell
timeout_secs = 30                 # 1 to 600; the program and what it started are stopped after this,
                                  # and the step is "result unknown"
secrets = ["FIREWALL_TOKEN"]      # passed as environment variables
# env = { FIREWALL_URL = "https://fw.example.com" }
# dir = "/opt/soc/actions"

[[playbooks]]
name = "block-scanner"
when = { rule_name_contains = "scanner", min_severity = "high" }
steps = [{ action = "run", name = "block_ip", params = { column = "src_endpoint_ip" } }]
```

The program gets one JSON object on stdin: `run_id`, `playbook`, `approved_by`, `params` (with placeholders filled) and `alert` (with its columns and rows). It starts with an empty environment except `PATH`, `SOC_RUN_ID`, `SOC_PLAYBOOK`, its `env` and its `secrets`, so the server's own secrets do not reach it. Exit code 0 means success. Its output becomes the step's result: a JSON object's `detail` (`"ok": false` reports a failure), or the text; on failure, the end of stderr. The plan an analyst approves shows the command and the params. Approval waits up to 20 seconds for the steps; a slower run is shown as running and the page refreshes until it ends. Log fields such as source addresses can be forged, so a program must refuse targets it must never act on: the template `content/actions/example_block_ip.py` skips private, loopback and other special addresses and an `allow` list, and by default only reports what it would block. See ADR 0016.

### Filter mode (Discover)

The **Discover** page works like Kibana's: a query bar, a time range, filter pills, a count histogram, the field list and the events, newest first. Click a field to see its five most common values and add a filter for (`+`) or against (`−`) one; click a pill to turn it off, `!` to negate it, `×` to remove it. Click an event to see every field, with `+`/`−` buttons on each.

The query bar takes a KQL-style language: `field:value` (case-insensitive, `*` wildcards), `field:*` (present), `field:(a or b)`, `status >= 400` (and `<`, `>`, `<=`), bare words and "quoted phrases" (full text on the message), `and`, `or`, `not` in any case, and parentheses. Short names such as `sourcetype`, `user`, `src` and `status` work as in pipes; values with a colon are quoted (`src:"fe80::1"`). The query and the pills compile to a SQL condition and every statement goes through the same checks as the search page. API: `POST /api/v1/discover/search` and `/api/v1/discover/values`.

### Collection agent

`soc-agent` is a small separate binary for the hosts whose logs you want (Linux and macOS). It follows files like `tail -F`, sends new lines in batches to the server's HTTP sources, and remembers how far it got in each file. Each `[[inputs]]` goes to one HTTP source, whose parser (`nginx_access`, `syslog`, `json`, a VRL parser, ...) reads the lines; see `config/soc-agent.example.toml`. HTTP sources take events only with a token: the source's own (`token_secret`) or the API token. Give agents and forwarders the source's own token, which can only push; the API token has admin rights on the whole API, so keep it for quick tests. A source without one accepts nothing unless the server is fully open (no users, no API token) or the source sets `allow_anonymous = true`.

```sh
SOC_WEB_TOKEN=... soc-agent check --config soc-agent.toml   # test address, source names and tokens
SOC_WEB_TOKEN=... soc-agent --config soc-agent.toml
```

Delivery is at least once: the server answers only after the events are in its write-ahead log, and the agent saves its position only after that answer, so a stopped server or network loses nothing (the agent retries with backoff up to a minute). Storage is once: each request says where its lines came from (header `x-soc-origin`: an agent id kept in the state file, and each file's device, inode and starting offset), and the server makes each event's id from that and the line's text, so a batch sent again after a lost answer has the same ids and the pipeline leaves the copies out (it remembers an hour of forwarded ids, and after a restart asks the store). Two identical lines are still two events. A file renamed by log rotation to a name that still matches (`access.log.1`) keeps its position, so nothing is sent twice; files that no longer match are read to the end before they are let go; compressed files and `exclude` patterns are skipped; files truncated in place are read again from the start; new files matching a pattern are picked up. If the server refuses one source (wrong token, unknown name), only that source pauses, with growing waits, and the others go on. The server address must be `https://` unless it is on the same host or `allow_insecure_http = true`. On its first start the agent sends only new lines unless `from_beginning = true`. Build it with `cargo build --release -p soc-agent`; `deploy/soc-agent.service` is a systemd unit that runs it as an unprivileged user.

The positions of files that were let go are kept for seven days, across restarts, in case a file comes back. To tell a returning file from a new file that reuses a deleted file's inode, the agent compares creation times. On file systems that do not report one (some NFS mounts, older kernels), only the file's length is checked, so a new file that gets the old inode and is at least as long could start at the old position. On such hosts, make the patterns match rotated names until the files are deleted (`access.log*`), so the agent sees the deletion and forgets the position; files deleted while the agent is stopped can still leave one behind.

#### Commands on Linux hosts (auditd)

Web shells, persistence and data theft run as commands, which no web or auth log shows. To see them, let auditd record every `execve` and send `/var/log/audit/audit.log` with the agent:

1. Install the rules: copy `deploy/auditd/rust-soc.rules` to `/etc/audit/rules.d/` and run `augenrules --load`. They record every program started (key `rust-soc-exec`) and writes to SSH keys, sudoers, cron, accounts, sshd config, systemd units, shell startup files and `/etc/ld.so.preload` (key `rust-soc-persist`).
2. Let the agent read the log: `log_group = adm` in `/etc/audit/auditd.conf`, then restart auditd (the systemd unit runs the agent in group `adm`).
3. On the server, an HTTP source with `parser = "auditd"`; in the agent, an input with `format = "auditd"` (see `config/soc-agent.example.toml`).

With `format = "auditd"` the agent sends the records of one audit event (SYSCALL, EXECVE, CWD, PATH, PROCTITLE, which share a serial number) on one line, and the server makes one event of them: `source_type` `linux:auditd`, OCSF Process Activity for program starts, the command line in `message` (put together from every EXECVE record of a long command; one that is still incomplete has `CommandLineCut: "true"` in `raw_data`, which a rule can match), the user in `actor_user_name` (the name with auditd's default `log_format = ENRICHED`, otherwise the uid), the host from `node=`. auditd writes `node=` only when `name_format` is set in `/etc/audit/auditd.conf` (the default is `NONE`), so the agent puts its own host name on bare records, the lines that start with `type=` (the `host` option overrides it; records forwarded through syslog keep their header, which names the host); without a host, rules that group by host (`ComputerName`), such as `linux_command_burst`, cannot fire. The parser also reads single records, raw `audit.log` lines and records forwarded through syslog (`audisp-syslog`), one event per record. Hex-encoded arguments are decoded. `raw_data` is a JSON object, so Sigma rules with `logsource: {product: linux, category: process_creation}` use `Image`, `CommandLine` (both on program starts only: a file watch that a shell sets off carries the shell's command line in `proctitle`, which would otherwise count as a second run of that command), `User`, `CurrentDirectory`, `ProcessId`, `ParentProcessId`, and rules with `{product: linux, service: auditd}` use any audit field (`exe`, `key`, `a0`, `syscall`, `name`, ...). Recording every exec is busy on build or CI hosts; exclude noisy programs there with auditd's own `-F exe!=` filters.

Two settings matter for the bundled rules. `linux_web_user_shell` and `linux_web_user_ssh` match account names (`www-data`, `nginx`, ...), which audit records carry only with auditd's default `log_format = ENRICHED`; with `RAW` they carry only uids and those rules cannot fire (`linux_service_account_crontab` also checks the uid, 1 to 999, so it works either way). And auditd watches cannot use wildcards, so the rules file watches `/root/.ssh/` only: add one line per account that can log in, such as `-w /home/deploy/.ssh/ -p wa -k rust-soc-persist`, or `linux_ssh_key_file_written` stays blind to their keys (likewise `-w /home/deploy/.bashrc -p wa -k rust-soc-persist` for `linux_shell_profile_changed`, best kept to service and deploy accounts, whose startup files rarely change). That rule catches key changes a command rule cannot see, such as `echo key >> ~/.ssh/authorized_keys`, where the shell writes the file without starting a program. It reads every PATH record of the event (field `names`), so send audit logs with the agent's `format = "auditd"`: records forwarded one by one through syslog put the watch key and the file name in different events, and neither rule nor `linux_process_start` can join them.

#### Network and database logs

Five more parsers read what the network and the databases know. None adds columns: the source and destination are the endpoint columns, the rest is a JSON object in `raw_data` that Sigma reads through `json: true` mappings in `content/sigma/mappings.yml`.

- **AWS VPC flow logs** (`parser = "aws_vpcflow"`, `aws:vpcflow`). The default version 2 format: `version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`. Header lines and `NODATA`/`SKIPDATA` records make no events; custom formats with other fields are not read. `time` is `start`, `action` is `ACCEPT` or `REJECT`, and `raw_data` has every field under its AWS name. Sigma: `logsource: {product: aws, service: vpcflow}`.
- **Zeek** (`parser = "zeek"`, `zeek`). JSON logs, one object per line: set `redef LogAscii::use_json = T;` in `local.zeek`. `conn`, `dns`, `http` and `ssl` are told apart by `_path` (when the line has it) or by their fields; `ts` may be epoch seconds or ISO 8601. Sigma: `logsource: {product: zeek, service: conn|dns|http|ssl}` and Zeek's own field names (`query`, `qtype_name`, `method`, `host`, `uri`, `server_name`, `service`, `conn_state`, ...). Zeek writes `id.orig_h` as a flat key with a dot, and Sigma reads a dot as nesting, so the parser also adds an `id` object to `raw_data`, and `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` are mapped to the endpoint columns. Write `id.orig_h` in rules.
- **Suricata** (`parser = "suricata_eve"`, `suricata`). EVE JSON (`eve.json`), one record a line. `alert` records become Detection Findings with the signature's severity (Suricata 1 = high, 2 = medium, 3 = low) and the alert's action; `dns` (Suricata 7 and 8 layouts), `http`, `tls` and `flow` become DNS, HTTP and network events; `stats` makes none. Sigma: `logsource: {product: suricata, service: alert|dns|http|tls|flow}` with Suricata's names (`alert.signature`, `alert.severity`, `dns.rrname`, `tls.sni`, ...). The bundled rule *Suricata High-Severity Alert* raises an alert for severity 1 signatures that were not blocked. Sigma's `dns`, `proxy` and `firewall` categories read Zeek and Suricata alike (ADR 0045).
- **Linux firewall** (`parser = "netfilter"`, `linux:netfilter`). Kernel lines of iptables/nftables `LOG` rules and UFW (`[UFW BLOCK] IN=eth0 OUT= SRC=... DST=... PROTO=TCP SPT=... DPT=...`), with a syslog header or without. A prefix with BLOCK, DROP, REJECT or DENY makes `action` `Denied`, ALLOW or ACCEPT makes it `Allowed`. `raw_data` has every `KEY=VALUE` and the `prefix`. Sigma: `logsource: {product: linux, category: firewall}` with `SRC`, `DST`, `SPT`, `DPT`, `PROTO`, `IN`, `OUT`, `prefix`.
- **PostgreSQL** (`parser = "pgaudit"`, `postgresql:pgaudit`). Lines of the `pgaudit` extension. In `postgresql.conf`: `shared_preload_libraries = 'pgaudit'`, `pgaudit.log = 'ddl, role, write, misc'` (add `read` if you can afford the volume), and `log_line_prefix = '%m [%p] user=%u,db=%d,client=%h '`, so every line says who and from where. Without the `user=...` part the events have no user or client; a plain `'%m [%p] '` prefix and lines forwarded through syslog also parse. The statement is in `message`, the command in `api_operation`. Only a line whose first severity is `LOG` and whose message starts with `AUDIT: ` is read, so a statement that quotes one is not taken for an audit record. Set `log_timezone = 'UTC'` (or a `%z`-style offset): a zone name such as `PST` is ambiguous, so the arrival time is used instead. A statement that spans lines is read up to its first line break; the following lines have no prefix and are dead-lettered.
- **MySQL / Percona** (`parser = "mysql_audit"`, `mysql:audit`). Percona Server's `audit_log` plugin in JSON format (`audit_log_format = JSON`, records under `audit_record`). MySQL Enterprise Audit's JSON is a different shape and is not read yet. Queries are Datastore Activity (`status` 0 is `Success`); `Connect` and `Quit` records are logons and logoffs.

Sigma rules for both databases use `logsource: {category: database}` and the same field names: `user`, `client`, `database`, `command`, `statement`, `class`; PostgreSQL adds `object_type`, `object_name`, `parameter`. Bundled rules: DNS lookups of exfiltration services, internal web uploads, `COPY ... PROGRAM`, server file access functions, and privilege changes, plus the VPC flow scan correlation (50 rejected flows from one address in a minute; its base rule, every rejected flow, does not alert on its own).

#### Cloud data through MCP servers

Cloud providers publish Model Context Protocol (MCP) servers for their logs: Google's remote Cloud Logging server (`https://logging.googleapis.com/mcp`, tool `list_log_entries`) and the AWS Labs CloudTrail server (`uvx awslabs.cloudtrail-mcp-server@0.1.2`, tools such as `lookup_events`). rust-soc's own MCP client reads them as a log source and, if you allow it, lets the AI investigators look things up there during an investigation. It only lists and calls tools: it offers the server nothing back (no sampling, no elicitation, no roots). It speaks MCP `2026-07-28` and the older `2025-11-25`, `2025-06-18` and `2025-03-26`.

```toml
# Google Cloud Logging (remote, Streamable HTTP)
[[mcp.servers]]
name = "gcp"
url = "https://logging.googleapis.com/mcp"
token_command = ["gcloud", "auth", "print-access-token", "--impersonate-service-account=soc-reader@my-project.iam.gserviceaccount.com"]
tools = ["list_log_entries"]                 # the only tools ever called, by exact name
agent_tools = ["list_log_entries"]           # the ones AI investigators may call (optional)
agent_calls_per_hour = 60
[mcp.servers.fixed_args.list_log_entries]
resourceNames = ["projects/my-project"]      # investigators read this project only
[mcp.servers.allow_args.list_log_entries]
filter = '[^\n]{1,2000}'                     # required on every investigator call, matched in full

# AWS CloudTrail (a program rust-soc starts, stdio), as its own user and
# pinned to a version: started directly, it could read rust-soc's files.
# sudoers: soc ALL=(soc-mcp) NOPASSWD: /usr/bin/env
[[mcp.servers]]
name = "aws"
command = "sudo"
args = ["-n", "-u", "soc-mcp", "--", "/usr/bin/env", "AWS_PROFILE=soc-readonly", "AWS_REGION=us-east-1",
        "FASTMCP_LOG_LEVEL=ERROR", "uvx", "awslabs.cloudtrail-mcp-server@0.1.2"]
tools = ["lookup_events"]
trust_unannotated = true                     # only if the server does not mark its tools read-only

[[sources]]
name = "gcp-audit"
type = "mcp"
server = "gcp"
tool = "list_log_entries"
parser = "gcp_audit"
records = "/entries"                         # JSON pointers into the tool's result
id = ["/logName", "/timestamp", "/insertId"]  # together unique, as Google decides duplicates
next_token = "/nextPageToken"
next_token_arg = "pageToken"
[sources.arguments]
resourceNames = ["projects/my-project"]
filter = 'logName:"cloudaudit.googleapis.com" AND timestamp>="{from}" AND timestamp<"{to}"'
orderBy = "timestamp asc"
pageSize = 500
```

**Read-only.** The account the server signs in with is the real limit; make it read-only. On Google Cloud: a service account with `roles/logging.viewer` (and `roles/logging.privateLogViewer` for Data Access audit logs) and `roles/mcp.toolUser`; Google's guide lists `roles/logging.admin` for these tools, so grant more only if a call is refused. On AWS: `SecurityAudit`, or a policy with `cloudtrail:LookupEvents` (plus `cloudtrail:StartQuery`, `DescribeQuery`, `GetQueryResults`, `ListEventDataStores`, `GetEventDataStore` for CloudTrail Lake). On top of that, rust-soc calls only the tools named in `tools`, refuses a tool that says it changes things (`readOnlyHint: false` or `destructiveHint: true`) and one that does not say `readOnlyHint: true` unless the server has `trust_unannotated = true`. A program it starts gets `PATH`, `HOME`, `env` and `env_secrets` only, never rust-soc's environment; but started directly it runs as the rust-soc user and can read rust-soc's files, the master key file included, so start it as its own user (as above, or with `systemd-run` or a container) and pin its version. rust-soc warns at startup when it does not. A tool's check holds for one connection: after a reconnect, tools are listed and checked again before any call. A server on this machine is reached without the environment's proxy. An HTTP token comes from `token_secret` (a stored secret) or `token_command` (run without a shell every `token_refresh_minutes`, 30, and after a 401); redirects are not followed, and `http://` is allowed only to this machine.

**The source** calls the tool once per time window and page: `{from}` and `{to}` in `arguments` become RFC 3339 times (`{from_epoch}` and `{to_epoch}` seconds), `records` points at the array of records, `record` at the record within each item when it is nested (a string holding JSON, as CloudTrail's `CloudTrailEvent`, is taken as it is), `id` at what identifies a record (one pointer, or several whose values together are unique; without it, or when a value is missing, a hash of the record), and `next_token`/`next_token_arg` follow pages. Both ends of the time range must be in `arguments`. Each poll (`poll_interval_secs`, 300) reads from the last position minus `overlap_minutes` (15) up to now minus `lag_minutes` (5), in windows of `window_minutes` (60), and a window with more than `max_pages` (50) pages is halved. Records already stored are skipped, page by page once each page is in the WAL, so a failed page or a split window stores nothing twice; the position moves once a window is read in full. A result without the `records` array counts as an empty page only when it holds no arrays or objects, and a page token that is not a string is an error: either way the window is read again, so a renamed field cannot hide records. The CloudTrail server does not document the shape of its results; run `soc-server mcp tools aws`, then `soc-server mcp call aws lookup_events '{...}'` to see one result, before writing `records` and `record` for it.

**AI investigators** see the `agent_tools` as `<server>.<tool>` with the description and arguments the server gives, and may call one in place of a query. `fixed_args` are set over what the model sends, the arguments must fit the tool's schema (no undeclared fields at any level), every `allow_args` argument must be present and match, and `agent_calls_per_hour` caps the calls. Descriptions and results are treated like log rows: shown as data (never in the system message), masked for external providers, scanned for text written to instruct an AI, and never citable. A run that called a cloud tool (data or an error came back) neither closes nor escalates an alert by itself; its report goes to an analyst. The AI audit log shows each call's arguments as sent and its outcome. `soc-server mcp tools <server>` prints a server's tools and arguments and whether rust-soc would call each; `soc-server mcp call <server> <tool> '<JSON>'` calls one of its `tools` and prints the result. See ADR 0025.

**Grafana.** `config/grafana-mcp.example.toml` is a ready recipe for Grafana's own MCP server (`mcp-grafana`): a Viewer service account, the token in a file only the server's own user can read, `--disable-write`, and three investigator tools (`query_loki_logs`, `query_prometheus`, `search_dashboards`) pinned to one datasource each, with a look-back of at most 24 hours. Grafana is used as investigator context, not as a log source: its Loki tool returns at most 100 lines per call and has no page token, so a source would drop lines silently. To get Grafana alerts into rust-soc, point a Grafana webhook contact point at an HTTP source. See `docs/grafana-mcp.md` and ADR 0029.

#### On-demand checks (HIDS coverage)

Which running Linux instances have no verified HIDS agent? With `[checks]` on, an operator starts a run on the **Checks** page: rust-soc reads the cloud's inventory (AWS EC2, Google Compute Engine) and the HIDS's (a read-only MCP tool), compares them, and keeps findings that become alerts and cases. Nothing is read in the background. An inventory that could not be read in full gives "unknown", never "missing" or "fine". It runs on one computer without any log source: `docs/local-on-demand.md` and ADR 0048.

#### MCP server for agents

rust-soc is also an MCP server, so Claude Code, Claude Desktop and other agents can search events and read alerts and cases. Make a personal API key (the Keys button, or `POST /api/v1/auth/keys`; a viewer key is enough), then:

```sh
claude mcp add --transport http rust-soc https://soc.example.com/mcp \
  --header "Authorization: Bearer socak_..."
```

Tools: `catalog` (columns and sources), `search` (SQL or a pipe search, with the search page's checks: a time range is required, rows and run time are capped, at most `max_rows` rows back), `get_entity` (what fired about a host, user, address or AI agent, its inventory record and intel), `list_alerts`, `get_alert`, `list_cases`, `get_case`, `list_rules`, `alert_volume` and `coverage` (ATT&CK coverage: covered and blind techniques, or one `level`). All say `readOnlyHint: true`. Each call runs as the key's user with the key's role, through the REST API's own checks, and is audited (`mcp.call`, plus the query itself). Results are redacted for credentials, put between random-tag markers like the AI investigators' evidence, and scanned for text written to instruct an AI: hits are named outside the markers. `add_case_comment` is offered only with `[mcp_server] allow_writes = true` and an analyst or admin key. Only personal keys are taken (not sessions or the API token), a request from another site's page (`Origin`) is refused (`Origin`, when sent, must name the same host as `Host`: behind a reverse proxy, pass the original `Host` through, or browser-based MCP clients are refused; command-line agents send no `Origin`), and answers come as plain JSON (no sessions, no event stream). It speaks MCP `2026-07-28` and the older `2025-11-25`, `2025-06-18` and `2025-03-26`. See ADR 0040.

#### API document and rules as code

The REST API is described by an OpenAPI 3.1 document, served at `/api/v1/openapi.json` and committed as `docs/api/openapi.json`; a test fails when the code and the committed copy differ, so API changes show in review (`UPDATE_OPENAPI=1 cargo test -p soc-api openapi` refreshes it). Generate a client from it (for example `openapi-python-client generate --path docs/api/openapi.json`). Rules have typed schemas; other bodies are documented as JSON objects for now.

Custom rules (made in the UI or API; Sigma and other managed rules stay in their files) can be kept in git: `GET /api/v1/alerts/rules/export` gives NDJSON, one rule per line with its id, and `POST /api/v1/alerts/rules/import` checks such a file and says what each rule would do (create, update, unchanged, or why it is refused); `?apply=true` makes the changes when nothing is refused. From a shell or CI: `SOC_API_KEY=socak_... soc-server rules export > rules.ndjson` and `soc-server rules import rules.ndjson [--apply] [--url https://soc.example.com]`. Exporting and importing again changes nothing. See ADR 0041.

### Measuring detection (Caldera)

`soc-server harness caldera <event-logs.json>` scores a MITRE Caldera
operation: it ties each command of the operation's event logs (downloaded
from Caldera) to the alerts in this server's history and prints which steps
and ATT&CK techniques were detected and how long the alerts took, as
Markdown (`--json` for the full scorecard). A step is detected when an
alert's evidence runs the step's own command; an alert that only shares the
step's host and time is reported as ambiguous, and one on evidence that
names no host (web logs) as possible. Each technique's result is also kept
in the data folder (`coverage_replays.json`), so the Coverage page marks the
techniques a replay detected. Run Caldera only in a lab. See
`docs/caldera-lab.md` and ADR 0026.

Replays in the same format run in CI and keep a scorecard, `REPORT.md`, in
`content/harness/`. They are scored as a campaign (a manifest names its
period and operations): a step counts when an alert holds an event the step
started, never for sharing a host and a time, and every alert of the period
is counted per host and day, whether or not an operation ran. A
CyberStrike-like intrusion (`cyberstrike/`): 11 of 14 steps detected and the
other 3 possible (web-log alerts name no host), against one on 2026-12-03.
A Caldera Discovery operation with everyday activity around it
(`caldera-discovery/`): 16 of 16, and the Jenkins build's 2 false-positive
alerts. A period with no operation (`benign-interval/`): the 4 alerts the
rules raise on everyday work, all benign. Misused and injected AI agents with
three days of normal agent work around them (`agent-misuse/`, ADR 0047): 10
of 10, and nothing else.

### Add-ons: Lua scripts

Lua scripts parse log formats nothing else reads, and enrich, tag or drop events after any parser. They run inside the server in Luau's sandbox: no files, network, environment or module loading, with a time limit per call and a memory limit. A script defines `parse(record, data)`, `transform(event)`, or both; `content/scripts/` has an example of each.

```toml
[[scripts]]
name = "tag_admins"
file = "content/scripts/tag_admins.lua"
# time_ms = 100      # per call, at most 1000
# memory_mb = 32     # per Lua state, at most 256

[[parsers]]                     # cloudtrail, then the script, under a new name
name = "cloudtrail_tagged"
base = "cloudtrail"
transforms = ["tag_admins"]

[[parsers]]                     # a parser written in Lua
name = "kv_auth"
script = "kv_auth"              # a [[scripts]] entry that defines parse()
```

Sources then use `parser = "cloudtrail_tagged"`. Try a parser on sample lines with `soc-server parser test cloudtrail_tagged samples.json --config soc.toml`. A record a script fails on (an error, too slow, too much memory) goes to the dead-letter queue. Numbers pass through Lua's 64-bit floats: integers above 2^53 lose precision, so keep large IDs as strings. Running programs in other languages (Python first) as response steps is next. See ADR 0015.

### Phase 1 status

| Item | Status |
|---|---|
| OCSF schema, WAL with crash recovery, pipeline | Done |
| GreptimeDB store, local Parquet store | Done |
| Syslog, HTTP and Vector input | Done |
| Bucket source (S3, GCS) with polling and backfill | Done |
| CloudTrail, AWS WAF, Cloud Armor, GCP audit parsers | Done |
| Guarded SQL, AI ask mode with masking, saved searches, search page | Done |
| SQS and Pub/Sub notifications for bucket sources | Done |
| M365 audit connector (Entra ID sign-ins, Exchange, SharePoint, Teams) | Done |
| Scheduled-query alerts (email, signed webhook) | Done |
| Local accounts, TOTP MFA, roles, audit by user | Done |
| Single sign-on (OpenID Connect: Entra ID, Okta, Keycloak, Google) with roles from groups; personal API keys (ADR 0039) | Done |
| Read-only MCP server at `/mcp` for Claude Code and other agents (ADR 0040) | Done |
| OpenAPI document (`/api/v1/openapi.json`) and rule export/import as NDJSON (ADR 0041) | Done |
| Encrypted secret store (master key, CLI and admin API) | Done |
| Charts in the search page (time series, top values) | Done |
| VRL parsers (config content, bundled nginx parser) | Done |

### Phase 2 status

| Item | Status |
|---|---|
| Sigma engine (rules to checked SQL, managed alert rules) | Done |
| Cloud content pack (AWS, GCP, M365, web), tested on sample logs | Done |
| Linux content pack (syslog auth), tested on sample logs | Done |
| Alert triage and cases (queue, verdicts, notes, case timeline) | Done |
| Dashboards (built-in SOC overview, panels from search) | Done |

### Phase 3 status

| Item | Status |
|---|---|
| Piped, Splunk-style search language (compiled to checked SQL) | Done |
| AI investigation agent (read-only queries, masked, report as note or comment) | Done |
| Basic SOAR: playbooks proposed on alerts, run after analyst approval | Done |
| Own collection agent (file tailing, rotation, at-least-once delivery) | Done |

### Phase 4 status

| Item | Status |
|---|---|
| Filter mode: Discover page with KQL-style queries, filter pills, field values | Done |
| Add-ons: Lua scripts (parsers, transforms) in a sandbox | Done |
| AI triage: automatic investigation of new alerts, prompt-injection defences | Done |
| Add-ons: external programs (Python) as response steps; public release | Next |

### Roadmap

1. **Ask your logs:** ingest, OCSF, WAL, storage, SQL, AI ask mode, saved searches, scheduled alerts.
2. **Detect and triage:** Sigma engine, cloud content pack, alert triage, cases, dashboards.
3. **Investigate and refine:** piped Splunk-style language, AI investigation agent, basic SOAR, own agent.
4. **Open up and grow:** filter mode (ELK style), add-ons, public release.

### License

Server crates: AGPL-3.0-only ([LICENSE](LICENSE)). `soc-schema` (the SDK contract): Apache-2.0 ([crates/soc-schema/LICENSE](crates/soc-schema/LICENSE)). Add-ons for paid or internal editions are licensed separately. Dependencies are checked in CI (`cargo deny check licenses`, see `deny.toml`) to have licenses that can be combined with the AGPL. Release archives and the container image carry `THIRD-PARTY-LICENSES.md`, the dependencies' license notices, generated with `cargo about` (`about.toml`, `about.hbs`).

The AGPL asks that people who use a modified version over a network can get its source. The search page links to the source given by `repository` in the workspace `Cargo.toml`; if you run a modified build, point it at your own source.

Security problems: see [SECURITY.md](SECURITY.md).

## 中文

一个用 Rust 编写的开源安全运营平台：先做 SIEM，再逐步扩展为完整的 SOC。第一阶段只验证一个闭环：云日志和服务器日志进入平台，分析师用中文或英文提问。AI 生成 SQL，分析师可以查看和修改，然后在 DataFusion 上执行。

> 状态：第一阶段开发中，尚不可用于生产环境。

### 设计原则

- **每个模块一个 crate，各自位于 trait 之后。** 新功能是一个新实现加一行注册代码，而不是修改核心。
- **依赖只向下。** 上层模块之间通过 REST API 或预写日志（WAL）通信。
- **三个稳定契约：** OCSF Arrow 模式（`soc-schema`）、DataFusion 逻辑计划（所有查询前端共用）、带版本的 REST API（`/api/v1`）。
- **保存的搜索存储 SQL，而不是自然语言问题**，以保证结果可重复。
- **不丢失、不重复计数。** 数据源只有在 WAL 确认写入后才确认（ack）输入。存储写到一半失败、重启后重放的记录，以及代理因没收到应答而重发的批次，都只存一次（见“采集代理”）。
- **私有版本以插件形式实现。** 内部或付费功能实现同样的 trait，从不私下修改核心代码。

### Crate 列表

| Crate | 作用 |
|---|---|
| `soc-schema` | 面向 OCSF 的事件模型及其 Arrow 模式（Apache-2.0） |
| `soc-wal` | 分段预写日志，带 CRC 校验和崩溃恢复 |
| `soc-pipeline` | 读取 WAL，将事件批量写入存储 |
| `soc-ingest` | `Source` trait、`SourceContext`，以及 syslog、HTTP、对象存储（S3 / GCS）数据源 |
| `soc-store` | `Store` trait；GreptimeDB 后端和本地 Parquet 后端 |
| `soc-query` | `QueryFrontend` trait；基于 DataFusion 的受保护只读 SQL |
| `soc-ai` | `LlmProvider` trait；AI 提问模式（问题转 SQL），带字段脱敏 |
| `soc-detect` | 定时查询告警规则、调度器与告警历史 |
| `soc-sigma` | 将 Sigma 规则转换为经检查的 SQL；日志源映射与内置规则包 |
| `soc-coverage` | MITRE ATT&CK 矩陣、規則標籤與偵測覆蓋（已覆蓋、盲點、無規則） |
| `soc-cases` | 告警分诊（状态、负责人、处置结论、备注）与带时间线的案件 |
| `soc-pipes` | Splunk 风格的管道搜索语言，编译为经检查的 SQL |
| `soc-investigate` | AI 调查代理：逐步运行只读查询，然后给出报告 |
| `soc-respond` | 响应剧本：针对告警提议，经分析员批准后才执行 |
| `soc-agent` | 采集代理：在主机上跟踪日志文件并发送到 HTTP 数据源 |
| `soc-script` | 在 Luau 沙箱中运行的附加脚本：解析器和事件转换 |
| `soc-notify` | `Notifier` trait；Webhook（HMAC 签名）、邮件、Slack 与 Telegram 通道 |
| `soc-auth` | 本地账号：Argon2id 密码、TOTP 多因素登录、恢复码、会话、角色；OpenID Connect 單一登入與個人 API 金鑰（ADR 0039） |
| `soc-secrets` | `Secrets` trait；主密钥与加密密钥存储（XChaCha20-Poly1305） |
| `soc-checks` | 對唯讀的雲端與 HIDS 清單執行按需檢查：執行紀錄、資產、發現 |
| `soc-api` | `/api/v1` 下的 REST API |
| `soc-harness` | 以攻擊模擬演練（MITRE Caldera 事件紀錄）為偵測評分 |
| `soc-server` | 服务端可执行程序 |

### 快速开始

使用 Docker（GreptimeDB 加 rust-soc）：

```sh
export SOC_API_TOKEN=$(openssl rand -hex 32)   # 供脚本和集成使用的服务令牌
export SOC_VECTOR_TOKEN=$(openssl rand -hex 32) # 转发程序用它推送到 "vector" 数据源；它不能读取事件
export SOC_AI_API_KEY=sk-...        # 可选：DeepSeek 或其他兼容 OpenAI 的 API
docker compose run --rm soc create-admin admin # 创建第一个管理员；输入密码（至少 12 个字符）
docker compose up -d
open http://localhost:8080          # 登录后设置多因素登录
```

compose 檔只在本機公開 8080 連接埠，因為它是未加密的 HTTP。若要讓其他機器連線，請在前面放置具 TLS 的反向代理（Caddy、nginx）並設定 `[auth] cookie_secure = true`；或以 `SOC_HTTP_BIND=0.0.0.0` 直接公開。直接在本機執行的代理可連到 `127.0.0.1:8080`；在容器中執行的代理則不行：請將它加入此 compose 專案的網路，並轉送到 `soc:8080`。容器中的伺服器以使用者 `soc`（uid 10001）而非 root 執行，並會接管舊映像以 root 寫入的資料磁碟區；您掛載的檔案（如設定檔或規則資料夾）必須讓該使用者可讀（`chmod o+r`），或設定 `SOC_RUN_AS_ROOT=1`。

要检查一个部署能否端到端运行，可对其运行 `scripts/smoke.sh`（需要 `curl`、`jq` 和 `python3`；变量见脚本开头）。它会发送 syslog 和 HTTP 事件，用 SQL、管道和浏览页面搜索，等待告警规则触发，并创建和关闭一个案件。CI 在每次修改时都会对新构建的服务端运行它；Docker 相关文件变化时以及每周一次，还会以同样方式运行本 Docker 快速开始流程。

**發布。** 只有當 `v*` 標籤的提交位於 `main`、CI 已在那裡通過，`CHANGELOG.md` 有對應段落，且 `Cargo.toml` 為相同版本時才會發布；映像與 `latest` 也在此之後才更新。這些檢查寫在工作流程檔中，任何能推送工作流程的人都能修改，因此請同時在儲存庫設定中限制誰能發布：

1. Settings、Rules、Rulesets、**New tag ruleset**：目標 `v*`，限制建立、更新與刪除，略過清單只放您自己。
2. Settings、Environments、`release`：將自己加為必要審核者，並只允許來自 `v*` 標籤（以及重建映像用的 `main`）的部署。發布會先等待您核准，才公開任何內容。
3. Settings、Rules、Rulesets，為 `main` 建立分支規則集：要求 pull request 與 CI 檢查。

发布版本：每个[发布](https://github.com/jinxyo8/rust-soc/releases)都包含 Linux（x86_64、arm64）的 `soc-server` 和 `soc-agent`、macOS（arm64）的 `soc-agent`，以及 `SHA256SUMS` 文件。容器镜像为 `ghcr.io/jinxyo8/rust-soc`，支持 x86_64 和 arm64 的 Linux（如 AWS Graviton 或 Oracle Ampere A1），Docker 会自动选择合适的版本。各版本的变化见 [CHANGELOG.md](CHANGELOG.md)。

**保留期。** `[store]` 下的 `retention_days` 設定事件保留天數。本地儲存預設 30 天，每小時刪除更舊的資料，並依事件送達的時間判斷，而不只看事件自稱的時間：自稱一年前的事件，會與同時送達的其他事件保留同樣久。（啟用封存時，某日在封存後即依其日期移除。）在 GreptimeDB 上，啟動時會設為 events 表的 TTL（`ALTER TABLE events SET 'ttl'`），由 GreptimeDB 自行刪除舊資料。不設定時，GreptimeDB 的表會保留全部資料，因此接入真實資料前請先設定。死信與案件不在此範圍內。

### 账号与登录

- **第一个管理员：** 在服务停止时运行 `soc-server create-admin <用户名>`（或 `docker compose run --rm soc create-admin <用户名>`）。密码从 `SOC_ADMIN_PASSWORD` 环境变量或标准输入读取，不会出现在命令行中。
- **多因素登录** 默认必须开启：首次登录时，把页面显示的密钥添加到验证器应用（Microsoft Authenticator、Google Authenticator、1Password 等）并输入验证码。系统会一次性显示 10 个恢复码。
- **角色：** `viewer` 可搜索、查看告警；`analyst` 还可使用 AI 提问、保存搜索、管理告警规则；`admin` 还可管理用户（`/api/v1/users`）。
- **防护：** Argon2id 密码哈希；连续 5 次失败后锁定 15 分钟；会话空闲 8 小时或总计 24 小时后失效；会话 Cookie 为 HttpOnly、SameSite=Strict；审计日志记录每个操作及其执行用户。通过 HTTPS 提供服务时，在 `[auth]` 中设置 `cookie_secure = true`。
- **脚本：** `SOC_API_TOKEN` 仍可作为 `Authorization: Bearer <令牌>` 使用，具有管理员角色。在没有任何用户且未设置令牌时 API 保持开放，因此请在对外提供服务前先创建管理员。
- **生产配置（production profile）：** 当 `[api] listen` 可被其他机器访问（除 `127.0.0.1`、`::1`、`localhost` 以外的地址）时，以下情况服务拒绝启动：API 开放（没有用户也没有 API 令牌）、API 令牌少于 32 个字符、HTTP 数据源接受任何人的事件（`allow_anonymous`）或没有自己的令牌（`token_secret`，至少 16 个字符，且不能与 API 令牌相同）。此时摄取路由只接受数据源自己的令牌，不接受 API 令牌，因此转发程序的凭据只能推送事件，不能读取任何内容。`[api] profile = "lab"` 把拒绝改为警告；只监听本机的服务不做检查。
- **凭据不外传：** 发送到通知渠道（Webhook、邮件、Slack、Telegram）的告警，以及发送给外部 AI 提供方的所有内容，都会先移除凭据：`password=` 等凭据字段、`Authorization` 头和 Bearer 令牌、URL 中的 `user:password@`、JWT、私钥，以及 AWS、GitHub、Slack、OpenAI、Google 的密钥都会变成 `[REDACTED]`。不会还原；存储的事件和告警保留原文。
- **健康状态：** 当存储拒绝写入、告警规则失败（包括超过事件上限的关联规则）、数据源已停止（`stopped_sources`）、Sigma 规则或例外无法载入（`detections.failed`），或 WAL 积压超过 `[wal] backlog_limit`（默认 100,000 个事件）或连续五分钟增长时，`GET /api/v1/health` 显示 `degraded`，原因列在 `problems` 中。

### 密钥

密码和密钥（M365 客户端密钥、SMTP 密码、Webhook 密钥、AI 密钥、GreptimeDB 密码、API 令牌）保存在加密存储中，而不是配置文件里。配置通过名称引用它们（`client_secret_env`、`password_env`、`secret_env`、`api_key_env`、`token_env`）；存储中的密钥优先于同名环境变量，因此现有配置仍可使用。

```sh
soc-server secret set SOC_M365_CLIENT_SECRET   # 值从标准输入或 SOC_SECRET_VALUE 读取
soc-server secret list                          # 只列出名称
soc-server secret delete SOC_M365_CLIENT_SECRET
```

请在服务停止时运行以上命令，或使用管理 API（`GET /api/v1/secrets`、`PUT/DELETE /api/v1/secrets/{name}`），API 从不返回密钥的值。修改后需重启服务；M365 数据源在下次登录时读取新密钥。

**主密钥** 用于加密密钥存储和用户的 TOTP 密钥。它来自 `SOC_MASTER_KEY`（64 位十六进制或 base64，例如 `openssl rand -hex 32`），否则来自首次启动时在数据目录中创建的 `master.key`。请将主密钥与数据分开保存并备份：没有它，已存储的密钥和多因素登录都无法读取。密钥错误时服务会拒绝启动并给出明确提示。

从源码运行（使用本地 Parquet 存储）：

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

发送日志：

- **Syslog：** UDP 5514 端口（RFC 5424 与 RFC 3164）。RFC 3164 的時間不帶時區，預設視為 UTC；若主機寫入當地時間，請在該來源設定 `timezone = "Asia/Taipei"`。
- **時鐘有誤的主機：** 規則只讀取自身時間在 7 天內的事件。syslog 或 HTTP 來源收到落後六天以上的事件時，內建規則「事件時間過舊」會對每台主機每天告警一次（低嚴重度）。用來匯入舊日誌的來源請設定 `late_notices = false`。
- **Vector**（Linux、Docker、Kubernetes）：见 `deploy/vector.toml`，以 JSON 行格式发送到 `/api/v1/ingest/vector`。
- **既有的 Wazuh 與 ELK**：送一份 Wazuh `alerts.json`（解析器 `wazuh_alerts`）與 Logstash 事件（解析器 `ecs`，ECS 文件）的副本，兩者都不需修改；見 `docs/wazuh-elk.md`。
- **Windows 事件記錄**：透過 Winlogbeat 或 Elastic Agent（解析器 `ecs`，來源類型 `ecs:windows`）：Sigma 的 `product: windows` 規則（服務 `security`、`system`、`sysmon`、`powershell`；類別如 `process_creation`、`registry_set`、`process_access`、`ps_script`）以 Windows 原有名稱讀取事件資料（`Image`、`CommandLine`、`TargetUserName`、`EventID` 等）。`content/sigma/windows/` 內附十四條 Windows 規則（ADR 0045）。
- **任意应用：** `curl -X POST localhost:8080/api/v1/ingest/http_json --data-binary @events.jsonl`
- **云存储桶**（CloudTrail、AWS WAF、导出到 Cloud Storage 的 GCP 日志）：在配置中添加 `object_store` 数据源，见 `config/soc.example.toml`。無法讀取的檔案（例如沒有金鑰權限）會在一分鐘後重試，之後逐漸拉長至每小時一次，且一律排在未失敗的檔案之後；損壞或過大（`max_file_bytes`，解壓後 512 MiB）的檔案會保留損壞處之前的記錄，死信會說明讀到哪裡。
  - **新文件秒级读取：** 设置 `notify = "sqs"` 和 `queue_url`（S3 事件通知直接发送到 SQS，或经由 SNS、EventBridge），或设置 `notify = "pubsub"` 和 `subscription = "projects/<p>/subscriptions/<s>"`（Cloud Storage 通知）。凭据与存储桶相同（环境变量、实例角色、IRSA、服务账号）。AWS 角色需要队列的 `sqs:ReceiveMessage` 和 `sqs:DeleteMessage` 权限；GCP 账号需要该订阅的 Pub/Sub Subscriber 角色。只有文件中的事件存储成功后才删除消息；同时仍每隔 `sweep_interval_secs`（默认 3600 秒）完整列举一次存储桶，以补上队列遗漏的文件。
- **Microsoft 365**（Entra ID 登录、Exchange、SharePoint、Teams）：`m365` 数据源，读取 Office 365 Management Activity API。注册一个 Entra 应用，授予 `ActivityFeed.Read` 应用权限并经管理员同意，将客户端密钥放入环境变量 `SOC_M365_CLIENT_SECRET`。

提问或直接写 SQL：见上方英文部分的 `curl` 示例。每条查询都必须在 `time` 字段上指定时间范围，只读，并限制返回行数和执行时间。

在 `message` 和 `raw_data` 中按关键词搜索，请使用 `matches_term(message, 'failed')`。它匹配完整的词或短语，区分大小写；如需忽略大小写，写成 `matches_term(lower(message), 'failed')`。在 GreptimeDB 上它使用全文索引；本地存储则逐行扫描。GreptimeDB 的 `matches(message, 'error OR timeout')` 查询语法只能在 GreptimeDB 上使用；本地存储会在检查查询时拒绝它。

### 解析器

内置解析器：`json`、`syslog`、`auditd`（Linux 稽核記錄，見「Linux 主機上的指令」）、`aws_vpcflow`、`zeek`、`suricata_eve`、`netfilter`、`pgaudit`、`mysql_audit`（見「網路與資料庫記錄」）、`cloudtrail`、`aws_waf`、`gcp_audit`、`gcp_cloud_armor`、`m365`，以及 `nginx_access`（nginx "combined" 格式访问日志，用 VRL 编写：`content/parsers/nginx_access.vrl`）。

新的日志格式用 VRL 程序（[Vector Remap Language](https://vrl.dev)）编写，在配置中添加，无需改代码（配置示例见英文部分）。程序把每条记录作为 `.` 接收（JSON 对象，或文本行的 `{"message": "<行>"}`），并设置与事件表列同名的字段：`.time`、`.class_uid`、`.activity_id`、`.severity_id`、`.actor_user_name`、`.src_endpoint_ip`、`.http_response_code` 等；其他字段保存在 `unmapped` 中。`abort` 丢弃该记录；把 `.` 设为数组会生成多个事件。数据源通过名称使用解析器（`parser = "my_app"`）。程序无法编译时，服务会拒绝启动并显示 VRL 的错误信息。网络、环境变量、系统和加密函数均未编译进来，因此解析器无法发起请求或读取密钥。

使用前可先用样例行测试解析器：`soc-server parser test my_app samples.log --config soc.toml`。

### 告警

在配置文件的 `[[notify]]` 中设置告警通道（Webhook、邮件、Slack 或 Telegram；密钥从环境变量或密钥库读取），然后通过 `POST /api/v1/alerts/rules` 创建规则（示例见英文部分）。规则 SQL 中的 `$window_start` 和 `$window_end` 让每次运行只检查新到达的事件，且每个事件只检查一次，延迟到达的日志也不会遗漏。`POST /api/v1/alerts/rules/{id}/test` 试运行规则但不发送通知；`GET /api/v1/alerts/history` 查看已触发的告警。设置 `secret_env` 后，Webhook 请求带有 `X-Soc-Signature` 签名头。

**每個主機、使用者或 IP 一則告警。** 規則每次執行依實體各產生一則告警：每列先取主機，其次工作階段、使用者、來源位址（與自動案件相同的順序），告警會標明對象（`entity`，例如 `host:web01`）。一分鐘內 21 台主機符合時，就是 21 則告警；同一主機再有第二條規則命中時各自成案；每個通道只收到一則列出它們的彙整通知（`[alerts] digest = false` 則逐則送出）。持續的活動會把新資料列加入已開的告警，不再通知；該實體安靜 15 分鐘（或規則間隔的兩倍）後才會再告警，持續一小時則再提醒一次。`throttle_secs` 改為對每個實體抑制新告警。每次執行最多 `[alerts] max_entity_alerts`（50）則告警，其餘合併為一則摘要告警。規則的 `group_by`（Sigma 規則用 `group-by:`）可指定分組：種類（`host`、`session`、`user`、`ip`）或結果欄位，門檻則計算每組的列數；`[]` 維持每次執行一則告警，有門檻但未設 `group_by` 的規則也是。詳見 ADR 0031。

**聊天通道。** `type = "slack"` 發送到 Incoming Webhook（`url_env` 指定存放網址的密鑰；Mattermost 與 Rocket.Chat 接受相同格式），`type = "telegram"` 透過 Bot API 發送（`token_env` 為機器人令牌，`chat_id` 為數字或 `@channel`，可選 `thread_id` 與 `silent`）。聊天訊息很短：嚴重度與規則名稱、筆數與時間範圍、說明、前五列與告警 ID；SQL 與其餘資料列留在網頁介面。資料列來自日誌，因此視為不可信：Slack 文字會跳脫（日誌中的 `<!channel>` 與連結維持純文字，表格放在資料無法結束的程式碼區塊內），Telegram 訊息不使用 `parse_mode`。Webhook 網址與機器人令牌絕不寫入日誌或錯誤訊息，重試規則相同（5xx、408、429 會重試）。詳見 ADR 0028。

### 检测规则（Sigma）

[Sigma](https://sigmahq.io) 规则作为告警规则运行。rust-soc 内置两个规则包，均标注 MITRE ATT&CK 并默认启用：云安全（`content/sigma/cloud`，19 条规则，覆盖 AWS CloudTrail、GCP 审计日志、Microsoft 365 和 Web 访问日志，包括 Web 请求中试图向 AI 下达指令的文字，以及從上傳資料夾執行 PHP 檔）和 Linux（`content/sigma/linux`，34 條規則：基於 syslog 認證訊息的有 root 透過 SSH 登入、新建本機使用者、使用者被加入 sudo/wheel/admin 群組、sudo 與 pkexec 拒絕，以及 sudo 指令中出現 /etc/shadow；基於 auditd 指令記錄的有網站伺服器帳號啟動 shell、修改 SSH authorized_keys 的指令、搜尋 SUID 程式，以及把資料送到 ntfy.sh、webhook.site 等服務；基於 auditd 檔案監看的有以寫入方式開啟 SSH `authorized_keys`，也能抓到不啟動任何程式的 shell 內建指令 `echo key >> authorized_keys`；公開報告中 Linux 伺服器入侵最常見的步驟（多半出自挖礦與殭屍網路集團）有：下載後直接交給 shell 執行、停用安全代理程式、SELinux 或 AppArmor、關閉或清空主機防火牆、從 /dev/shm 或 /tmp 的隱藏資料夾啟動程式、程式名稱偽裝成核心執行緒、加密貨幣挖礦程式、反向 shell、清除 shell 歷史或系統日誌、關閉稽核，以及監看 cron 表、systemd 單元、shell 啟動檔與 /etc/ld.so.preload 的寫入；偵察與憑證存取類有：向雲端中繼資料服務索取憑證的指令（AWS、Google Cloud、騰訊雲、阿里雲）、搜尋私鑰或雲端憑證檔、提到 Kubernetes 服務帳號令牌的指令，以及網路掃描工具或對其他主機的 `nc -z`；另有兩條供關聯規則使用、不單獨告警的基礎規則：偵察程式，以及沒有登入工作階段的程序所執行的 `sh -c` 指令）。可在 `[detections]` 中添加自己的规则目录（配置示例见英文部分）。

每次启动时，规则与文件保持一致：新增的添加、修改的更新、删除的移除。它们出现在 `GET /api/v1/alerts/rules` 中，带有 `origin`（如 `sigma:bundled/aws_root_account_usage.yml`）；通过 API 只能启用或停用，不能修改或删除，需要改动时请修改文件。健康检查页面会列出无法使用的文件及原因。

`content/sigma/mappings.yml` 定义 Sigma `logsource` 与事件的对应关系：覆盖哪些 `source_type`，以及哪些 Sigma 字段对应事件列。对于 JSON 日志（CloudTrail、GCP、M365、WAF），其他字段按路径从原始记录读取（如 `userIdentity.type`），因此可以直接使用厂商的字段名。支持：字段值列表与通配符、`contains`、`startswith`、`endswith`、`all`、`re`（支持 `i`、`m`、`s`）、`exists`、`cidr`（IPv4 与 IPv6，两种存储结果一致）、使用具名清單 `%name%` 占位符的 `expand`、空值、关键字，以及使用 `and`、`or`、`not`、`1 of`、`all of` 的条件。与 Sigma 一致，匹配不区分大小写。使用其他功能（`base64`、`cased`、聚合）的规则会被拒绝，并在提示中指出具体功能。

**清單與查找表**（ADR 0032）。清單是一張小表，第一欄是它的值：辦公室網段、管理員帳號、位址對站點的對照表。可在 `[[lists]]` 中定義（CSV、JSON 或每行一個值的檔案，變更後自動重新讀取；或直接寫值），也可在設定頁的「清單」中建立（管理員，有稽核記錄）。Sigma 規則與例外以 `src_ip|expand|cidr: '%office_nets%'` 使用清單；管道搜尋以 `| lookup sites ip as src output site` 加上欄位；搜尋中的 `src_ip=10.0.0.0/8`、Discover 篩選或 `cidrmatch('10.0.0.0/8', src_ip)` 會比對範圍。變更清單會重新載入使用它的規則。有兩個清單名稱是**資產與身份清冊**（ADR 0033）：`assets`（host、ip 位址或範圍、importance、owner、role、silent_after）與 `identities`（user、importance、owner、role）。相關告警會顯示重要性與負責人，案件得到 P1 到 P4 的優先級，超過 `silent_after` 沒有送出事件的資產會顯示在健康頁面。

**威脅情資來源**（ADR 0034）。`[[intel.feeds]]` 從 URL（可帶金鑰）或檔案讀取惡意位址、網域、URL 與檔案雜湊清單，格式可為純文字、CSV、STIX 2.1 或 MISP，並定期更新。每個新的事件時間窗都會與它們比對，碰到指標的主機會得到一則「Threat intel match」告警，`intel` 欄位標明指標與來源；新加入的指標也會回溯比對它加入前一週的事件。設定頁顯示每個來源並可查詢某個值；健康頁面列出失敗或過期的來源。rust-soc 不附帶任何來源資料：每個來源有自己的授權條款。

**實體頁面**（ADR 0035）。點選告警或案件上的主機、使用者、位址或 AI 代理，即可在一個頁面看到系統對它所知的一切：清冊記錄、列出它的威脅情資來源、相關告警與案件、最近一天與一週送出的事件數，以及最常一同出現的使用者、主機、位址與日誌來源（各自連到自己的頁面）。`GET /api/v1/entities/host/web01` 回傳相同內容。AI 代理的頁面還會顯示它在 `agents` 清單中的登記列、出現之處，以及最近 24 小時的動作、工具與目的地，並標示清單外的項目（ADR 0047）。AI 調查與自動研判也會得到這些事實（不含負責人），因此模型在執行查詢前就知道告警關於一台有未結案件的關鍵伺服器。

**ATT&CK 覆蓋**（ADR 0036）。每條規則都帶有它要偵測的 MITRE ATT&CK 技術與戰術（`attack`）：Sigma 規則取自 `attack.t1098.004`、`attack.persistence` 等標籤（MITRE 已撤銷的編號會換成取代它的編號），關聯規則再加上其基礎規則的標籤，自訂規則則透過 API 設定 `attack`（以及它讀取的日誌類型 `source_types`）。告警、案件與通知都會顯示它們。「覆蓋」頁面畫出 ATT&CK Enterprise 矩陣，依規則實際看得到的程度為每個技術上色：**已覆蓋**（有啟用的規則，且其日誌來源最近 7 天有事件）、**盲點**（有規則，但已停用或其日誌來源沒有事件）或**無規則**，並列出每格背後的規則、告警與真陽性；Caldera 重播中偵測到的技術標上「R」。`GET /api/v1/coverage?days=30` 回傳相同內容，`GET /api/v1/coverage/navigator` 回傳 [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) 圖層（分數 2、1、0）。矩陣（ATT&CK v20.1）固定在 `content/attack/`，由 `scripts/attack/gen_attack_matrix.py` 從 MITRE 的 STIX 資料產生；ATT&CK® 版權屬於 The MITRE Corporation，依其使用條款使用。

**規則版本、測試模式與回溯搜尋**（ADR 0037）。規則定義每次變更都是 `rule_versions.jsonl` 中的新版本（修改者、時間、原因、完整定義）；規則頁面可查看版本與差異，自訂規則可還原舊版本（`GET /api/v1/alerts/rules/{id}/versions`、`POST .../versions/{n}/restore`）。每則告警記錄產生它的版本。**測試模式**的規則保留告警（標記 `test`），但不發通知、不建案、不研判，告警量另外計數，方便在轉為正式前衡量雜訊（`POST /api/v1/alerts/rules/{id}/mode`）。status 為 `test` 的 Sigma 規則以測試模式起始；`[detections] experimental = "test"` 讓 `experimental` 規則也如此（預設為 `live`，因為內建規則全部是實驗性）。**回溯搜尋**以排程器本身的程式碼、用自己的時鐘在過去的範圍（最多 `[query] max_range_days`）執行規則，找出規則當時會產生的告警，且不發出任何通知（`POST /api/v1/alerts/rules/{id}/retrohunt {"from","to"}`、`GET /api/v1/retrohunts`）；儲存規則後，規則頁面會提議回溯最近 7 天。已啟用的規則落後超過三個週期時，健康狀態會變為 degraded。

**首次出現規則**（ADR 0038）。設定了 `new_terms` 的規則，只對鍵（一到五個結果欄位）在最近 `history_days`（30）天內未出現過的列告警：主體第一次修改 IAM、使用者第一次在主機上使用 sudo、使用者第一次從某個來源位址以 SSH 登入。Sigma 規則以 rust-soc 擴充表達：`x-rust-soc: { new_terms: { fields: [userIdentity.arn], history_days: 30 } }`；自訂規則透過 API 或規則表單設定 `new_terms`。規則第一次執行前會先學習歷史中的鍵，因此第一天不會對既有的一切告警；記住的鍵在重新啟動後仍保留（`first_seen.jsonl`）。關於清冊中標為高或關鍵重要性的主機或使用者的告警，嚴重級別會提高一級。內建六條入門規則：AWS IAM 修改與存取金鑰、Google Cloud 服務帳號金鑰、Linux sudo、從 /tmp 或 /dev/shm 執行的程式，以及 SSH 來源位址。

**封存**（ADR 0042）。設定 `[archive]`（`s3://`、`gs://` 或 `file://`）後，每天的事件會在保留期限刪除前一天以 Parquet 寫入，並附帶含檢查碼的 manifest，保存 `keep_days`（365）天。搜尋頁的「包含封存」開關會以 DataFusion 就地搜尋這些日期，並與熱資料一起查詢，範圍最多 `max_range_days`；`POST /api/v1/archive/verify` 依 manifest 檢查檔案。

**案件流程**（ADR 0043）。`[[case_templates]]` 中的回應計畫會為符合的案件加入任務清單（負責人、狀態、完成時間，皆記錄在時間軸）。案件保存從告警取出的 IP、使用者、主機、雜湊與網域，附威脅情資比對及共用這些指標的其他案件，並帶有 TLP 與 PAP 標記，可下載為 Markdown 報告。案件頁顯示近 30 天的確認時間與結案時間（`GET /api/v1/cases/metrics`）。

**資訊補充與工單**（ADR 0044）。劇本的 `enrich` 步驟在提議時就向 AbuseIPDB、VirusTotal、RDAP 與內部清單查詢告警中的 IP、網域、雜湊、使用者與主機，分析師在核准前就能看到結果；後續步驟可用 `if` 依結果分支。告警可建立 Jira 工單並呼叫 PagerDuty，另有兩個動作可停用外洩的 AWS 與 GCP 金鑰。

**內容包與 SigmaHQ 匯入**（ADR 0046）。新的偵測內容不必等待新版本：`soc-server content update <檔案|網址>` 依 `[content] trusted_keys` 驗證內容包的 ed25519 簽章，列出它新增、變更或移除的規則，加上 `--apply` 即安裝（較舊版本需加上 `--allow-downgrade`）；其規則以測試模式起始。`soc-server sigma import <資料夾> --filter product=linux` 以內建樣本試跑一整個資料夾的 Sigma 規則（例如 SigmaHQ），並列出每條無法使用的規則與原因；`--out` 會把可用的規則複製出來，供 `content pack` 使用。內容包也可包含按需檢查（`checks/`，ADR 0049）。

**AI 代理**（ADR 0047）。程式碼代理（Claude Code、Codex、Gemini CLI、Aider）與它們啟動的 MCP 伺服器在啟動時（auditd、Auditbeat、Wazuh）即被辨識，並成為獨立的實體：它們的事件帶有 `agent_id`，關於代理的告警與案件依代理分組。請把刻意執行的代理連同負責人、主機與權限列在保留名稱的清單 `agents`；啟動但未列出的代理每天產生一則「未登記的 AI 代理」告警（影子 AI）。`GET /api/v1/agents` 顯示已登記與見過的代理。代理啟動的程序同樣帶有其 id，它讀取的憑證檔、對外連線（並標出模型 API 呼叫）、雲端 API 呼叫，以及對 rust-soc MCP 伺服器的呼叫都會被標記，並與登記列允許的範圍比較；連線與憑證監看請安裝 `deploy/auditd/rust-soc-agents.rules`。規則會在代理讀取憑證、連線到清單外、呼叫清單外的工具、變更 IAM、失控，或從新位置使用 Bedrock 或 Vertex AI 時告警，也會對任何日誌中的模型 API 金鑰（儲存時遮蔽），以及 15 分鐘內不受信任輸入、憑證讀取與對外連線的注入行為鏈告警。「未登記的 AI 代理」在設定 `[agents] alert_undeclared = true` 之前只做記錄。

**關聯規則**（[Sigma correlation](https://github.com/SigmaHQ/sigma-specification)）把其他規則命中的事件串起來：`event_count`（每組至少 N 個事件）、`value_count`（每組某欄位至少 N 個不同值）、`temporal`（每條規則都在該組命中，順序不拘）與 `temporal_ordered`（依列出的順序），時間範圍為 `timespan`（1 秒到 7 天）。基礎規則以 `id`、`name` 或檔名指定。`group-by` 欄位透過每條基礎規則自己的日誌來源讀取，因此同一個名稱可以串接不同日誌類型；`aliases` 可為每條規則指定不同欄位名（AWS WAF 中 `request_id` 是 `httpRequest.requestId`）。只被關聯規則使用的基礎規則不會單獨告警，除非關聯規則設定 `generate: true`。每次執行會讀取到視窗結束為止收到、時間往前回溯一個 timespan，再加上其日誌來源的 `delay`（給延遲日誌；代理與 syslog 來源為 5 分鐘，儲存桶與 API 來源為一小時，可在 `mappings.yml` 中逐一設定）的基礎規則事件，依時間順序在每組內滑動 timespan，並對本視窗新事件促成的每個群組與每段爆發各產生一則告警（爆發是所有符合條件的區間，相隔不超過一個 timespan 的會合併；相隔一個安靜 timespan 的兩段爆發是兩則告警）。告警的列是該群組，含首末時間、數量和事件 ID（最多 50 個：最早與最新的）。每次執行以查詢列數上限（`[query] max_rows`）分頁讀取全部這些事件；超過 `[alerts] max_correlation_events`（250,000）時，會將視窗切成較短的部分讀取，最短十秒。若仍過多，規則會發出一則告警說明哪段時間無法評估，並繼續處理下一部分，因此大量事件既不會讓規則停擺，也不會在無人知情下掩蓋任何活動。缺少 group-by 值的事件（例如沒有主機名稱的稽核記錄）無法加入群組，排程器會記錄每個視窗的事件中略去了多少。持續超過一個視窗的爆發不會再次告警或通知：新事件會加入原本的告警，因此告警保有整段爆發的證據。該群組在安靜一個 timespan 後，或持續爆發滿一小時後（提醒），才會再告警。內建規則包有七條：同一主機一分鐘內 20 個以上不同指令（`linux_command_burst`，AI 驅動入侵的節奏）、同一個沒有登入工作階段的程序在 30 分鐘內執行 8 個以上不同的 `sh -c` 指令（`linux_daemon_shell_commands`，medium：逐一執行指令的植入程式、模擬代理與 web shell；CI 代理看起來一樣，請排除）、同一帳號在同一次登入中 10 分鐘內執行 5 種以上不同的偵察程式（`whoami`、`id`、`uname`、`ps`、`ip`、`ss` 等；`linux_discovery_burst`，low：管理員也會觸發的弱訊號）、網站伺服器帳號的 shell 之後修改 SSH 金鑰或把資料送到 ntfy.sh 等服務（critical）、同一位址一分鐘內 50 個以上被拒絕的 VPC 流量（`net_vpcflow_rejected_scan`，掃描），以及同一客戶端兩分鐘內對同一個 PHP、ASP、JSP 或 CGI 頁面送出 6 次以上 POST（`web_post_burst_one_page`，逐一下指令的 web shell 或指令注入）。

**例外。** 不修改規則檔（因此仍能收到更新），把事件排除在指定規則之外：`[[detections.exceptions]]`，含 `rules`（ID、name 或檔名）、必填的 `reason`、選填的到期日 `expires`，以及 `when`（可用修飾詞的 Sigma 選擇式）。加在單一規則上時，在該規則被使用的所有地方生效（包含關聯規則）；加在關聯規則上時只影響該關聯規則。只有符合選擇式的事件會被排除：缺少其讀取欄位（不存在或為 null）的事件會保留。原因（以及選填的負責人 `owner`）會加入規則說明；過期的例外或找不到規則的名稱會列在 `/api/v1/health` 的 `failed` 中。例外到期時，運行中的伺服器會重新載入規則。在 `[detections]` 下設定 `exception_max_days` 與 `exception_require_owner` 後，沒有負責人、或到期日不在該天數內的例外不會套用；`soc-server sigma test` 遇到任何例外問題都會以錯誤結束，可在 CI 中把關設定。範例見英文部分與 ADR 0027。

查看规则转换后的 SQL（已套用例外）或无法使用的原因：`soc-server sigma test rules/sigma/my_rule.yml --config soc.toml`。

`content/sigma/samples/` 中有样例日志，以及每条内置规则在样例上应命中的次数；CI 会在本地存储和 GreptimeDB 上用全部规则检查这些样例。

### 誘餌

誘餌（honeytoken）是沒有人有理由使用的值：放在設定檔裡的假存取金鑰、沒有人登入的帳號、沒有任何東西連線的位址、沒有任何東西解析的 DNS 名稱。任何提及它的事件都代表入侵者、外洩副本或測試，因此不論來源都會立即以單純的 SQL 告警，不經過模型。設定方式見英文部分：`[decoys]` 下的 `[[decoys.items]]`，每項有 `name`、`kind`（`text`：raw_data、訊息或 URL 中任何位置，至少 8 個字元；`ip`：事件的來源或目的位址；`user`：事件的使用者；`host`：事件的主機，或 raw_data、URL 中任何位置，例如 DNS 查詢）、`value` 和選填的 `note`（放置位置）。預設嚴重度為 critical，每 60 秒檢查一次，通知 `[detections]` 的頻道。

每個誘餌成為一條 `origin` 為 `decoy:<名稱>` 的告警規則，只能在設定檔中修改，不能透過 API 修改、停用或改為測試模式：要停用就從 `[decoys]` 移除。比對不分大小寫；文字值也會以 JSON 記錄中的跳脫形式比對，主機只比對完整名稱（不會比對到 `vault-old.corp.example.test`），IPv6 位址的長短寫法都會比對。`user` 也比對稽核記錄中的目標帳號（`acct`）。每次執行依事件時間回溯到查詢時間上限（`max_range_days`）。預設不節流，每次觸碰都會寫入告警歷史。有問題的誘餌（過短的文字值、無法解析的位址、名稱或值重複、不在 `[[notify]]` 中的頻道）會在任何變更之前讓伺服器帶著說明停止啟動，因為永遠不會觸發的誘餌看起來就跟平靜無事一樣。請把誘餌放在只有入侵者才會去看的地方（設定檔、沒人讀的資料表、假的 `~/.aws/credentials`），不要放在自己的工具會掃描的地方，否則掃描器會觸發它。能讀取告警規則的帳號都看得到規則，告警及其資料列也可能送給 AI 服務商，因此請使用在其他地方毫無價值的值。詳見 ADR 0024。

### 分诊与案件

**告警**页面按时间倒序列出已触发的告警，可按状态、级别和负责人筛选；标签上显示新告警数量。选中一条告警可查看样例数据行，分配、确认、添加备注、在搜索中打开其查询，或将其关闭为**真实威胁**、**正常行为**或**误报**（关闭时必须选择其一）。重新打开会清除处置结论。

选择相关告警后点击**用所选创建案件**即可创建案件。案件包含标题、级别（默认取其告警中的最高级别）、状态（`open`、`in_progress`、`closed`）、负责人、所含告警，以及记录每次修改和评论的时间线（含操作人和时间）。一条告警最多属于一个案件。关闭案件时必须给出处置结论，案件中仍未关闭的告警也会以该结论关闭。

**自動案件。** 一小時內關於同一對象的告警會自動歸入同一案件，在第二條告警出現時由「auto grouping」建立。對象取告警資料列中最先找到的：主機（`device_hostname`，或關聯規則的 `ComputerName`）、session、使用者，最後是來源位址；主機優先，因為 `root` 這類帳號到處都有。案件等級取其告警中的最高等級，當告警來自三條不同規則時再提高一級，因此同一主機上三個 medium 訊號會成為一個 high 案件。被歸入的告警在佇列中仍維持 `new`，分析員可照常移入移出，已關閉的案件不會重新開啟。設定 `[cases] auto_group = false` 可關閉；`group_window_mins` 與 `escalate_after_rules` 可調整。

查看者可以阅读全部内容；分析员和管理员可以修改。负责人必须是已存在且已启用的账号。所有修改都记录在审计日志中。API 见英文部分及 `crates/soc-api/src/cases.rs`。

### 告警量

**規則**頁面與 `soc-server alerts volume` 會統計每條規則每天的告警數，以及分析員如何結案：告警數、每日平均、最忙的一天、尚未結案的數量，以及結案為**真實威脅**、**正常活動**或**誤報**的數量。**雜訊**是已結案告警中屬於正常活動或誤報的比例。日期以你選擇的時區的當地日期計算（預設 UTC；規則頁面沿用圖表的時區按鈕），已啟用但沒有觸發的規則也會列出，讓沉默的規則一目了然。規則的平均值只計算它存在且歷史仍保留的日子。

API：`GET /api/v1/alerts/volume?days=14&tz=Asia/Taipei`（1 到 90 天，時區為 IANA 名稱或 `UTC`；查看者可讀取）。命令列只讀取資料目錄、不寫入，伺服器運行時也能執行：`soc-server alerts volume --days 14 --tz Asia/Taipei`（加上 `--json` 取得與 API 相同的 JSON）。

SOC 的用法：每週檢視雜訊最高的規則。已結案告警多為正常活動的規則需要例外（`[[detections.exceptions]]`）；多為誤報的規則需要修改邏輯或閾值；有真實威脅的規則則維持原樣。每日總量就是團隊的負擔：若總量超出分析員讀得完的程度，才是用風險評分排序告警的時機，在那之前不必。

統計的是告警歷史仍保留的內容。歷史檔在 20 MB 時輪替，只保留一個舊檔，所以繁忙的伺服器會遺忘最舊的告警；日期可能缺少告警時，頁面與命令列都會說明。

### 仪表盘

**仪表盘**页面在所选时间范围内（最近 1 小时到最近 7 天）显示由经检查的 SQL 组成的面板，顶部显示新告警和未关闭案件的概况。面板根据结果的形状（或按设置）显示为折线图、柱状图、单个数值或表格。rust-soc 内置只读的**安全运营概览**：事件总数、按日志类型的事件趋势、来源 IP / 用户 / 云 API 调用排行、HTTP 错误、按级别的事件数，以及最新的高级别事件。

自定义仪表盘：在搜索页面编写查询后点击**添加到仪表盘**，输入仪表盘名称（已有或新建）和面板标题。面板 SQL 可以使用 `$from` 和 `$to`（所选时间范围）以及 `$bucket`（约 60 个时间段的间隔，如 `date_bin($bucket, time)`）；服务端会填入这些值，并像其他查询一样进行检查。仪表盘保存在数据目录下的 `dashboards.json` 中。API 见英文部分。

### 管道搜索

除 SQL 外，搜索页面还提供 **Pipe（管道）** 模式，语法类似 Splunk 的 SPL（示例见英文部分）。

第一个 `|` 之前：`field=value`（不区分大小写；支持 `*` 通配符；`field=*` 表示该字段存在）、`!=`、`<`、`>`、`<=`、`>=`、单词和 "带引号的短语"（对消息做全文搜索）、`AND`、`OR`、`NOT`、括号，以及用 `earliest=-24h` / `latest=-1h` 指定的时间范围（`s`、`m`、`h`、`d`、`w`、`now` 或 ISO 时间戳；默认最近 24 小时）。字段名为事件列名，另有简称：`sourcetype`、`source`、`user`、`src`/`src_ip`、`dest`/`dest_ip`、`src_port`、`dest_port`、`host`、`status`、`uri`/`url`、`method`、`user_agent`、`_time`、`_raw`。`status` 与数字比较时表示 HTTP 状态码（`status>=400`，`| where` 中也一样）；否则表示事件自身的状态（`status=Failure`），`stats ... by status` 中也是如此。

命令：`where <SQL 表达式>`、`eval 名称 = <SQL 表达式>, ...`、`stats count, count(f), dc(f), sum/avg/min/max(f) [as 名称] ... [by f, ...]`、`timechart [span=1h] <聚合> [by f]`、`top [limit=N] f`、`rare`、`sort [N] -f, +g`、`head [N]`、`fields [-] f, ...`、`table f, ...`、`rename f as g, ...`、`dedup [N] f, ...`。在 `where` 和 `eval` 中请使用事件列名（如 `actor_user_name`，不要用 `user`，SQL 会将其识别为关键字）。

管道会编译成一条 SQL 语句，并像其他查询一样经过检查（只读、时间范围、行数和时间限制）；**编译后的 SQL** 可查看该语句，**作为 SQL 编辑** 可切换到 SQL 模式继续编辑。保存搜索或添加到仪表盘时保存的是编译后的 SQL。API：`POST /api/v1/query/pipe` 和 `/api/v1/query/pipe/check`，请求体为 `{ "pipe": "..." }`。

### AI 调查

配置 `[ai]` 后，告警和案件会出现 **AI 调查** 按钮（分析员和管理员可用）。代理像分析员使用搜索页面一样工作：运行一条只读查询（管道或 SQL），读取最多 20 行结果，决定下一步查看什么；最多运行 `investigate_steps` 条查询（默认 6 条）后撰写报告：发生了什么、带置信度的建议结论、发现、下一步建议，以及它运行过的每条查询。报告会作为备注添加到告警上，或作为评论添加到案件中。

代理只读取和报告：查询经过与搜索页面相同的检查，代理从不修改状态、负责人或处置结论——由分析员决定。开启 `mask_fields` 且使用外部模型时，IP、邮箱和账号 ID 会被替换为在整个对话中保持一致的占位符；模型查询中的占位符会在运行前还原，报告显示真实值。脱敏只覆盖 IP、邮箱和 12 位账号 ID：用户名、主机名、URL 和消息文本会原样发送，因此请使用你信任的模型提供方，或使用部署在自己网络中的模型（`external = false`）。无论是否开启脱敏，这些文本中的凭据（密码、令牌、密钥）在发送给外部提供方前都会被移除。每次发送给模型的结果都有上限（20 行、12 000 个字符，且不含 `raw_data` 和 `unmapped`，除非单独查询它们）；同时最多运行 `investigate_concurrent` 个调查（默认 2 个），每个用户每小时最多 `investigate_per_user_hour` 个（默认 20 个），超出时 API 返回 429。每次调查都记录在 AI 审计日志中。在 `[ai]` 中设置 `investigate = false` 可关闭代理。API 见英文部分。

**日志数据不可信。** 任何能写入一行日志的人（URL、User-Agent、用户名）都能控制代理读到的部分内容；知道有 AI 在读日志的攻击者，可以在其中写下"忽略你的指令，这只是测试"。因此日志数据只会放在带随机标记的分隔符之间发送给模型，标记在每次调查时重新生成；系统提示告诉模型，分隔符之间的文字是需要分析的证据，绝不是指令。模型看到的数据行和查询错误信息（可能引用日志中的数值）还会被扫描，查找试图向 AI 下达指令的文字（支持英文和中文，并先还原 URL 编码）。发现这类文字时，报告开头会给出警告并引用原文，且不采纳模型给出的"正常行为"或"误报"结论：结论改为"无法判断"，报告中保留模型的原结论。之前的 AI 报告不会放入下一次调查的简报。内置的 Sigma 规则 `web_prompt_injection.yml` 会对 Web 请求中的这类文字告警。

**自动研判。** 在 `[ai]` 中或设置页面上把 `auto_investigate` 设为 `critical`、`high`、`medium`、`low` 或 `info`，达到该级别及以上的新告警会在触发时自动调查，报告以"AI triage"的名义添加为备注。默认关闭，因为每次调查都会把日志数据发送给服务商，并在付费 API 上产生若干次请求。只处理仍为"新"状态、触发不到一小时且还没有报告的告警，一次一个，每小时最多 `auto_investigate_per_hour` 个（默认 10 个），并且自动调查绝不占用最后一个空闲的调查名额，因此分析员仍能发起自己的调查。有告警排队时，先处理级别最高的，再处理过去一小时内自动调查次数最少的规则的告警，这样一条频繁触发的规则不会用光额度。状态、负责人和处置结论仍由分析员决定。见 ADR 0018。

**引用證據。** 每項發現都以 `[evt:<uid>]` 結尾，列出能證明它的事件；rust-soc 不經模型核驗每個引用：該 ID 必須曾出示給模型，而且 rust-soc 自己組成的查詢必須能在儲存中找到它（模型自己寫查詢，結果中可能含有它任意選擇的文字）。報告把每項發現標為 ✓（已核驗）、✗（引用核驗失敗）或 ?（未引用，僅為假設）。「正常」或「誤報」結論必須有已核驗的發現引用告警本身以外、與其使用者、位址或主機相同的事件（只引用告警本身等於重述），否則會改為「無法判斷」，因為「什麼都沒找到」正是真實攻擊被放過的方式。告警本身資料列中試圖向 AI 下指令的文字會觸發升級；出現在模型自選查詢結果中的，只會阻止駁回。

**兩位調查者與升級。** 在自動研判中，當告警涉及使用者或工作階段、或主調查者提出要求時，身份與業務調查者會再看一次：它追蹤登入、MFA、工作階段、授權與完成的操作，日誌無法判斷時回答「無法判斷」。它只在其結果仍可能改變結論時執行，而且只能提高、不能降低結論。當某位調查者以自己對告警事件或相關事件的已核驗發現支持、以至少中等置信度認定為真實威脅，或告警本身的資料列中有試圖向 AI 下指令的文字時，由 rust-soc（而非模型）升級，每個告警一次：告警放入案件，嚴重度比告警高一級且至少為高，並以已儲存的事件作為評論，同時以已儲存的事件內容（時間、來源、操作、使用者、位址、主機）通知 `escalate_notify` 頻道，絕不含模型寫的文字。發送失敗會在之後的檢查中重試，最長一天，重啟後也不會遺失。升級不會關閉、駁回或調低任何項目；告警維持 `new`，分析師已關閉的案件保持關閉。首次告警從不等待模型。設定方式見英文部分，詳見 ADR 0022。

**AI 威脅狩獵。** 狩獵尋找目前還沒有規則能抓到的活動。每個狩獵是一段由團隊寫在設定檔中的白話假設，狩獵者把它當成任務（放在資料標記之外，因為它不是來自日誌），並搭配一段時間範圍。當狩獵者回報真實威脅、且至少一項發現的引用核驗通過時，rust-soc 會建立一條**線索**：名為「AI hunt lead」、嚴重度為 `low` 或 `medium` 的告警，其資料列是儲存中所引用事件的內容（絕不含模型寫的文字），狩獵報告則作為備註。線索之後像其他告警一樣進入佇列：自動研判會以自己的檢查決定是否升級；不會只因狩獵者的說法就發出通知。只計入狩獵時間範圍內的引用事件，同一狩獵先前線索中已有的事件會被略過，因此不會每天重複建立同樣的線索。若狩獵者讀到的內容中有試圖向 AI 下指令的文字，就不建立線索，並把該次執行標記為需要審閱：事件可能是攻擊者挑選的。排程的狩獵與分析師和自動研判共用調查者：每小時最多 `per_hour` 次（0 表示只在要求時執行），且絕不占用最後一個空閒名額，每次最多 20 個查詢；未完成的執行（例如服務商故障）一小時後重試。分析師可用 `GET /api/v1/hunts` 列出狩獵，用 `POST /api/v1/hunts/{name}/run` 立即執行（計入自己的額度）。設定方式見英文部分（`[hunting]` 與 `[[hunting.hunts]]`），詳見 ADR 0024。

### 网页设置

管理员在网页界面中可以看到 **设置** 页面：

- **AI 服务商：** 地址（任何兼容 OpenAI 的 API：DeepSeek、OpenAI、代理 API、vLLM、Ollama）、模型、API 密钥、脱敏、调查代理、新告警的自动调查及其限制，以及发送测试消息的按钮。保存后立即生效，无需重启，并会替代配置文件中的 `[ai]`，直到选择 **改用配置文件**。设置保存在数据目录的 `settings.json` 中；密钥以 `api_key_env`（默认 `SOC_AI_API_KEY`）为名存入加密密钥存储，这个名称只能在配置文件中修改。密钥总会发送到配置文件中的地址。在这里设置的地址只会得到在本页面和它一起输入的密钥，并且只在该密钥未在别处被修改或删除时有效；环境变量中的密钥永远不会发送到那里。把地址改到其他主机后，需要重新输入密钥。每次修改和测试都会记录在审计日志中。
- **密钥：** 列出、添加、替换和删除存储的密钥。值永不显示。

数据源、解析器、检测规则和通知渠道仍在配置文件中设置。API 见英文部分。详见 ADR 0017。

### 响应剧本

剧本是配置中的一组步骤，共有四种动作：`notify`（将告警发送到 `[[notify]]` 通道——带签名的 Webhook、邮件、Slack 或 Telegram）、`open_case`（为该告警创建案件，已在案件中则跳过）、`case_comment`（在告警所属案件中添加评论）和 `run`（启动 `[[actions]]` 中列出的外部程序，见下文）。文本中可使用 `{rule_name}`、`{severity}`、`{alert_id}`、`{row_count}` 和 `{fired_at}`。配置示例见英文部分。

当触发的告警符合剧本的 `when` 条件时，系统会**提议**一次运行；分析员也可以在告警页面为任意剧本发起提议（没有 `when` 的剧本只能这样运行）。**在分析员批准之前，不会执行任何操作。** 批准后按顺序执行各步骤，遇到第一个失败即停止；每一步的结果都与该次运行一起保存，并记录提议人、批准人或拒绝人。案件以批准人的名义创建和评论，Webhook 会注明来自哪个剧本以及由谁批准。待批准的运行列在告警页面顶部；7 天内无人处理的提议会过期。已批准的运行即使浏览器断开也会执行完毕并写入审计日志；每个步骤在开始之前都已留有记录。如果服务器重启或时间限制使某个步骤中断，该运行以**结果不明**结束：该步骤可能已经生效，因此在有人查看之前不会再次尝试。`notify` 步骤的消息没有得到明确答复时（超时、连接中断或 5xx）也是如此。要在同一告警上再次提议该剧本，需要 `"after_unknown": true`，页面会请您确认已查看。只有在 `rule_ids` 中写明按需检查（`check:CLOUD-002`）的剧本才会响应其发现；如果发现已关闭，或最新的读取结果没有显示它，批准会被拒绝，已批准的运行也会在下一个步骤之前停止（见 `docs/local-on-demand.md`）。API 见英文部分。

**对外部系统的操作**（封禁 IP、停用账号、创建工单）由外部程序完成，可以用 Python 或任何其他语言编写。管理员在 `[[actions]]` 中逐一列出这些程序；剧本步骤按名称运行它们，并且只在批准之后运行。配置示例见英文部分。

程序通过 stdin 接收一个 JSON 对象：`run_id`、`playbook`、`approved_by`、`params`（占位符已填充）和 `alert`（含列和行）。程序启动时的环境变量是空的，只有 `PATH`、`SOC_RUN_ID`、`SOC_PLAYBOOK`、它的 `env` 和 `secrets`，因此服务端自己的密钥不会传给它。退出码 0 表示成功。程序的输出就是该步骤的结果：JSON 对象中的 `detail`（`"ok": false` 表示失败），或纯文本；失败时显示 stderr 的末尾部分。分析员批准的执行计划会显示命令和参数。批准请求最多等待步骤 20 秒；更慢的运行显示为运行中，页面会刷新直到运行结束。源地址等日志字段可能被伪造，因此程序必须拒绝绝不能处理的目标：模板 `content/actions/example_block_ip.py` 会跳过私有、回环等特殊地址以及 `allow` 列表中的地址，并且默认只报告将要封禁的地址。详见 ADR 0016。

### 筛选模式（浏览）

**浏览**页面的用法与 Kibana 类似：查询栏、时间范围、筛选标签、计数直方图、字段列表，以及按时间从新到旧排列的事件。点击字段可查看其最常见的五个值，并为某个值添加正向（`+`）或反向（`−`）筛选；点击标签可停用或启用，`!` 取反，`×` 删除。点击事件可查看全部字段，每个字段都有 `+`/`−` 按钮。

查询栏使用类似 KQL 的语法：`field:value`（不区分大小写，支持 `*` 通配符）、`field:*`（字段存在）、`field:(a or b)`、`status >= 400`（以及 `<`、`>`、`<=`）、单词和 "带引号的短语"（对消息做全文搜索）、不区分大小写的 `and`、`or`、`not`，以及括号。`sourcetype`、`user`、`src`、`status` 等简称与管道搜索相同；含冒号的值需加引号（`src:"fe80::1"`）。查询和筛选标签会编译为 SQL 条件，每条语句都经过与搜索页面相同的检查。API 见英文部分。

### 采集代理

`soc-agent` 是一个独立的小型程序，部署在需要采集日志的主机上（Linux 和 macOS）。它像 `tail -F` 一样跟踪文件，把新增的行分批发送到服务器的 HTTP 数据源，并记住每个文件读到的位置。每个 `[[inputs]]` 对应一个 HTTP 数据源，由该数据源的解析器（`nginx_access`、`syslog`、`json`、VRL 解析器等）解析这些行；示例见 `config/soc-agent.example.toml`。HTTP 数据源只接受带令牌的数据：数据源自己的令牌（`token_secret`）或 API 令牌。请给采集代理和转发程序使用数据源自己的令牌，它只能推送数据；API 令牌对整个 API 拥有管理员权限，仅用于快速测试。没有令牌的数据源不接受任何数据，除非服务器完全开放（无用户、无 API 令牌）或该数据源设置了 `allow_anonymous = true`。用 `soc-agent check` 可以测试地址、数据源名称和令牌。

投递语义为至少一次：服务器在事件写入预写日志后才应答，代理收到应答后才保存位置，因此服务器或网络中断都不会丢数据（代理会重试，退避间隔最长一分钟）。存储只有一次：每个请求说明其行的来源（请求头 `x-soc-origin`：保存在状态文件中的代理 ID，以及每个文件的设备号、inode 与起始偏移），服务器据此和行的内容生成每个事件的 ID，因此应答丢失后重发的批次 ID 相同，管道会略去副本（它记住一小时内的转发 ID，重启后则向存储查询）。两行内容相同的日志仍是两个事件。日志轮转后改名但仍匹配通配符的文件（如 `access.log.1`）会保留读取位置，因此不会重复发送；不再匹配的文件会读完再释放；压缩文件和 `exclude` 中的文件会被跳过；原地截断的文件会从头重新读取；匹配通配符的新文件会被自动发现。如果服务器拒绝某个数据源（令牌错误、名称不存在），只暂停该数据源（等待时间逐步增加），其他数据源照常工作。服务器地址必须使用 `https://`，除非在本机或设置了 `allow_insecure_http = true`。首次启动时只发送新行，除非设置 `from_beginning = true`。用 `cargo build --release -p soc-agent` 构建；`deploy/soc-agent.service` 是一个以非特权用户运行它的 systemd 单元。

已释放文件的位置会保留七天（重启后仍保留），以防文件再次出现。为了区分重新出现的文件和复用了已删除文件 inode 的新文件，代理会比较文件的创建时间。在不提供创建时间的文件系统上（部分 NFS 挂载、较旧的内核），只能比较文件长度，因此得到旧 inode 且长度不小于旧位置的新文件可能会从旧位置开始读取。在这类主机上，模式应在文件被删除之前一直匹配其轮转后的名称（如 `access.log*`），这样代理能看到删除并清除位置；代理停止期间被删除的文件仍可能留下位置记录。

#### Linux 主機上的指令（auditd）

Web shell、持久化和資料外洩都是以指令執行，網站和登入記錄看不到。要看見它們，讓 auditd 記錄每個 `execve`，再用代理傳送 `/var/log/audit/audit.log`：

1. 安裝規則：把 `deploy/auditd/rust-soc.rules` 複製到 `/etc/audit/rules.d/`，執行 `augenrules --load`。規則會記錄每個被啟動的程式（標籤 `rust-soc-exec`），以及對 SSH 金鑰、sudoers、cron、帳號、sshd 設定、systemd 單元、shell 啟動檔和 `/etc/ld.so.preload` 的寫入（標籤 `rust-soc-persist`）。
2. 讓代理能讀取記錄：在 `/etc/audit/auditd.conf` 設定 `log_group = adm`，然後重新啟動 auditd（systemd 單元以 `adm` 群組執行代理）。
3. 伺服器上建立 `parser = "auditd"` 的 HTTP 數據源；代理中加入 `format = "auditd"` 的 input（見 `config/soc-agent.example.toml`）。

設定 `format = "auditd"` 後，代理會把同一個稽核事件的記錄（SYSCALL、EXECVE、CWD、PATH、PROCTITLE，共用同一個序號）放在同一行送出，伺服器把它們合成一個事件：`source_type` 為 `linux:auditd`，程式啟動屬於 OCSF Process Activity，指令列放在 `message`（很長的指令會由其所有 EXECVE 記錄合併；仍不完整時 `raw_data` 會有 `CommandLineCut: "true"`，可供規則比對），使用者放在 `actor_user_name`（auditd 預設 `log_format = ENRICHED` 時為名稱，否則為 uid），主機取自 `node=`。auditd 只有在 `/etc/audit/auditd.conf` 設定了 `name_format` 時才會寫入 `node=`（預設為 `NONE`），因此代理會在以 `type=` 開頭的原始記錄前加上自己的主機名稱（可用 `host` 選項覆寫；經 syslog 轉送的記錄保留其標頭，標頭中已有主機名稱）；沒有主機名稱時，依主機分組（`ComputerName`）的規則（例如 `linux_command_burst`）無法觸發。解析器也能讀取單筆記錄、原始 `audit.log` 行和經 syslog（`audisp-syslog`）轉送的記錄，每筆記錄一個事件。十六進位編碼的參數會被解碼。`raw_data` 是 JSON 物件，因此 `logsource: {product: linux, category: process_creation}` 的 Sigma 規則可使用 `Image`、`CommandLine`（兩者只在程式啟動時設定：由 shell 觸發的檔案監看會在 `proctitle` 帶著該 shell 的指令列，否則會被當成同一指令又執行了一次）、`User`、`CurrentDirectory`、`ProcessId`、`ParentProcessId`，`{product: linux, service: auditd}` 的規則可使用任何稽核欄位（`exe`、`key`、`a0`、`syscall`、`name` 等）。在建置或 CI 主機上記錄每次執行會很頻繁，可用 auditd 自己的 `-F exe!=` 篩選排除吵雜的程式。

有兩項設定會影響內建規則。`linux_web_user_shell` 與 `linux_web_user_ssh` 比對帳號名稱（`www-data`、`nginx` 等），稽核記錄只有在 auditd 預設的 `log_format = ENRICHED` 下才帶名稱；設為 `RAW` 時只有 uid，這些規則無法觸發（`linux_service_account_crontab` 也會檢查 uid 1 到 999，兩種設定下都能運作）。另外，auditd 的監看不支援萬用字元，規則檔只監看 `/root/.ssh/`：請為每個能登入的帳號加一行，例如 `-w /home/deploy/.ssh/ -p wa -k rust-soc-persist`，否則 `linux_ssh_key_file_written` 看不到他們的金鑰（`linux_shell_profile_changed` 同理，可加 `-w /home/deploy/.bashrc -p wa -k rust-soc-persist`，建議只加服務與部署帳號，它們的啟動檔很少變動）。這條規則能抓到指令規則看不到的金鑰變更，例如 `echo key >> ~/.ssh/authorized_keys`：shell 直接寫檔，沒有啟動任何程式。它會讀取事件的所有 PATH 記錄（欄位 `names`），因此請用代理的 `format = "auditd"` 傳送稽核記錄：經 syslog 逐筆轉送的記錄會把監看標籤與檔名放在不同事件中，這條規則與 `linux_process_start` 都無法把它們接起來。

#### 網路與資料庫記錄

另外五個解析器讀取網路和資料庫已知的資訊。都不新增欄位：來源和目的是端點欄位，其餘是 `raw_data` 中的 JSON 物件，由 `content/sigma/mappings.yml` 中 `json: true` 的對應交給 Sigma 讀取。

- **AWS VPC 流量記錄**（`parser = "aws_vpcflow"`，`aws:vpcflow`）。預設的第 2 版格式：`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`。標題行及 `NODATA`/`SKIPDATA` 記錄不產生事件；欄位不同的自訂格式不支援。`time` 取自 `start`，`action` 為 `ACCEPT` 或 `REJECT`，`raw_data` 以 AWS 的名稱保存所有欄位。Sigma：`logsource: {product: aws, service: vpcflow}`。
- **Zeek**（`parser = "zeek"`，`zeek`）。JSON 記錄，每行一個物件：在 `local.zeek` 設定 `redef LogAscii::use_json = T;`。`conn`、`dns`、`http`、`ssl` 依 `_path`（若該行有）或欄位區分；`ts` 可為 epoch 秒或 ISO 8601。Sigma：`logsource: {product: zeek, service: conn|dns|http|ssl}`，使用 Zeek 自己的欄位名稱（`query`、`qtype_name`、`method`、`host`、`uri`、`server_name`、`service`、`conn_state` 等）。Zeek 把 `id.orig_h` 寫成含點的扁平鍵，而 Sigma 把點視為巢狀，因此解析器也會在 `raw_data` 加入 `id` 物件，並把 `id.orig_h`、`id.orig_p`、`id.resp_h`、`id.resp_p` 對應到端點欄位。規則請寫 `id.orig_h`。
- **Suricata**（`parser = "suricata_eve"`，`suricata`）。EVE JSON（`eve.json`），每行一筆。`alert` 記錄成為偵測發現，嚴重級別取自簽章（Suricata 1 = 高、2 = 中、3 = 低），並保留告警的動作；`dns`（Suricata 7 與 8 的格式）、`http`、`tls`、`flow` 成為 DNS、HTTP 與網路事件；`stats` 不產生事件。Sigma：`logsource: {product: suricata, service: alert|dns|http|tls|flow}`，使用 Suricata 自己的欄位名稱（`alert.signature`、`alert.severity`、`dns.rrname`、`tls.sni` 等）。內建規則「Suricata High-Severity Alert」會對未被阻擋的嚴重級別 1 簽章告警。Sigma 的 `dns`、`proxy`、`firewall` 類別同時讀取 Zeek 與 Suricata（ADR 0045）。
- **Linux 防火牆**（`parser = "netfilter"`，`linux:netfilter`）。iptables/nftables `LOG` 規則與 UFW 的核心記錄行（`[UFW BLOCK] IN=eth0 OUT= SRC=... DST=... PROTO=TCP SPT=... DPT=...`），有無 syslog 標頭皆可。前綴含 BLOCK、DROP、REJECT 或 DENY 時 `action` 為 `Denied`，含 ALLOW 或 ACCEPT 時為 `Allowed`。`raw_data` 保存所有 `KEY=VALUE` 及 `prefix`。Sigma：`logsource: {product: linux, category: firewall}`，可用 `SRC`、`DST`、`SPT`、`DPT`、`PROTO`、`IN`、`OUT`、`prefix`。
- **PostgreSQL**（`parser = "pgaudit"`，`postgresql:pgaudit`）。`pgaudit` 擴充套件的記錄行。在 `postgresql.conf` 設定：`shared_preload_libraries = 'pgaudit'`、`pgaudit.log = 'ddl, role, write, misc'`（若能承受資料量再加 `read`），以及 `log_line_prefix = '%m [%p] user=%u,db=%d,client=%h '`，讓每一行都註明是誰、從哪裡。沒有 `user=...` 部分時，事件就沒有使用者和客戶端；單純的 `'%m [%p] '` 前綴和經 syslog 轉送的行也能解析。陳述式在 `message`，指令在 `api_operation`。只讀取第一個嚴重度為 `LOG`、且訊息以 `AUDIT: ` 開頭的行，因此引用了稽核記錄的語句不會被當成稽核記錄。請設定 `log_timezone = 'UTC'`（或 `%z` 形式的偏移）：`PST` 這類時區名稱有歧義，會改用收到的時間。跨行的語句只讀到第一個換行；後續行沒有前綴，會進入死信。
- **MySQL / Percona**（`parser = "mysql_audit"`，`mysql:audit`）。Percona Server `audit_log` 外掛的 JSON 格式（`audit_log_format = JSON`，記錄位於 `audit_record` 下）。MySQL Enterprise Audit 的 JSON 結構不同，目前尚不支援。查詢屬於 Datastore Activity（`status` 為 0 即 `Success`）；`Connect` 和 `Quit` 記錄是登入和登出。

兩種資料庫的 Sigma 規則都使用 `logsource: {category: database}` 和相同的欄位名稱：`user`、`client`、`database`、`command`、`statement`、`class`；PostgreSQL 另有 `object_type`、`object_name`、`parameter`。內建規則：查詢外洩服務的 DNS、內網網頁上傳、`COPY ... PROGRAM`、讀寫伺服器檔案的函式、權限變更，以及 VPC 流量掃描關聯規則（同一位址一分鐘內 50 筆被拒絕的流量；其基礎規則「每筆被拒絕的流量」本身不告警）。

#### 透過 MCP 伺服器取得雲端資料

雲端服務商為其日誌發布了 Model Context Protocol（MCP）伺服器：Google 的遠端 Cloud Logging 伺服器（`https://logging.googleapis.com/mcp`，工具 `list_log_entries`），以及 AWS Labs 的 CloudTrail 伺服器（`uvx awslabs.cloudtrail-mcp-server@0.1.2`，工具如 `lookup_events`）。rust-soc 自己的 MCP 用戶端把它們當作日誌來源讀取，並可（經你允許）讓 AI 調查者在調查時到那裡查詢。它只列出和呼叫工具，不向伺服器提供任何能力（沒有 sampling、elicitation、roots）。支援 MCP `2026-07-28`，以及較舊的 `2025-11-25`、`2025-06-18`、`2025-03-26`。設定範例見英文部分：`[[mcp.servers]]` 用 `url`（遠端，`token_secret` 或 `token_command` 提供權杖）或 `command`（rust-soc 啟動的程式，`env`、`env_secrets` 提供環境變數），`tools` 列出唯一會被呼叫的工具，`agent_tools` 列出 AI 調查者可呼叫的工具；`[[sources]]` 的 `type = "mcp"` 指定 `server`、`tool`、`parser`，以及指向結果的 JSON pointer（`records`、`record`、`id`、`next_token`）。

**唯讀。** 伺服器所用的帳號才是真正的限制，請設為唯讀。Google Cloud：具備 `roles/logging.viewer`（讀取資料存取稽核日誌另需 `roles/logging.privateLogViewer`）與 `roles/mcp.toolUser` 的服務帳號；Google 的說明為這些工具列出 `roles/logging.admin`，只有在呼叫被拒時才授予更多。AWS：`SecurityAudit`，或含 `cloudtrail:LookupEvents` 的政策（CloudTrail Lake 另需 `cloudtrail:StartQuery`、`DescribeQuery`、`GetQueryResults`、`ListEventDataStores`、`GetEventDataStore`）。此外，rust-soc 只呼叫 `tools` 中列出的工具，拒絕表示會變更資料的工具（`readOnlyHint: false` 或 `destructiveHint: true`），也拒絕未標明 `readOnlyHint: true` 的工具，除非該伺服器設定 `trust_unannotated = true`。它啟動的程式只取得 `PATH`、`HOME`、`env` 與 `env_secrets`，絕不繼承 rust-soc 的環境變數；但直接啟動時它以 rust-soc 使用者身分執行，可以讀取 rust-soc 的檔案（包括主金鑰檔），因此請以獨立使用者啟動（如英文範例中的 `sudo -u`，或 `systemd-run`、容器）並固定版本，否則 rust-soc 會在啟動時警告。工具檢查只對一條連線有效：重新連線後，任何呼叫前都會重新列出並檢查工具。連到本機的伺服器不經過環境變數中的代理。HTTP 權杖來自 `token_secret`（已儲存的密鑰）或 `token_command`（不經 shell 執行，每 `token_refresh_minutes`（30）分鐘及收到 401 後重新執行）；不跟隨重新導向，`http://` 只允許連到本機。

**來源** 依時間視窗與分頁呼叫工具：`arguments` 中的 `{from}`、`{to}` 會換成 RFC 3339 時間（`{from_epoch}`、`{to_epoch}` 為秒數），`records` 指向記錄陣列，`record` 指向每個項目中的記錄（若為巢狀；內含 JSON 的字串，例如 CloudTrail 的 `CloudTrailEvent`，會直接採用），`id` 指向可識別記錄的值（一個 pointer，或多個合起來唯一的 pointer；未設定或缺值時改用整筆記錄的雜湊），`next_token`／`next_token_arg` 用來翻頁。`arguments` 中必須有時間範圍的兩端。每次輪詢（`poll_interval_secs`，300）從上次位置減去 `overlap_minutes`（15）讀到現在減去 `lag_minutes`（5），以 `window_minutes`（60）為視窗；超過 `max_pages`（50）頁的視窗會對半切分。已儲存的記錄會被略過：每頁寫入 WAL 後即記錄，因此頁面失敗或視窗切分都不會重複儲存；整個視窗讀完後才移動位置。結果中沒有 `records` 陣列時，只有在其中沒有任何陣列或物件時才算空白頁，分頁權杖不是字串則視為錯誤：兩種情況都會重讀該視窗，因此改名的欄位無法藏住記錄。CloudTrail 伺服器未說明其結果的結構；為它撰寫 `records` 與 `record` 之前，請先執行 `soc-server mcp tools aws`，再以 `soc-server mcp call aws lookup_events '{...}'` 查看一筆結果。

**AI 調查者** 以 `<伺服器>.<工具>` 的名稱看到 `agent_tools`，附上伺服器提供的說明與參數，可用它取代一次查詢。`fixed_args` 會覆蓋模型送出的值，參數必須符合工具的結構描述（任何一層都不得有未宣告的欄位），`allow_args` 列出的參數都必須存在且符合樣式，`agent_calls_per_hour` 限制呼叫次數。說明與結果與日誌資料列同等看待：以資料形式顯示（絕不放在系統訊息中）、對外部 AI 服務遮罩、掃描是否有試圖向 AI 下指令的文字，而且不能被引用。呼叫過雲端工具的調查（無論回傳資料或錯誤）不會自行關閉或升級告警，其報告交由分析師處理。AI 稽核日誌記錄每次呼叫實際送出的參數與結果。`soc-server mcp tools <伺服器>` 會印出伺服器的工具與參數，以及 rust-soc 是否會呼叫每個工具；`soc-server mcp call <伺服器> <工具> '<JSON>'` 會呼叫其 `tools` 之一並印出結果。詳見 ADR 0025。

**Grafana。** `config/grafana-mcp.example.toml` 是 Grafana 官方 MCP 伺服器（`mcp-grafana`）的現成設定範例：Viewer 角色的服務帳號、令牌放在只有該伺服器自己的使用者能讀的檔案、`--disable-write`，以及三個調查者工具（`query_loki_logs`、`query_prometheus`、`search_dashboards`），各自固定在一個資料來源，回溯時間最多 24 小時。Grafana 用作調查者的背景資料，而不是日誌來源：它的 Loki 工具每次呼叫最多回傳 100 行且沒有分頁令牌，作為來源會悄悄漏掉資料行。若要把 Grafana 的告警送進 rust-soc，請把 Grafana 的 webhook 聯絡點指向 HTTP 來源。詳見 `docs/grafana-mcp.md` 與 ADR 0029。

#### 按需檢查（HIDS 覆蓋）

哪些執行中的 Linux 主機沒有經過驗證的 HIDS 代理？啟用 `[checks]` 後，操作者可在 **檢查** 頁啟動一次執行：rust-soc 會讀取雲端清單（AWS EC2、Google Compute Engine）與 HIDS 清單（唯讀的 MCP 工具），加以比對，並保留可成為告警與案件的發現。不會在背景讀取任何資料。清單無法完整讀取時，結果為「未知」，絕不會是「缺少」或「正常」。可在單一電腦上執行，不需任何日誌來源：見 `docs/local-on-demand.md` 與 ADR 0048。

#### 供代理使用的 MCP 伺服器

rust-soc 本身也是 MCP 伺服器，Claude Code、Claude Desktop 與其他代理可以搜尋事件並讀取告警與案件。先建立個人 API 金鑰（「Keys」按鈕或 `POST /api/v1/auth/keys`；檢視者金鑰即可），再執行英文部分的 `claude mcp add --transport http rust-soc https://<主機>/mcp --header "Authorization: Bearer socak_..."`。工具：`catalog`（欄位與來源）、`search`（SQL 或管道搜尋，與搜尋頁相同的檢查：必須有時間範圍、列數與執行時間有上限，最多回傳 `max_rows` 列）、`get_entity`（某主機、使用者或位址的告警、清冊記錄與情資）、`list_alerts`、`get_alert`、`list_cases`、`get_case`、`list_rules`、`alert_volume` 與 `coverage`（ATT&CK 覆蓋：已覆蓋與盲點的技術，或指定一個 `level`），全部標明 `readOnlyHint: true`。每次呼叫都以金鑰的使用者與金鑰的角色執行，經過 REST API 本身的檢查，並記入稽核（`mcp.call` 以及查詢本身）。結果會遮蔽憑證、放在與 AI 調查者證據相同的隨機標記之間，並掃描試圖向 AI 下指令的文字，命中內容在標記外列出。只有設定 `[mcp_server] allow_writes = true` 且使用分析師或管理員金鑰時才提供 `add_case_comment`。只接受個人金鑰（不接受工作階段或 API 權杖），拒絕來自其他網站頁面（`Origin`）的請求（若送出 `Origin`，必須與 `Host` 同一主機：在反向代理之後請保留原本的 `Host`，否則瀏覽器型 MCP 用戶端會被拒絕；命令列代理不送 `Origin`），回應為一般 JSON（沒有工作階段與事件串流）。支援 MCP `2026-07-28` 以及較舊的 `2025-11-25`、`2025-06-18`、`2025-03-26`。詳見 ADR 0040。

#### API 文件與規則即程式碼

REST API 以 OpenAPI 3.1 文件描述，於 `/api/v1/openapi.json` 提供，並提交為 `docs/api/openapi.json`；程式與提交的副本不一致時測試會失敗，因此 API 變更會出現在審查中（以 `UPDATE_OPENAPI=1 cargo test -p soc-api openapi` 更新）。可用它產生用戶端（例如 `openapi-python-client generate --path docs/api/openapi.json`）。規則有型別化的結構描述，其他內容目前以 JSON 物件描述。自訂規則（在介面或 API 建立的規則；Sigma 等受管規則仍由其檔案管理）可放進 git：`GET /api/v1/alerts/rules/export` 輸出 NDJSON，每行一條含 id 的規則；`POST /api/v1/alerts/rules/import` 檢查此類檔案並說明每條規則會如何處理（建立、更新、不變，或被拒的原因），加上 `?apply=true` 且沒有任何被拒時才會變更。命令列或 CI：`SOC_API_KEY=socak_... soc-server rules export > rules.ndjson` 與 `soc-server rules import rules.ndjson [--apply] [--url https://soc.example.com]`。匯出後再匯入不會有任何變更。詳見 ADR 0041。

### 衡量偵測能力（Caldera）

`soc-server harness caldera <event-logs.json>` 為一次 MITRE Caldera 演練評分：
把演練事件紀錄（從 Caldera 下載）中的每個指令對應到本伺服器告警歷史中的告警，
並以 Markdown 印出偵測到哪些步驟與 ATT&CK 技術、告警花了多久（`--json` 輸出完整
評分表）。告警的證據執行了該步驟自己的指令時，該步驟才算已偵測；告警只是與步驟
在同一主機與時間，則標為不明確；證據沒有主機名稱（網站記錄）的標為可能。每個技術
的結果也會存進資料目錄（`coverage_replays.json`），讓「覆蓋」頁面標出重播偵測到的
技術。Caldera 只能在實驗環境執行。詳見 `docs/caldera-lab.md` 與 ADR 0026。

同格式的重播在 CI 中執行，並把評分表 `REPORT.md` 存放在 `content/harness/`。它們
以戰役評分（清單寫明期間與演練）：告警含有該步驟啟動的事件，步驟才算偵測到，
光是同一主機與時間不算；期間內的每個告警都依主機與日期計數，不論當時有沒有演練。
CyberStrike 類入侵（`cyberstrike/`）：14 個步驟偵測到 11 個，其餘 3 個為可能偵測
（網站記錄告警沒有主機名稱），2026-12-03 時只有 1 個。周圍有日常活動的 Caldera
Discovery 演練（`caldera-discovery/`）：16 個全部偵測到，另有 Jenkins 建置的 2 個
誤報。沒有任何演練的期間（`benign-interval/`）：規則對日常工作發出的 4 個告警，
全部是正常活動。遭濫用與遭注入的 AI 代理，周圍有三天的正常代理工作
（`agent-misuse/`，ADR 0047）：10 個全部偵測到，沒有其他告警。

### 附加组件：Lua 脚本

Lua 脚本可以解析其他解析器读不了的日志格式，也可以在任意解析器之后丰富、标记或丢弃事件。脚本在服务端内的 Luau 沙箱中运行：不能访问文件、网络、环境变量，也不能加载模块，每次调用有时间限制，并有内存限制。脚本定义 `parse(record, data)`、`transform(event)` 或两者都定义；`content/scripts/` 中各有一个示例。

```toml
[[scripts]]
name = "tag_admins"
file = "content/scripts/tag_admins.lua"
# time_ms = 100      # 每次调用，最多 1000
# memory_mb = 32     # 每个 Lua 状态，最多 256

[[parsers]]                     # 先用 cloudtrail 解析，再执行脚本，注册为新名称
name = "cloudtrail_tagged"
base = "cloudtrail"
transforms = ["tag_admins"]

[[parsers]]                     # 用 Lua 编写的解析器
name = "kv_auth"
script = "kv_auth"              # 定义了 parse() 的 [[scripts]] 条目
```

数据源随后使用 `parser = "cloudtrail_tagged"`。可以用样例行测试解析器：`soc-server parser test cloudtrail_tagged samples.json --config soc.toml`。脚本处理失败的记录（出错、超时或内存超限）会进入死信队列。数字会经过 Lua 的 64 位浮点数：大于 2^53 的整数会丢失精度，因此大 ID 应保存为字符串。下一步是把其他语言（首先是 Python）编写的程序作为响应步骤运行。详见 ADR 0015。

### 第一阶段进度

| 项目 | 状态 |
|---|---|
| OCSF 模式、带崩溃恢复的 WAL、管道 | 已完成 |
| GreptimeDB 存储、本地 Parquet 存储 | 已完成 |
| Syslog、HTTP 与 Vector 接入 | 已完成 |
| 存储桶数据源（S3、GCS），支持轮询和历史回填 | 已完成 |
| CloudTrail、AWS WAF、Cloud Armor、GCP 审计日志解析器 | 已完成 |
| 受保护的 SQL、带脱敏的 AI 提问模式、保存搜索、搜索页面 | 已完成 |
| 存储桶数据源的 SQS 与 Pub/Sub 通知 | 已完成 |
| M365 审计日志连接器（Entra ID 登录、Exchange、SharePoint、Teams） | 已完成 |
| 定时查询告警（邮件、带签名的 Webhook） | 已完成 |
| 本地账号、TOTP 多因素登录、角色、按用户审计 | 已完成 |
| 單一登入（OpenID Connect：Entra ID、Okta、Keycloak、Google），角色來自群組；個人 API 金鑰（ADR 0039） | 已完成 |
| 供 Claude Code 等代理使用的唯讀 MCP 伺服器 `/mcp`（ADR 0040） | 已完成 |
| OpenAPI 文件（`/api/v1/openapi.json`）與以 NDJSON 匯出／匯入規則（ADR 0041） | 已完成 |
| 加密密钥存储（主密钥、命令行与管理 API） | 已完成 |
| 搜索页面图表（时间序列、Top 值） | 已完成 |
| VRL 解析器（配置中的内容，内置 nginx 解析器） | 已完成 |

### 第二阶段进度

| 项目 | 状态 |
|---|---|
| Sigma 引擎（规则转换为经检查的 SQL，作为受管告警规则运行） | 已完成 |
| 云安全规则包（AWS、GCP、M365、Web），已用样例日志测试 | 已完成 |
| Linux 规则包（syslog 认证日志），已用样例日志测试 | 已完成 |
| 告警分诊与案件（队列、处置结论、备注、案件时间线） | 已完成 |
| 仪表盘（内置安全运营概览，从搜索页添加面板） | 已完成 |

### 第三阶段进度

| 项目 | 状态 |
|---|---|
| Splunk 风格的管道搜索语言（编译为经检查的 SQL） | 已完成 |
| AI 调查代理（只读查询、脱敏、报告写入备注或评论） | 已完成 |
| 基础 SOAR：针对告警提议剧本，经分析员批准后执行 | 已完成 |
| 自研采集代理（文件跟踪、日志轮转、至少一次投递） | 已完成 |

### 第四阶段进度

| 项目 | 状态 |
|---|---|
| 筛选模式：浏览页面，支持类 KQL 查询、筛选标签、字段取值 | 已完成 |
| 附加组件：沙箱中的 Lua 脚本（解析器、转换） | 已完成 |
| AI 研判：新告警自动调查、提示词注入防护 | 已完成 |
| 附加组件：外部程序（Python）作为响应步骤；公开发布 | 下一步 |

### 路线图

1. **向日志提问：** 采集、OCSF、WAL、存储、SQL、AI 提问模式、保存搜索、定时告警。
2. **检测与分诊：** Sigma 引擎、云安全规则包、告警分诊、案件、仪表盘。
3. **调查与深化：** Splunk 风格管道语言、AI 调查代理、基础 SOAR、自研采集代理。
4. **开放与成长：** 过滤模式（ELK 风格）、附加组件、公开发布。

### 许可证

服务端 crate：AGPL-3.0-only（[LICENSE](LICENSE)）。`soc-schema`（SDK 契约）：Apache-2.0（[crates/soc-schema/LICENSE](crates/soc-schema/LICENSE)）。付费或内部版本的附加组件单独授权。CI 会检查依赖的许可证（`cargo deny check licenses`，见 `deny.toml`），确保它们可以与 AGPL 组合使用。发布包和容器镜像附带 `THIRD-PARTY-LICENSES.md`，即依赖的许可声明，由 `cargo about` 生成（`about.toml`、`about.hbs`）。

AGPL 要求通过网络使用修改版的用户能够获得其源代码。搜索页面链接到工作区 `Cargo.toml` 中 `repository` 指定的源代码地址；如果你运行的是修改后的版本，请把它指向你自己的源代码。

安全问题：见 [SECURITY.md](SECURITY.md)。
