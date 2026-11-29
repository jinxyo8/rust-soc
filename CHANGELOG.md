# Changelog / 更新日志

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the API, the config or the stored formats; such changes are listed under "Upgrade notes".

格式参照 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。1.0 之前，次版本号的升级可能改变 API、配置或存储格式，这类变化会列在"升级说明"中。

## [0.1.0] - unreleased

The first public release. / 首个公开版本。

### Added

- **Ingest and storage:** syslog (UDP/TCP), HTTP, object-storage (S3 / GCS, with SQS / Pub/Sub notifications) and Microsoft 365 (Office 365 Management Activity API) sources; VRL and built-in parsers; an OCSF-oriented event model; a write-ahead log with crash recovery; GreptimeDB and local Parquet storage.
- **Search:** guarded read-only SQL, a piped Splunk-style language, a KQL-style Discover page with filters and a histogram, charts, saved searches, and AI ask mode (question to SQL, with field masking).
- **Detection:** scheduled-query alert rules with signed webhook and email delivery; a Sigma engine with logsource mappings and a bundled cloud content pack (17 rules).
- **Triage and response:** alert triage (status, assignee, disposition, notes), cases with a timeline, dashboards, an AI investigation agent that only reads and reports, and response playbooks that run only after an analyst approves.
- **Collection agent:** `soc-agent` follows log files (rotation- and truncation-safe, at-least-once delivery) and sends them to HTTP sources.
- **Add-ons:** Lua (Luau) scripts run inside the server in a sandbox, with a time and memory limit per call, as parsers or as transforms after any parser; external programs in any language (Python first) run as playbook steps after approval, with the alert on stdin, an empty environment apart from named secrets, and a timeout.
- **Accounts and secrets:** local accounts with Argon2id passwords, TOTP multi-factor sign-in, recovery codes and roles; an encrypted secret store; an append-only audit log.
- The search page links to this server's source code, as the AGPL asks of network services.
- Release archives and the container image include `THIRD-PARTY-LICENSES.md`: the license notices of the Rust dependencies compiled into the binaries.

### Upgrade notes

- Audit log, response playbooks: `response.approve` records the approval and its plan; the outcome of the steps (`status`, `results`) is in a separate `response.finished` record. Searches or exports that read step results from `response.approve` should read `response.finished` instead.

### 新增

- **采集与存储：** syslog（UDP/TCP）、HTTP、对象存储（S3 / GCS，支持 SQS / Pub/Sub 通知）和 Microsoft 365（Office 365 管理活动 API）数据源；VRL 和内置解析器；面向 OCSF 的事件模型；可从崩溃中恢复的预写日志；GreptimeDB 和本地 Parquet 存储。
- **搜索：** 受保护的只读 SQL、Splunk 风格的管道语言、带筛选器和直方图的 KQL 风格浏览页面、图表、已保存的搜索，以及 AI 提问模式（问题转 SQL，支持字段遮蔽）。
- **检测：** 定时查询告警规则，支持签名 webhook 和邮件通知；Sigma 引擎，带日志源映射和内置的云安全规则包（17 条规则）。
- **分诊与响应：** 告警分诊（状态、负责人、处置结论、备注）、带时间线的案件、仪表盘、只读取和报告的 AI 调查代理，以及只有分析师批准后才执行的响应剧本。
- **采集代理：** `soc-agent` 跟踪日志文件（能正确处理轮转和截断，至少一次投递），并发送到 HTTP 数据源。
- **附加组件：** Lua（Luau）脚本在服务端内的沙箱中运行，每次调用有时间和内存限制，可用作解析器，或在任意解析器之后作为转换；任何语言（首先是 Python）编写的外部程序可在批准后作为剧本步骤运行，告警通过 stdin 传入，除指定密钥外环境变量为空，并有超时限制。
- **账号与密钥：** 本地账号，支持 Argon2id 密码、TOTP 多因素登录、恢复码和角色；加密的密钥存储；只追加的审计日志。
- 搜索页面带有指向本服务源代码的链接，这是 AGPL 对网络服务的要求。
- 发布包和容器镜像包含 `THIRD-PARTY-LICENSES.md`：编译进程序的 Rust 依赖的许可声明。

### 升级说明

- 审计日志，响应剧本：`response.approve` 记录批准及执行计划；各步骤的结果（`status`、`results`）在单独的 `response.finished` 记录中。从 `response.approve` 读取步骤结果的搜索或导出应改为读取 `response.finished`。
