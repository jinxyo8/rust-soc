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
- **No loss, no double count.** A source acknowledges its input only after the WAL has stored the events.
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
| `soc-notify` | `Notifier` trait; webhook (HMAC-signed) and email channels |
| `soc-api` | REST API under `/api/v1` |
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
export SOC_API_TOKEN=$(openssl rand -hex 16)
export SOC_AI_API_KEY=sk-...        # optional: DeepSeek or another OpenAI-compatible API
docker compose up -d
open http://localhost:8080          # search page; paste the API token at the top
```

From source, with the local Parquet store:

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

Send logs:

- **Syslog:** UDP port 5514 (RFC 5424 and RFC 3164).
- **Vector** (Linux, Docker, Kubernetes): see `deploy/vector.toml`; it posts JSON lines to `/api/v1/ingest/vector`.
- **Any app:** `curl -X POST localhost:8080/api/v1/ingest/http_json --data-binary @events.jsonl`
- **Cloud buckets** (CloudTrail, AWS WAF, GCP logs in Cloud Storage): an `object_store` source in the config, see `config/soc.example.toml`.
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

### Alerts

Configure channels under `[[notify]]` in the config (webhook or email; secrets come from environment variables), then create a rule:

```sh
curl -H "Authorization: Bearer $SOC_API_TOKEN" -H 'content-type: application/json' localhost:8080/api/v1/alerts/rules -d '{
  "name": "Root logins",
  "sql": "SELECT actor_user_name, src_endpoint_ip FROM events WHERE time > now() - INTERVAL '"'"'1 day'"'"' AND received_time >= $window_start AND received_time < $window_end AND actor_user_name = '"'"'root'"'"'",
  "interval_secs": 300, "severity": "high", "channels": ["soc-webhook"]
}'
```

`$window_start` and `$window_end` make each run look at newly arrived events exactly once, including logs that arrive late. `POST /api/v1/alerts/rules/{id}/test` runs a rule without notifying; `GET /api/v1/alerts/history` lists fired alerts. Webhooks carry `X-Soc-Signature: sha256=HMAC(secret, "{timestamp}.{body}")` when `secret_env` is set.

### Phase 1 status

| Item | Status |
|---|---|
| OCSF schema, WAL with crash recovery, pipeline | Done |
| GreptimeDB store, local Parquet store | Done |
| Syslog, HTTP and Vector input | Done |
| Bucket source (S3, GCS) with polling and backfill | Done |
| CloudTrail, AWS WAF, Cloud Armor, GCP audit parsers | Done |
| Guarded SQL, AI ask mode with masking, saved searches, search page | Done |
| SQS and Pub/Sub notifications for bucket sources | Next |
| M365 audit connector (Entra ID sign-ins, Exchange, SharePoint, Teams) | Done |
| Scheduled-query alerts (email, signed webhook) | Done |
| Local accounts, MFA, encrypted secrets | Next |
| VRL parsers, charts in the search page | Next |

### Roadmap

1. **Ask your logs:** ingest, OCSF, WAL, storage, SQL, AI ask mode, saved searches, scheduled alerts.
2. **Detect and triage:** Sigma engine, cloud content pack, alert triage, cases, dashboards.
3. **Investigate and refine:** piped Splunk-style language, AI investigation agent, basic SOAR, own agent.
4. **Open up and grow:** filter mode (ELK style), add-ons, public release.

### License

Server crates: AGPL-3.0. `soc-schema` (the SDK contract): Apache-2.0. Add-ons for paid or internal editions are licensed separately.

## 中文

一个用 Rust 编写的开源安全运营平台：先做 SIEM，再逐步扩展为完整的 SOC。第一阶段只验证一个闭环：云日志和服务器日志进入平台，分析师用中文或英文提问。AI 生成 SQL，分析师可以查看和修改，然后在 DataFusion 上执行。

> 状态：第一阶段开发中，尚不可用于生产环境。

### 设计原则

- **每个模块一个 crate，各自位于 trait 之后。** 新功能是一个新实现加一行注册代码，而不是修改核心。
- **依赖只向下。** 上层模块之间通过 REST API 或预写日志（WAL）通信。
- **三个稳定契约：** OCSF Arrow 模式（`soc-schema`）、DataFusion 逻辑计划（所有查询前端共用）、带版本的 REST API（`/api/v1`）。
- **保存的搜索存储 SQL，而不是自然语言问题**，以保证结果可重复。
- **不丢失、不重复计数。** 数据源只有在 WAL 确认写入后才确认（ack）输入。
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
| `soc-notify` | `Notifier` trait；Webhook（HMAC 签名）与邮件通道 |
| `soc-api` | `/api/v1` 下的 REST API |
| `soc-server` | 服务端可执行程序 |

### 快速开始

使用 Docker（GreptimeDB 加 rust-soc）：

```sh
export SOC_API_TOKEN=$(openssl rand -hex 16)
export SOC_AI_API_KEY=sk-...        # 可选：DeepSeek 或其他兼容 OpenAI 的 API
docker compose up -d
open http://localhost:8080          # 搜索页面；在顶部填入 API 令牌
```

从源码运行（使用本地 Parquet 存储）：

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

发送日志：

- **Syslog：** UDP 5514 端口（RFC 5424 与 RFC 3164）。
- **Vector**（Linux、Docker、Kubernetes）：见 `deploy/vector.toml`，以 JSON 行格式发送到 `/api/v1/ingest/vector`。
- **任意应用：** `curl -X POST localhost:8080/api/v1/ingest/http_json --data-binary @events.jsonl`
- **云存储桶**（CloudTrail、AWS WAF、导出到 Cloud Storage 的 GCP 日志）：在配置中添加 `object_store` 数据源，见 `config/soc.example.toml`。
- **Microsoft 365**（Entra ID 登录、Exchange、SharePoint、Teams）：`m365` 数据源，读取 Office 365 Management Activity API。注册一个 Entra 应用，授予 `ActivityFeed.Read` 应用权限并经管理员同意，将客户端密钥放入环境变量 `SOC_M365_CLIENT_SECRET`。

提问或直接写 SQL：见上方英文部分的 `curl` 示例。每条查询都必须在 `time` 字段上指定时间范围，只读，并限制返回行数和执行时间。

### 告警

在配置文件的 `[[notify]]` 中设置告警通道（Webhook 或邮件；密钥从环境变量读取），然后通过 `POST /api/v1/alerts/rules` 创建规则（示例见英文部分）。规则 SQL 中的 `$window_start` 和 `$window_end` 让每次运行只检查新到达的事件，且每个事件只检查一次，延迟到达的日志也不会遗漏。`POST /api/v1/alerts/rules/{id}/test` 试运行规则但不发送通知；`GET /api/v1/alerts/history` 查看已触发的告警。设置 `secret_env` 后，Webhook 请求带有 `X-Soc-Signature` 签名头。

### 第一阶段进度

| 项目 | 状态 |
|---|---|
| OCSF 模式、带崩溃恢复的 WAL、管道 | 已完成 |
| GreptimeDB 存储、本地 Parquet 存储 | 已完成 |
| Syslog、HTTP 与 Vector 接入 | 已完成 |
| 存储桶数据源（S3、GCS），支持轮询和历史回填 | 已完成 |
| CloudTrail、AWS WAF、Cloud Armor、GCP 审计日志解析器 | 已完成 |
| 受保护的 SQL、带脱敏的 AI 提问模式、保存搜索、搜索页面 | 已完成 |
| 存储桶数据源的 SQS 与 Pub/Sub 通知 | 下一步 |
| M365 审计日志连接器（Entra ID 登录、Exchange、SharePoint、Teams） | 已完成 |
| 定时查询告警（邮件、带签名的 Webhook） | 已完成 |
| 本地账号、MFA、加密密钥存储 | 下一步 |
| VRL 解析器、搜索页面图表 | 下一步 |

### 路线图

1. **向日志提问：** 采集、OCSF、WAL、存储、SQL、AI 提问模式、保存搜索、定时告警。
2. **检测与分诊：** Sigma 引擎、云安全规则包、告警分诊、案件、仪表盘。
3. **调查与深化：** Splunk 风格管道语言、AI 调查代理、基础 SOAR、自研采集代理。
4. **开放与成长：** 过滤模式（ELK 风格）、附加组件、公开发布。

### 许可证

服务端 crate：AGPL-3.0。`soc-schema`（SDK 契约）：Apache-2.0。付费或内部版本的附加组件单独授权。
