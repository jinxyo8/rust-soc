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
| `soc-api` | REST API under `/api/v1` |
| `soc-server` | The server binary |

```
 UI / tools ──► soc-api ──► soc-ai ──► soc-query ──► soc-store ──► GreptimeDB
                   │                                     ▲
 sources ──► soc-ingest ──► soc-wal ──► soc-pipeline ────┘
                   └──────── soc-schema (shared by all) ─────────
```

### Build and run

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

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
| `soc-api` | `/api/v1` 下的 REST API |
| `soc-server` | 服务端可执行程序 |

### 构建与运行

```sh
cargo test --workspace
cargo run -p soc-server -- --config config/soc.example.toml
```

### 路线图

1. **向日志提问：** 采集、OCSF、WAL、存储、SQL、AI 提问模式、保存搜索、定时告警。
2. **检测与分诊：** Sigma 引擎、云安全规则包、告警分诊、案件、仪表盘。
3. **调查与深化：** Splunk 风格管道语言、AI 调查代理、基础 SOAR、自研采集代理。
4. **开放与成长：** 过滤模式（ELK 风格）、附加组件、公开发布。

### 许可证

服务端 crate：AGPL-3.0。`soc-schema`（SDK 契约）：Apache-2.0。付费或内部版本的附加组件单独授权。
