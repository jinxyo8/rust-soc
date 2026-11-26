# ADR 0001: Modular Cargo workspace / 模块化 Cargo 工作区

Status: accepted, 2026-11-26

## English

**What.** The platform is one Cargo workspace with one crate per module, wired into one server binary (`soc-server`). Each module sits behind a trait: `Source`, `Store`, `QueryFrontend`, `LlmProvider` (later `Detector`, `Notifier`).

**Why.** New features (for example a new bucket log source, or an internal-edition connector) should be new implementations plus one registration line. Private editions implement the same traits in a separate repo, so the open core is never patched privately.

**Contracts.**

| Contract | Between | Change rule |
|---|---|---|
| OCSF Arrow schema (`soc-schema`) | ingest, pipeline, storage, detection, query | Add fields freely; renaming or removing needs a version bump |
| DataFusion logical plan | all query frontends and the engine | Frontends may only produce plans the engine accepts |
| REST API (`soc-api`) | UI, outside tools, plugins | Versioned (`/api/v1`); old versions kept for one release |
| Ingest to WAL | sources and `soc-wal` | A source acks its input only after the WAL confirms |
| Event time | everything | Every event keeps `time` (happened) and `received_time` (arrived) |

**Affects.** All crates.

## 中文

**内容。** 平台是一个 Cargo 工作区，每个模块一个 crate，最终组装为一个服务端程序（`soc-server`）。每个模块都位于一个 trait 之后：`Source`、`Store`、`QueryFrontend`、`LlmProvider`（之后还有 `Detector`、`Notifier`）。

**原因。** 新功能（例如新的存储桶日志源或内部版本的连接器）应当是一个新实现加一行注册代码。私有版本在单独的仓库中实现同样的 trait，开源核心从不被私下修改。

**契约。** 见上表：OCSF Arrow 模式、DataFusion 逻辑计划、REST API、采集到 WAL 的确认规则、事件时间（`time` 为发生时间，`received_time` 为到达时间）。

**影响范围。** 所有 crate。
