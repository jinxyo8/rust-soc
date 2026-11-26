# ADR 0002: GreptimeDB behind the Store trait / 以 GreptimeDB 作为 Store 后端

Status: accepted, 2026-11-26

## English

**What.** `soc-store` defines a `Store` trait. The production backend is GreptimeDB (Apache-2.0, SQL on DataFusion, object storage tiers). A local Parquet backend on DataFusion serves development, tests and air-gapped single-node installs.

**Why.** GreptimeDB is the only candidate that is Apache-2.0, SQL-first and built on DataFusion like our query layer, and a database rather than a competing product. AGPL platforms (OpenObserve, Parseable) would block commercial add-ons; Quickwit is not SQL-first.

**Exit check (Phase 1).** One week of real logs in OCSF form; last 24 h queries under 2 s, 30 days under 10 s; AI-written SQL runs unchanged. If GreptimeDB misses a target after tuning, we build our own store (DataFusion over Parquet with a tantivy index) behind the same trait.

## 中文

**内容。** `soc-store` 定义 `Store` trait。生产后端为 GreptimeDB（Apache-2.0，基于 DataFusion 的 SQL，支持对象存储分层）。基于 DataFusion 的本地 Parquet 后端用于开发、测试和离线单节点部署。

**原因。** GreptimeDB 是唯一同时满足 Apache-2.0、以 SQL 为主、与我们查询层一样基于 DataFusion、且是数据库而非竞品的候选。AGPL 平台（OpenObserve、Parseable）会阻碍商业附加组件；Quickwit 不以 SQL 为主。

**第一阶段验收。** 一周真实日志（OCSF 格式）；最近 24 小时查询低于 2 秒，30 天低于 10 秒；AI 生成的 SQL 无需修改即可执行。若调优后仍不达标，则在同一 trait 之后自研存储（DataFusion + Parquet + tantivy 索引）。
