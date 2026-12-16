# ADR 0007: Sigma rules as managed alert rules / Sigma 规则作为受管告警规则

Status: accepted, 2026-11-27. `cidr` and lists: see ADR 0032 (2026-12-16).

## English

**What.** Detections are written in [Sigma](https://sigmahq.io). `soc-sigma` translates a rule into a SQL condition over the events table; the server wraps it in an alert query with `$window_start`/`$window_end` and hands it to the alert scheduler from ADR 0003. There is no second detection engine: a Sigma rule is an alert rule with an `origin`.

**Translation, not interpretation.** Each rule becomes one SQL statement that goes through the same checker as every other query (read-only, allowed functions only, row limits). The storage backend does the matching, so detections scale with the store, and `soc-server sigma test` shows exactly what will run.

**Mappings are content.** `content/sigma/mappings.yml` maps a Sigma `logsource` to `source_type`s and Sigma field names to event columns. For logs that are JSON at the source, an unmapped field is read from `raw_data` by path with `json_get_string(parse_json(raw_data), 'a.b')`, so vendor field names work without a column for each. That call sits inside `CASE WHEN source_type IN (...)` because GreptimeDB fails the whole query when `parse_json` meets text that is not JSON; the local store gives the same results (`parse_json` returns NULL there). Matching is case-insensitive through `lower()`, as Sigma specifies.

**Refuse what we cannot do exactly.** `cidr`, `base64`, `cased`, `N of` other than 1 and all, aggregation pipes and correlation rules are refused with an error naming the feature, rather than approximated. A rule that runs is a rule that means what it says.

**Managed rules.** Rule files are the source of truth. At startup `sync_managed` adds new rules, updates changed ones and removes those whose file is gone, keyed by the Sigma `id` (or a UUIDv5 of the file path when a rule has none). Through the API, managed rules can be enabled and disabled — that choice survives restarts — but not edited or deleted. Problems never stop the server: unusable files are logged and listed on the health page.

**Content is tested.** `content/sigma/samples/` holds sample logs (attacks and look-alike benign records) and `expected.yml` gives each bundled rule's exact number of hits. The test runs every rule on the local store and, in CI, on GreptimeDB.

**Later.** `cidr` (via an IP function on both stores), aggregations and correlation rules through the alert threshold and a second query; importing selected SigmaHQ rules with mappings for more log sources; per-rule channel overrides.

## 中文

**内容。** 检测规则用 [Sigma](https://sigmahq.io) 编写。`soc-sigma` 将规则转换为针对事件表的 SQL 条件；服务端将其包装成带 `$window_start`/`$window_end` 的告警查询，交给 ADR 0003 中的告警调度器。不存在第二套检测引擎：Sigma 规则就是带有 `origin` 的告警规则。

**转换而非解释执行。** 每条规则变成一条 SQL，与其他查询一样经过同一个检查器（只读、仅限允许的函数、行数限制）。匹配由存储后端完成，因此检测能力随存储扩展；`soc-server sigma test` 可以准确显示将要运行的内容。

**映射属于内容。** `content/sigma/mappings.yml` 将 Sigma `logsource` 映射到 `source_type`，并将 Sigma 字段名映射到事件列。对于源格式为 JSON 的日志，未映射的字段通过 `json_get_string(parse_json(raw_data), 'a.b')` 按路径从 `raw_data` 读取，因此无需为每个字段建列即可直接使用厂商字段名。该调用放在 `CASE WHEN source_type IN (...)` 中，因为 GreptimeDB 的 `parse_json` 遇到非 JSON 文本时会使整个查询失败；本地存储给出相同结果（其 `parse_json` 返回 NULL）。与 Sigma 规范一致，通过 `lower()` 实现不区分大小写的匹配。

**做不到精确就拒绝。** `cidr`、`base64`、`cased`、1 和 all 以外的 `N of`、聚合管道和关联规则会被拒绝，并在错误中指出具体功能，而不是近似处理。能运行的规则，其含义就与规则所写一致。

**受管规则。** 规则文件是唯一来源。启动时 `sync_managed` 添加新规则、更新已修改的规则、删除文件已不存在的规则，以 Sigma `id` 为键（规则没有 id 时使用文件路径的 UUIDv5）。通过 API 只能启用或停用受管规则（该选择在重启后保留），不能修改或删除。问题不会阻止服务启动：无法使用的文件会记录到日志并在健康检查页面列出。

**内容经过测试。** `content/sigma/samples/` 中有样例日志（攻击记录以及看起来相似的正常记录），`expected.yml` 给出每条内置规则的准确命中数。测试在本地存储上运行全部规则，并在 CI 中于 GreptimeDB 上运行。

**后续。** `cidr`（通过两种存储都支持的 IP 函数）、通过告警阈值和第二条查询实现聚合与关联规则；为更多日志源添加映射并导入部分 SigmaHQ 规则；按规则覆盖通知通道。
