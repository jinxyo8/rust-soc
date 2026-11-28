# ADR 0010: A piped search language compiled to SQL / 编译为 SQL 的管道搜索语言

Status: accepted, 2026-11-28

## English

**What.** Analysts coming from Splunk think in pipes: select events, then `stats`, `sort`, `head`. `soc-pipes` adds that language as a second query frontend (the `QueryFrontend` trait from ADR 0001) next to SQL. It covers the commands used most in investigations: search terms, `where`, `eval`, `stats`, `timechart`, `top`, `rare`, `sort`, `head`, `fields`, `table`, `rename` and `dedup`.

**Compile, don't interpret.** A pipe becomes one SQL statement: the search is the innermost `SELECT ... FROM events WHERE time >= ... AND ...`, and each command wraps the previous one in another `SELECT`. That statement then goes through `QueryEngine::check` like any SQL, so every guard holds — read-only, allowed functions only, a time range within the limit, row caps and timeouts — and it runs on both the local store and GreptimeDB without code for either. The compiled SQL is shown to the analyst and is what saved searches and dashboard panels store.

**Explicit columns, quoted names.** The compiler tracks the columns at each step and always writes explicit column lists with double-quoted names. That makes `fields -`, `rename` and `dedup` possible without `SELECT * EXCEPT` (which the two stores do not share), and makes column names that are SQL keywords (`message`, `source`, `action`) safe.

**Order is carried forward.** SQL does not promise that a subquery's `ORDER BY` survives the outer query, so the compiler remembers the current order and writes it again on every command that keeps rows (`where`, `eval`, `fields`, `rename`, `head`, ...). `head` after `sort` therefore puts `ORDER BY` and `LIMIT` in the same `SELECT`. Without a sort, results are newest first.

**SQL inside commands is parsed, not pasted.** `where` and `eval` take SQL expressions. Each is parsed as one expression with sqlparser (anything left over is an error), its column names are checked against the columns at that step and quoted, and subqueries are refused. Values in search terms always become escaped string literals.

**Case and full text.** `field=value` compares lowercase on both sides, as Splunk does. Bare words use `matches_term` (the full-text index) when the backend has it, otherwise `LIKE`.

**Not included.** Splunk's macros, lookups, subsearches, `transaction`, `rex` and `spath`; aggregations beyond count, dc, sum, avg, min and max. Fields that are only in the original record are reached with `| where json_get_string(parse_json(raw_data), 'path') = ...`.

**Later.** `rex`/`spath`-style field extraction, `eventstats` and `streamstats` (window functions), `lookup` against uploaded tables, and AI ask mode answering in pipes.

## 中文

**内容。** 来自 Splunk 的分析员习惯用管道思考：先筛选事件，再 `stats`、`sort`、`head`。`soc-pipes` 将这种语言作为第二个查询前端（ADR 0001 中的 `QueryFrontend` trait），与 SQL 并列。它覆盖调查中最常用的命令：搜索条件、`where`、`eval`、`stats`、`timechart`、`top`、`rare`、`sort`、`head`、`fields`、`table`、`rename` 和 `dedup`。

**编译而非解释执行。** 一条管道会变成一条 SQL 语句：搜索条件是最内层的 `SELECT ... FROM events WHERE time >= ... AND ...`，每个命令在前一层外再包一层 `SELECT`。该语句随后与普通 SQL 一样经过 `QueryEngine::check`，因此所有防护都同样适用——只读、仅限允许的函数、时间范围不超过上限、行数上限和超时——并且无需为任何一种存储写专门代码，即可在本地存储和 GreptimeDB 上运行。编译后的 SQL 会展示给分析员，保存的搜索和仪表盘面板保存的也是它。

**显式列与带引号的名称。** 编译器跟踪每一步的列，始终写出显式列清单并用双引号括起列名。这样无需 `SELECT * EXCEPT`（两种存储的支持不一致）即可实现 `fields -`、`rename` 和 `dedup`，也让与 SQL 关键字同名的列（`message`、`source`、`action`）可以安全使用。

**顺序向外传递。** SQL 不保证子查询的 `ORDER BY` 在外层查询中仍然有效，因此编译器记录当前顺序，并在每个保留行的命令（`where`、`eval`、`fields`、`rename`、`head` 等）中重新写出。所以 `sort` 之后的 `head` 会把 `ORDER BY` 和 `LIMIT` 放在同一个 `SELECT` 中。未排序时结果按时间从新到旧。

**命令中的 SQL 经过解析，而不是直接拼接。** `where` 和 `eval` 接受 SQL 表达式。每个表达式都用 sqlparser 解析为单个表达式（有多余内容即报错），其中的列名会按当前步骤的列进行检查并加引号，子查询会被拒绝。搜索条件中的值始终转为转义后的字符串字面量。

**大小写与全文搜索。** 与 Splunk 一致，`field=value` 两边都转为小写比较。单词在后端支持时使用 `matches_term`（全文索引），否则使用 `LIKE`。

**未包含。** Splunk 的宏、lookup、子搜索、`transaction`、`rex` 和 `spath`；count、dc、sum、avg、min、max 以外的聚合。只存在于原始记录中的字段可通过 `| where json_get_string(parse_json(raw_data), 'path') = ...` 访问。

**后续。** 类似 `rex`/`spath` 的字段提取、`eventstats` 和 `streamstats`（窗口函数）、针对上传表的 `lookup`，以及让 AI 提问模式以管道形式作答。
