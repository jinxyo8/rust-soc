# ADR 0014: Filter mode as a third frontend over the same SQL / 筛选模式：同一 SQL 之上的第三种前端

Status: accepted, 2026-11-28

## English

**What.** A Discover page for people used to Kibana:
- a KQL-style query bar, a time picker, and filter pills that can be negated or turned off;
- a count histogram, and a field list showing each field's top five values with +/− buttons;
- an event table whose rows expand to show every field.

It is the third way to search, after SQL and pipes (ADR 0010).

**One parser, a different mode.** KQL is close enough to pipe search terms that `soc-pipes` parses it with the same parser, in a KQL mode:
- `:` compares like `=`;
- `and`, `or` and `not` work in any case;
- `field:(a or b)` compares one field to a group of values, with `and` binding tighter than `or`.

Field aliases, case-insensitive comparison, `*` wildcards, full text on the message and value escaping all come from that shared code, so the two languages agree. `earliest`/`latest` are refused here, because the time picker sets the range. `:` always separates a field from its value, so values that contain `:` (IPv6 addresses, URLs, `host:port`) are quoted: `src:"fe80::1"`. The error message says so.

**Pills are exact.** A pill's value comes from a click on real data, so it is compared exactly: case-insensitive for text, with no wildcard expansion. A pill for the value `*` matches `*`, not everything. A number field takes only a plain decimal. Time fields take no pills; the time picker sets the range.

**The server builds the statements.** The browser sends the query, the pills and the time range. The server compiles one condition and runs three statements in parallel: the newest events (at most 500), the total count, and a `date_bin` histogram sized like dashboard buckets, about 60 steps. Field values are a `GROUP BY` over the same condition, cast to text, with the number of events that have the field. Field-value lookups are recorded in the audit log, like searches. Every statement goes through `QueryEngine::check`, so the read-only rule, the time-range limit and the row caps apply. Time fields have no top values; the histogram covers them.

**Not included.** Saved Discover views, field-type-aware operators (CIDR, ranges such as `status:[400 to 499]`), and choosing table columns. Saving a view as a search or a dashboard panel can come later, through the compiled SQL as pipes do.

## 中文

**内容。** 为习惯 Kibana 的用户提供的浏览页面：
- 类 KQL 的查询栏、时间选择器，以及可以取反或停用的筛选标签；
- 计数直方图，以及显示各字段前五个常见值、带 +/− 按钮的字段列表；
- 可展开查看全部字段的事件表。

这是 SQL 和管道（ADR 0010）之后的第三种搜索方式。

**同一个解析器，不同的模式。** KQL 与管道的搜索条件十分接近，因此 `soc-pipes` 用同一个解析器的 KQL 模式来解析它：
- `:` 与 `=` 一样表示比较；
- `and`、`or`、`not` 不区分大小写；
- `field:(a or b)` 将一个字段与一组值比较，其中 `and` 的优先级高于 `or`。

字段别名、不区分大小写的比较、`*` 通配符、对消息的全文搜索以及值的转义都来自这部分共享代码，因此两种语言的行为一致。这里不接受 `earliest`/`latest`，因为时间范围由时间选择器设定。`:` 总是分隔字段和值，因此包含 `:` 的值（IPv6 地址、URL、`host:port`）需要加引号：`src:"fe80::1"`，错误提示中也会说明。

**筛选标签精确匹配。** 标签的值来自对真实数据的点击，因此按精确值比较：文本不区分大小写，不展开通配符。值为 `*` 的标签匹配 `*` 本身，而不是所有内容。数字字段只接受普通的十进制数。时间字段不能用作筛选标签，时间范围由时间选择器设定。

**语句由服务端构造。** 浏览器只发送查询、筛选标签和时间范围。服务端编译出一个条件，并行运行三条语句：最新的事件（最多 500 条）、总数，以及一个 `date_bin` 直方图，其间隔与仪表盘相同，约 60 段。字段取值是对同一条件的 `GROUP BY`，结果转为文本，并给出包含该字段的事件数。字段取值查询与搜索一样记录在审计日志中。每条语句都经过 `QueryEngine::check`，因此只读限制、时间范围上限和行数上限都适用。时间字段没有常见值统计，由直方图展示。

**未包含。** 保存浏览视图、按字段类型的运算符（CIDR、`status:[400 to 499]` 这类区间），以及选择表格列。以后可以像管道一样，通过编译后的 SQL 将视图保存为搜索或仪表盘面板。
