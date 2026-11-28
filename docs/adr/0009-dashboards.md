# ADR 0009: Dashboards of checked SQL panels / 由经检查的 SQL 面板组成的仪表盘

Status: accepted, 2026-11-27

## English

**What.** A dashboard is a name, an optional description and up to 24 panels. A panel is a title, a SQL query, a display hint (`auto`, `table`, `stat`) and a width of 1 to 3 columns. Dashboards live in `dashboards.json` in the data directory; built-in ones ship as content (`content/dashboards/`) and are read-only.

**Panels are ordinary queries.** Panel SQL goes through the same checker as the search page: read-only, allowed functions, a time range on `time`, row and time limits. There is no second query language and no dashboard-only code path in storage, so a panel behaves the same on the local store and on GreptimeDB.

**Time variables are filled in on the server.** Panels use `$from`, `$to` and `$bucket`. The browser sends only the dashboard id, the panel number and the time range (`POST /dashboards/{id}/panels/{n}/run`); the server fills in the values and runs the stored SQL. Browsers never build SQL from a template, and the run endpoint can only run panels that were checked when they were saved. `$bucket` is picked from the range so a time series has about 60 points (one minute to one day).

**Charts follow the data.** The `auto` hint reuses the search page's rules: a time column and numbers give a line chart (one line per category when there is one text column), a text column and a number give a bar chart, anything else a table. No chart configuration is stored, so panels stay readable as queries change.

**Adding panels.** Panels are added from the search page, where the query was written and run, rather than in a separate editor. A dashboard is edited as a whole (`PUT`); the UI supports removing panels and deleting dashboards.

**Later.** Panel editing in place and reordering, sharing dashboards as files, dashboard variables beyond time (for example a source type picker), and panels backed by alerts and cases data.

## 中文

**内容。** 仪表盘由名称、可选描述和最多 24 个面板组成。面板包含标题、SQL 查询、显示方式（`auto`、`table`、`stat`）以及 1 到 3 列的宽度。仪表盘保存在数据目录下的 `dashboards.json` 中；内置仪表盘作为内容提供（`content/dashboards/`），只读。

**面板就是普通查询。** 面板 SQL 与搜索页面经过同一个检查器：只读、仅限允许的函数、必须有 `time` 时间范围、有行数和时间限制。没有第二种查询语言，存储层也没有仪表盘专用的代码路径，因此面板在本地存储和 GreptimeDB 上表现一致。

**时间变量由服务端填入。** 面板使用 `$from`、`$to` 和 `$bucket`。浏览器只发送仪表盘 id、面板序号和时间范围（`POST /dashboards/{id}/panels/{n}/run`）；服务端填入取值并运行已保存的 SQL。浏览器从不基于模板拼接 SQL，运行接口也只能运行保存时已检查过的面板。`$bucket` 根据时间范围选取，使时间序列约有 60 个点（1 分钟到 1 天）。

**图表跟随数据。** `auto` 沿用搜索页面的规则：时间列加数值列显示折线图（有一个文本列时每个类别一条线），文本列加数值列显示柱状图，其他情况显示表格。不保存图表配置，因此查询变化后面板依然可读。

**添加面板。** 面板从搜索页面添加——查询就是在那里编写和运行的——而不是在单独的编辑器中添加。仪表盘整体编辑（`PUT`）；界面支持移除面板和删除仪表盘。

**后续。** 原地编辑和重新排列面板、以文件形式共享仪表盘、时间以外的仪表盘变量（如日志类型选择器）、基于告警和案件数据的面板。
