# ADR 0029: Grafana through MCP, as investigator context / 以 MCP 使用 Grafana，作為調查者的背景資料

Status: accepted, 2026-12-05

## English

**Why.** Teams already keep logs and metrics in Loki and Prometheus behind Grafana, and an analyst's first move on an alert is often a Grafana query. Grafana publishes an MCP server (`mcp-grafana`) with those queries as tools. rust-soc's MCP client (ADR 0025) already speaks to any such server, so no code was needed; what was missing is a safe, tested way to configure it.

**Decision.** Ship a recipe, `config/grafana-mcp.example.toml`, with `docs/grafana-mcp.md`, and test that it stays valid (the config parses, `ServerConfig::check` passes, and the `allow_args` patterns accept a look-back of up to 24 hours and refuse longer ones, absolute dates, multi-line queries and trailing text).

- *Read-only in layers, as in ADR 0025.* The Grafana service account is Viewer-only and limited to the datasources in use; the server runs as its own user with the token in a file (`GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE`) that rust-soc cannot read; `--disable-write` removes the write tools and raw-SQL tools, `--disable-api` removes the generic API request tool (it can reach datasource proxies directly), `--disable-rendering` removes image export; the version is pinned.
- *Three investigator tools:* `query_loki_logs`, `query_prometheus` and `search_dashboards`. Each query tool is fixed to one datasource (`fixed_args`), needs a query and a start time within 24 hours (`allow_args`), and has fixed limits (50 lines, 60 s step); 30 calls an hour.
- *Rejected: Grafana as a log source.* `query_loki_logs` returns at most 100 lines a call and has no page token, so an `mcp` source would lose lines on any busy stream without saying so. Logs go to rust-soc from where they are made; Grafana alerts can reach rust-soc through a webhook contact point and an HTTP source.
- *Rejected: `--loki-enforced-matchers` in the recipe.* It is a useful extra for multi-tenant Grafana (it adds label matchers to every Loki query) but it refuses VictoriaLogs datasources and only holds if the bypass tools are also disabled, so it is documented as an option rather than on by default. The read-only account is still the limit.

*Risks.* Tool names and arguments follow the `mcp-grafana` version (older: `list_alert_rules`, newer: `alerting_rules_read`), so a Grafana upgrade can break a call; `soc-server mcp tools grafana` shows what exists. The recipe was written from the project's documentation and source and has not been run against a live Grafana. Query results go to the AI provider (masked for external ones, ADR 0025), and a log line or dashboard title can carry text aimed at the model; results are handled as fenced data and are not citable.

## 繁體中文

**原因。** 團隊多半已把日誌與指標放在 Grafana 背後的 Loki 與 Prometheus，分析師面對告警的第一步常是在 Grafana 查詢。Grafana 發布了 MCP 伺服器（`mcp-grafana`），把這些查詢做成工具。rust-soc 的 MCP 用戶端（ADR 0025）本來就能連接這類伺服器，因此不需要新程式碼；缺的是安全、有測試的設定方式。

**決定。** 提供設定範例 `config/grafana-mcp.example.toml` 與 `docs/grafana-mcp.md`，並以測試確保它持續有效（設定可解析、`ServerConfig::check` 通過、`allow_args` 樣式接受 24 小時內的回溯並拒絕更長的回溯、絕對日期、多行查詢與尾隨文字）。

- *與 ADR 0025 相同的多層唯讀。* Grafana 服務帳號只有 Viewer 權限且只限於使用中的資料來源；伺服器以獨立使用者執行，令牌放在 rust-soc 讀不到的檔案（`GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE`）；`--disable-write` 移除寫入工具與原生 SQL 工具，`--disable-api` 移除通用 API 請求工具（它能直接連到資料來源代理），`--disable-rendering` 移除圖片匯出；版本固定。
- *三個調查者工具：* `query_loki_logs`、`query_prometheus`、`search_dashboards`。每個查詢工具固定一個資料來源（`fixed_args`），必須提供查詢與 24 小時內的起始時間（`allow_args`），並有固定上限（50 行、60 秒步長）；每小時 30 次。
- *未採用：把 Grafana 當日誌來源。* `query_loki_logs` 每次最多回傳 100 行且沒有分頁令牌，`mcp` 來源在任何繁忙的串流上都會漏掉資料行卻不會告知。日誌應從產生處送到 rust-soc；Grafana 告警可透過 webhook 聯絡點與 HTTP 來源送進 rust-soc。
- *未採用：範例中預設加上 `--loki-enforced-matchers`。* 它對多租戶 Grafana 很有用（為每個 Loki 查詢加上標籤比對），但會拒絕 VictoriaLogs 資料來源，且必須同時停用繞過它的工具才有效，因此只在文件中列為選項，不預設開啟。唯讀帳號仍是真正的限制。

*風險。* 工具名稱與參數隨 `mcp-grafana` 版本而變（舊版 `list_alert_rules`，新版 `alerting_rules_read`），Grafana 升級可能使呼叫失敗；`soc-server mcp tools grafana` 會顯示現有工具。範例依該專案的文件與原始碼撰寫，尚未對真實的 Grafana 執行。查詢結果會送到 AI 服務商（外部服務商會遮罩，ADR 0025），日誌行或儀表板標題也可能帶有針對模型的文字；結果以標記內的資料處理，且不能被引用。
