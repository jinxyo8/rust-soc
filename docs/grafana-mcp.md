# Grafana through MCP / 透過 MCP 使用 Grafana

## English

rust-soc's MCP client (ADR 0025) can talk to Grafana's own MCP server, [`mcp-grafana`](https://github.com/grafana/mcp-grafana). AI investigators then ask Loki and Prometheus the questions an analyst would ask in Explore, with the read limits below. The recipe is `config/grafana-mcp.example.toml`; this page explains it. Decision record: ADR 0029.

### Setup

1. **Grafana:** create a service account with the **Viewer** role and add a token. This account is the real limit on what the AI can read; the server's flags and the tools' read-only annotations are hints a bug or a different version can change. Give it access only to the Loki and Prometheus datasources you want investigators to use.
2. **Host:** create a user for the server (`sudo useradd -r -s /usr/sbin/nologin soc-mcp`) and put the token in a file only that user can read:
   ```sh
   sudo install -d -m 0700 -o soc-mcp /etc/soc-mcp
   sudo install -m 0600 -o soc-mcp /dev/stdin /etc/soc-mcp/grafana.token <<< "$TOKEN"
   ```
   rust-soc starts the server through `sudo -n -u soc-mcp` (allow that one command in sudoers), so the token is never in rust-soc's environment, in the config, or in the process arguments. Install [`uv`](https://docs.astral.sh/uv/) for that user, or replace `uvx mcp-grafana@...` with the `mcp-grafana` binary.
3. **Config:** merge `config/grafana-mcp.example.toml` into `soc.toml`. Set `GRAFANA_URL`, the two datasource UIDs (Grafana: Connections → Data sources, the UID is in the page address), and pin the version you tested.
4. **Check:** `soc-server mcp tools grafana` prints the tools the server offers and whether rust-soc would call each. Tool names differ between versions (for example `list_alert_rules` became `alerting_rules_read`); edit `tools` to match.
5. **Try:** `soc-server mcp call grafana query_loki_logs '{"datasourceUid":"...","logql":"{app=\"web\"}","limit":5}'`.

### What the investigators can do

- `query_loki_logs` and `query_prometheus`, each fixed to one datasource, 50 log lines per call, a Prometheus step of 60 s, and a start time within the last 24 hours (`now-30m`, `now-6h`); the query and start time are required on every call.
- `search_dashboards`, to find what a team already graphs.
- At most 30 calls per hour. Results are shown to the model as data inside the usual markers, masked for an external AI provider, and never citable; an investigation that used a tool result goes to an analyst instead of closing or escalating an alert alone (ADR 0025).

The other tools in `tools` (datasource and label listings) are for `soc-server mcp call` and for you to explore; add one to `agent_tools` only with a `fixed_args` entry and, where it takes free text, an `allow_args` pattern.

### Why Grafana is not a log source

The Loki tool returns at most 100 lines per call (the server's `--max-loki-log-limit`) and has no page token. An `mcp` source reads a window and follows page tokens; with a cap and no token it would lose lines on a busy stream and nobody would see it. Send logs to rust-soc from where they are produced (Vector, Promtail or Alloy to the HTTP source, `soc-agent`) and use Grafana for questions.

### Grafana alerts in rust-soc

Grafana alerting can post to a webhook. Add a **Webhook** contact point that posts to a rust-soc HTTP source (`POST /api/v1/ingest/<source>` with its token; see the README's sources list) and a parser such as `json`. Grafana's alert JSON then becomes events that rules, cases and AI triage can use. This is a log path, not MCP.

### Limits

- The AI sees query results from your own Grafana; use an AI provider you trust with that data, or a local one (field masking applies to external providers).
- `mcp-grafana` is a young project and changes quickly; pin its version and re-run `soc-server mcp tools grafana` after an upgrade.
- Not tested here against a live Grafana: the recipe is checked for valid config and for what its patterns accept and refuse, and the tool names and arguments come from the project's documentation and source (2026-12-05).

## 繁體中文

rust-soc 的 MCP 用戶端（ADR 0025）可以連接 Grafana 官方的 MCP 伺服器 [`mcp-grafana`](https://github.com/grafana/mcp-grafana)。AI 調查者便能在下列讀取限制內，向 Loki 與 Prometheus 提出分析師在 Explore 會問的問題。設定範例是 `config/grafana-mcp.example.toml`，本頁加以說明。決策紀錄：ADR 0029。

### 設定

1. **Grafana：** 建立 **Viewer** 角色的服務帳號並新增一個令牌。這個帳號才是 AI 能讀取範圍的真正限制；伺服器旗標與工具的唯讀註記只是提示，程式錯誤或版本不同都可能改變。只授予你希望調查者使用的 Loki 與 Prometheus 資料來源的存取權。
2. **主機：** 為伺服器建立專用使用者（`sudo useradd -r -s /usr/sbin/nologin soc-mcp`），把令牌放在只有該使用者能讀的檔案（指令見上方英文區）。rust-soc 透過 `sudo -n -u soc-mcp` 啟動伺服器（請在 sudoers 只允許這一個指令），因此令牌不會出現在 rust-soc 的環境變數、設定檔或程序參數中。請為該使用者安裝 [`uv`](https://docs.astral.sh/uv/)，或把 `uvx mcp-grafana@...` 換成 `mcp-grafana` 執行檔。
3. **設定：** 把 `config/grafana-mcp.example.toml` 併入 `soc.toml`。填入 `GRAFANA_URL`、兩個資料來源的 UID（Grafana：Connections → Data sources，UID 在頁面網址中），並固定你測試過的版本。
4. **檢查：** `soc-server mcp tools grafana` 會印出伺服器提供的工具，以及 rust-soc 是否會呼叫每個工具。不同版本的工具名稱不同（例如 `list_alert_rules` 變成 `alerting_rules_read`），請依此修改 `tools`。
5. **試用：** `soc-server mcp call grafana query_loki_logs '{"datasourceUid":"...","logql":"{app=\"web\"}","limit":5}'`。

### 調查者能做什麼

- `query_loki_logs` 與 `query_prometheus`：各自固定一個資料來源，每次最多 50 行日誌，Prometheus 步長 60 秒，起始時間必須在過去 24 小時內（`now-30m`、`now-6h`）；每次呼叫都必須提供查詢與起始時間。
- `search_dashboards`：找出團隊已經在畫的圖表。
- 每小時最多 30 次呼叫。結果以資料形式放在一般的標記內顯示給模型、對外部 AI 服務遮罩、且不能被引用；用過工具結果的調查會交給分析師，不會自行關閉或升級告警（ADR 0025）。

`tools` 中的其他工具（資料來源與標籤列表）供 `soc-server mcp call` 與你自己探索；要加入 `agent_tools`，請同時加上 `fixed_args`，若接受自由文字則再加上 `allow_args` 樣式。

### 為什麼 Grafana 不作為日誌來源

Loki 工具每次呼叫最多回傳 100 行（伺服器的 `--max-loki-log-limit`），且沒有分頁令牌。`mcp` 來源讀取一個時間視窗並跟隨分頁令牌；有上限卻沒有令牌，在繁忙的串流上會漏掉資料行，而且沒有人會發現。請從日誌產生的地方把日誌送到 rust-soc（Vector、Promtail 或 Alloy 送到 HTTP 來源，或 `soc-agent`），Grafana 則用來提問。

### 把 Grafana 告警送進 rust-soc

Grafana 告警可以發送 webhook。新增一個 **Webhook** 聯絡點，指向 rust-soc 的 HTTP 來源（帶該來源令牌的 `POST /api/v1/ingest/<來源>`，見 README 的來源清單），並使用 `json` 之類的解析器。Grafana 的告警 JSON 會變成事件，可供規則、案件與 AI 分流使用。這是日誌路徑，不是 MCP。

### 限制

- AI 會看到你自己 Grafana 的查詢結果；請使用你信任的 AI 服務商，或本機模型（外部服務商會套用欄位遮罩）。
- `mcp-grafana` 是新專案，變化很快；請固定版本，升級後重新執行 `soc-server mcp tools grafana`。
- 這裡沒有對真實的 Grafana 測試：範例設定經過有效性檢查，樣式接受與拒絕的內容也有測試；工具名稱與參數來自該專案的文件與原始碼（2026-12-05）。
