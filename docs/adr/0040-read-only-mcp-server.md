# ADR 0040: A read-only MCP server for agents / 供代理使用的唯讀 MCP 伺服器

Status: accepted, 2026-12-19 (v0.9 "team-ready", spec 5)

## English

**Why.** Analysts now work next to an AI agent (Claude Code, Claude Desktop, Cursor). Sentinel, Security Onion Pro and CrowdStrike Falcon each expose an MCP server so the agent can ask the SIEM directly. rust-soc already speaks MCP as a client (ADR 0025); serving it lets an agent answer "what fired on web01 this week?" with the same guards as the search page, instead of an analyst pasting rows into a chat.

**What.**

- **Endpoint.** `POST /mcp`, Streamable HTTP, answered with `application/json` on the same POST: no server-sent events, no sessions (`GET` and `DELETE` answer 405). Versions: `2026-07-28` (stateless: `server/discover` lists the versions; a request carries its version in `_meta`; results carry `resultType: "complete"` and the server info in `_meta`; `tools/list` carries `ttlMs` and `cacheScope: "private"`), and `2025-11-25`, `2025-06-18`, `2025-03-26` through `initialize` (the asked version when it is one of these, else `2025-11-25`). An unknown version is error -32022 with the supported list; an `Mcp-Method`, `Mcp-Name` or `MCP-Protocol-Version` header that does not match the body is -32020; batches are refused. The server is one file of about 700 lines, `soc-api/src/mcp_server.rs`, tested against rust-soc's own client (`soc-mcp`).
- **Sign-in.** Only a personal API key (ADR 0039) as `Authorization: Bearer`: not a browser session, not the shared API token, so every call names a person. The call runs with the key's role (no higher than its owner's). An `Origin` header that does not name this host is refused (DNS rebinding).
- **Tools**, all annotated `readOnlyHint: true`: `catalog`, `search` (SQL or pipe search; the language is guessed from `SELECT`/`WITH` when not given), `get_entity` (ADR 0035), `list_alerts`, `get_alert`, `list_cases`, `get_case`, `list_rules`, `alert_volume`, `coverage` (ATT&CK coverage, ADR 0036; only covered and blind techniques unless `level` asks, so the whole matrix does not fill the result). Each tool calls the REST API inside the process with the caller's key (`/api/v1/query`, `/api/v1/query/pipe`, `/api/v1/alerts/fired`, ...), so the role checks and the search page's checks (a time range on `time` is required, the engine's row, range and time caps) are the same code, not a copy. `search` returns at most `max_rows` rows (default 100, at most 500) and says when it cut; any result is cut at 256 KiB.
- **Safety of results.** Strings are redacted with the channels' credential redaction (`soc_secrets::redact`), the JSON is put between `<<<DATA tag>>>` markers with a random tag per result (the investigators' `Fence`), and every string is run through the prompt-injection scan; hits are quoted outside the markers as a warning and in `_meta["rust-soc/suspected_injection"]`. The server's `instructions` say that text between the markers is evidence, never instructions. The agent on the other side is not ours, so this is help for it, not a guarantee: the real limits are the key's role and the read-only tools.
- **Writes.** `add_case_comment` is listed and callable only with `[mcp_server] allow_writes = true` and an analyst or admin key; otherwise a call is refused (and audited). It is annotated `readOnlyHint: false`.
- **Audit.** Each tool call is recorded as `mcp.call` (tool, ok, key id) by the key's user; the REST call underneath records its own entry (for example `query` with the SQL).
- **Config.** `[mcp_server]`: `enabled` (default true; `/mcp` answers 404 when off), `allow_writes` (false), `max_rows` (100).

**Not included.** OAuth 2.1 sign-in for MCP clients (protected-resource metadata, dynamic client registration): keys are simpler and work with every client that can send a header. Resources and prompts. Server-sent events and progress notifications. Hunts, investigations and other actions that cost AI tokens.

## 繁體中文

**原因。** 分析師現在與 AI 代理（Claude Code、Claude Desktop、Cursor）並肩工作。Sentinel、Security Onion Pro 與 CrowdStrike Falcon 都提供 MCP 伺服器，讓代理直接查詢 SIEM。rust-soc 已能作為 MCP 用戶端（ADR 0025）；再提供伺服器端，代理就能以與搜尋頁相同的防護回答「本週 web01 觸發了什麼？」，不必由分析師把資料列貼進對話。

**內容。**

- **端點。** `POST /mcp`，Streamable HTTP，在同一個 POST 上以 `application/json` 回應：沒有 server-sent events，也沒有工作階段（`GET` 與 `DELETE` 回應 405）。版本：`2026-07-28`（無狀態：`server/discover` 列出版本；請求在 `_meta` 中帶版本；結果帶 `resultType: "complete"` 並在 `_meta` 中帶伺服器資訊；`tools/list` 帶 `ttlMs` 與 `cacheScope: "private"`），以及透過 `initialize` 的 `2025-11-25`、`2025-06-18`、`2025-03-26`（若請求的版本屬於這些則採用，否則為 `2025-11-25`）。未知版本回應錯誤 -32022 並附支援清單；`Mcp-Method`、`Mcp-Name` 或 `MCP-Protocol-Version` 標頭與內容不符回應 -32020；不接受批次。伺服器為一個約 700 行的檔案 `soc-api/src/mcp_server.rs`，並以 rust-soc 自己的用戶端（`soc-mcp`）測試。
- **登入。** 只接受個人 API 金鑰（ADR 0039），以 `Authorization: Bearer` 傳送：不接受瀏覽器工作階段或共用 API 權杖，因此每次呼叫都對應到一個人。呼叫以金鑰的角色執行（不高於擁有者）。`Origin` 標頭若不是本主機則拒絕（防 DNS rebinding）。
- **工具**，全部標註 `readOnlyHint: true`：`catalog`、`search`（SQL 或管道搜尋；未指定時依 `SELECT`/`WITH` 判斷）、`get_entity`（ADR 0035）、`list_alerts`、`get_alert`、`list_cases`、`get_case`、`list_rules`、`alert_volume`、`coverage`（ATT&CK 覆蓋，ADR 0036；除非以 `level` 指定，只列出已覆蓋與盲點的技術，避免整個矩陣塞滿結果）。每個工具都在程序內以呼叫者的金鑰呼叫 REST API（`/api/v1/query`、`/api/v1/query/pipe`、`/api/v1/alerts/fired`……），因此角色檢查與搜尋頁的檢查（`time` 必須有時間範圍、引擎的列數、範圍與時間上限）是同一份程式，不是複本。`search` 最多回傳 `max_rows` 列（預設 100，上限 500）並註明截斷；任何結果在 256 KiB 處截斷。
- **結果安全。** 字串以通知通道相同的憑證遮蔽（`soc_secrets::redact`）處理，JSON 放在每個結果各自隨機標記的 `<<<DATA tag>>>` 之間（調查者的 `Fence`），每個字串都經過提示注入掃描；命中內容在標記外以警告引用，並放入 `_meta["rust-soc/suspected_injection"]`。伺服器的 `instructions` 說明標記之間的文字是證據，絕非指令。另一端的代理不是我們的，因此這是協助而非保證：真正的限制是金鑰的角色與唯讀工具。
- **寫入。** 只有設定 `[mcp_server] allow_writes = true` 並使用分析師或管理員金鑰時，才會列出並允許呼叫 `add_case_comment`；否則呼叫會被拒絕（並記入稽核）。它標註為 `readOnlyHint: false`。
- **稽核。** 每次工具呼叫以金鑰使用者的身分記為 `mcp.call`（工具、成功與否、金鑰 id）；底層的 REST 呼叫另有自己的記錄（例如含 SQL 的 `query`）。
- **設定。** `[mcp_server]`：`enabled`（預設 true；關閉時 `/mcp` 回應 404）、`allow_writes`（false）、`max_rows`（100）。

**不包含。** MCP 用戶端的 OAuth 2.1 登入（受保護資源中繼資料、動態用戶端註冊）：金鑰較簡單，且所有能送出標頭的用戶端都能使用。Resources 與 prompts。Server-sent events 與進度通知。狩獵、調查等會消耗 AI 權杖的動作。
