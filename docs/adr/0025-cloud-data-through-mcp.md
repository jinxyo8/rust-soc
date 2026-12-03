# ADR 0025: Cloud data through MCP servers / 透過 MCP 伺服器取得雲端資料

Status: accepted, 2026-12-03

## English

**Why.** Cloud providers now publish Model Context Protocol (MCP) servers for their logs and APIs: Google runs a remote Cloud Logging server (`https://logging.googleapis.com/mcp`, tool `list_log_entries`), and AWS Labs publishes a CloudTrail server (`awslabs.cloudtrail-mcp-server`, tools such as `lookup_events` and `lake_query`). One small client lets rust-soc read any of them, both as a log source and as live context for the AI investigators, without a separate SDK per cloud. The roadmap asked for read-only cloud accounts reached this way.

**The client (`soc-mcp`).** It does `tools/list` and `tools/call` and nothing else. It offers the server no capabilities: no sampling (a server cannot make rust-soc's AI provider work for it), no elicitation, no roots; a server request is refused (only `ping` is answered), and a `2026-07-28` result that asks for input is an error. Transports: stdio (a program rust-soc starts) and Streamable HTTP. Versions: `2026-07-28`, which is stateless (each request carries `_meta` with its version, and HTTP requests carry `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`), and `2025-11-25`, `2025-06-18` and `2025-03-26` through `initialize` (on HTTP with `Mcp-Session-Id`, renewed once when the server forgets it). Over stdio it offers `initialize` first, which newer servers answer with an error; over HTTP it sends a stateless request first and falls back on a 4xx, as the specification advises. Messages are capped (`max_response_kb`, 4 MiB by default), requests time out (`timeout_secs`, 60), and a connection that broke or timed out is dropped and made again on the next call.

*Rejected:* the official Rust SDK. It is large, it changes with each protocol version, and the limits that matter here (message size, which server requests are answered, what runs on a timeout) are easier to keep in about 1,500 lines we own.

**Read-only, in layers.** MCP tool annotations are hints written by the server, so they are not the limit:

1. The cloud account is the real limit, and it is the operator's to set: a read-only role (AWS `SecurityAudit` or a policy with only `cloudtrail:LookupEvents` and the Lake read actions; on Google Cloud a service account with `roles/logging.viewer`, `roles/logging.privateLogViewer` for Data Access logs, and `roles/mcp.toolUser`). Google's guide names `roles/logging.admin` for the Logging MCP tools; try the viewer roles first and grant more only if a call is refused.
2. Only tools named in `tools` are called, by exact name; there are no wildcards.
3. A listed tool whose annotations say it changes things (`readOnlyHint: false` or `destructiveHint: true`) is refused, and one that does not say `readOnlyHint: true` is refused unless the server is marked `trust_unannotated` (for servers that do not annotate, behind a read-only account).
4. Investigators get only `agent_tools`. Their arguments must be ones the tool's schema declares, string arguments must match `allow_args` patterns in full, `fixed_args` are set over whatever the model sent (for example the only project it may read), the arguments are at most 8 KiB, and each server allows `agent_calls_per_hour` (60) investigator calls.

A local server program gets `PATH`, `HOME`, `env` and `env_secrets` only, never rust-soc's environment, which holds the master key and API keys. An HTTP server's token comes from a secret (`token_secret`) or from a program (`token_command`, such as `gcloud auth print-access-token`, run without a shell every `token_refresh_minutes` and after a 401). Redirects are not followed, so a token cannot be sent elsewhere, and plain `http://` is allowed only to this machine.

**As a source (`type = "mcp"`).** The source calls one tool per time window. `arguments` holds `{from}` and `{to}` (RFC 3339) or `{from_epoch}` and `{to_epoch}`; `records`, `record`, `id` and `next_token` are JSON pointers into the result, which is `structuredContent` or the text parsed as JSON. A poll covers from the cursor minus `overlap_minutes` (15) to now minus `lag_minutes` (5), in windows of `window_minutes` (60), following page tokens; records go through a parser (`gcp_audit`, `cloudtrail`, ...) and the WAL, and only then are their ids kept as seen and the cursor moved, so a crash re-reads and never loses, and the overlap is not stored twice. A window with more than `max_pages` (50) pages is halved and read again.

**As investigator tools.** An investigator may reply `{"action": "tool", "tool": "<server>.<tool>", "arguments": {...}}`. A call counts as one of its queries. The tool descriptions and results are written by the server and, for results, partly by whoever can name a cloud resource, so they are treated like log rows: shown inside the data markers, masked like query results when the provider is external, scanned for text written to instruct an AI (which blocks a dismissal), and never citable: `[evt:<uid>]` citations name stored events only, so a dismissal or an escalation still rests on the log store. A tool whose description holds such text is not offered at all. Masked identifiers in the model's arguments are put back before the call. The AI audit log records each call.

*Risks.* A cloud resource name or tag can carry text aimed at the model; it reaches the model only as fenced data, and the worst outcome is a blocked dismissal or a wasted query. A server that lies about its annotations is caught only by layer 1, the read-only account. A remote server sees the arguments the investigators send, which may include addresses and user names from the logs; use the provider's own server, not a third-party relay. MCP is new and changes quickly; `soc-server mcp tools <server>` prints what a server offers so a config can be checked after an upgrade.

## 繁體中文

**原因。** 雲端服務商現在為其日誌與 API 發布 Model Context Protocol（MCP）伺服器：Google 提供遠端 Cloud Logging 伺服器（`https://logging.googleapis.com/mcp`，工具 `list_log_entries`），AWS Labs 發布 CloudTrail 伺服器（`awslabs.cloudtrail-mcp-server`，工具如 `lookup_events`、`lake_query`）。一個精簡的用戶端就能讓 rust-soc 讀取所有這些伺服器，既作為日誌來源，也作為 AI 調查者的即時背景資料，不必為每個雲端各寫一套 SDK。路線圖要求以這種方式連接唯讀的雲端帳號。

**用戶端（`soc-mcp`）。** 只做 `tools/list` 與 `tools/call`，別無其他。它不向伺服器提供任何能力：沒有 sampling（伺服器無法驅使 rust-soc 的 AI 服務為它工作）、沒有 elicitation、沒有 roots；伺服器發來的請求一律拒絕（只回應 `ping`），`2026-07-28` 版本中要求輸入的結果視為錯誤。傳輸方式：stdio（由 rust-soc 啟動的程式）與 Streamable HTTP。協定版本：無狀態的 `2026-07-28`（每個請求以 `_meta` 帶上版本，HTTP 請求另帶 `MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name` 標頭），以及透過 `initialize` 協商的 `2025-11-25`、`2025-06-18`、`2025-03-26`（HTTP 使用 `Mcp-Session-Id`，伺服器遺失工作階段時重新建立一次）。stdio 先送 `initialize`，新版伺服器會回應錯誤；HTTP 先送無狀態請求，遇到 4xx 再退回舊版，依規格建議。訊息大小有上限（`max_response_kb`，預設 4 MiB），請求有逾時（`timeout_secs`，60 秒），連線中斷或逾時後即捨棄，下次呼叫時重新連線。

*未採用：* 官方 Rust SDK。它體積大、隨每個協定版本變動，而這裡重要的限制（訊息大小、回應哪些伺服器請求、逾時時的處理）在我們自己維護的約 1,500 行程式中較容易掌握。

**多層唯讀。** MCP 工具註記是伺服器自己寫的提示，因此不是真正的限制：

1. 雲端帳號才是真正的限制，由維運人員設定：唯讀角色（AWS 的 `SecurityAudit`，或只含 `cloudtrail:LookupEvents` 與 Lake 讀取動作的政策；Google Cloud 上使用具備 `roles/logging.viewer`、讀取資料存取日誌所需的 `roles/logging.privateLogViewer` 與 `roles/mcp.toolUser` 的服務帳號）。Google 的說明文件為 Logging MCP 工具列出 `roles/logging.admin`；請先嘗試檢視者角色，只有在呼叫被拒時才授予更多權限。
2. 只呼叫 `tools` 中以完整名稱列出的工具，不支援萬用字元。
3. 已列出的工具若其註記表示會變更資料（`readOnlyHint: false` 或 `destructiveHint: true`）會被拒絕；未標明 `readOnlyHint: true` 的工具也會被拒絕，除非該伺服器設定了 `trust_unannotated`（用於不提供註記、且背後是唯讀帳號的伺服器）。
4. 調查者只能使用 `agent_tools`。其參數必須是工具結構描述中宣告的參數，字串參數必須完整符合 `allow_args` 的樣式，`fixed_args` 會覆蓋模型送出的值（例如唯一可讀取的專案），參數最多 8 KiB，每個伺服器每小時最多 `agent_calls_per_hour`（60）次調查者呼叫。

本機伺服器程式只取得 `PATH`、`HOME`、`env` 與 `env_secrets`，絕不繼承 rust-soc 的環境變數（其中有主金鑰與 API 金鑰）。HTTP 伺服器的權杖來自密鑰（`token_secret`）或程式（`token_command`，例如 `gcloud auth print-access-token`，不經 shell 執行，每 `token_refresh_minutes` 分鐘及收到 401 後重新執行）。不跟隨重新導向，因此權杖不會被送到其他位址；明文 `http://` 只允許連到本機。

**作為來源（`type = "mcp"`）。** 來源依時間視窗呼叫一個工具。`arguments` 中可使用 `{from}`、`{to}`（RFC 3339）或 `{from_epoch}`、`{to_epoch}`；`records`、`record`、`id`、`next_token` 是指向結果的 JSON pointer，結果取 `structuredContent`，或把文字解析為 JSON。每次輪詢涵蓋從游標減去 `overlap_minutes`（15）到現在減去 `lag_minutes`（5），以 `window_minutes`（60）為視窗並跟隨分頁權杖；記錄經解析器（`gcp_audit`、`cloudtrail` 等）寫入 WAL 後，才把其 ID 記為已讀並移動游標，因此當機只會重讀、不會遺失，重疊區間也不會重複儲存。超過 `max_pages`（50）頁的視窗會對半切分後重讀。

**作為調查者工具。** 調查者可回覆 `{"action": "tool", "tool": "<伺服器>.<工具>", "arguments": {...}}`，每次呼叫算作一次查詢。工具說明與結果由伺服器撰寫，結果中的部分內容更可能來自任何能為雲端資源命名的人，因此與日誌資料列同等看待：放在資料標記之內顯示、在外部 AI 服務時與查詢結果一樣遮罩、掃描是否有試圖向 AI 下指令的文字（若有則不採納「正常」結論），而且不能被引用：`[evt:<uid>]` 只能引用已儲存的事件，因此「正常」或升級的判斷仍以日誌儲存為依據。說明中含有這類文字的工具完全不提供。模型參數中被遮罩的識別碼會在呼叫前還原。AI 稽核日誌會記錄每次呼叫。

*風險。* 雲端資源名稱或標籤可能帶有針對模型的文字；它只會以資料標記內的資料形式到達模型，最壞的結果是「正常」結論不被採納或浪費一次查詢。對註記說謊的伺服器只有第 1 層（唯讀帳號）能擋住。遠端伺服器會看到調查者送出的參數，其中可能包含日誌中的位址與使用者名稱；請使用服務商自己的伺服器，不要經由第三方轉送。MCP 很新且變化快；`soc-server mcp tools <伺服器>` 會印出伺服器提供的工具，升級後可用來檢查設定。
