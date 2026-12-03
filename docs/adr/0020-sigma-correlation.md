# ADR 0020: Sigma correlation rules / Sigma 關聯規則

Status: accepted, 2026-12-03

## English

**Why.** Single-event rules cannot say "one source tried many accounts", "twenty different commands in a minute" or "this session got into the admin backend". The admin-access pilot answered its question for 0 of 11 scenarios, and the CyberStrike replay showed the tempo of an AI-driven intrusion only through hand-written SQL.

**What.** `soc-sigma` reads Sigma correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`, with `group-by`, `timespan`, `condition` (`gt`, `gte`, `lt`, `lte`, `eq`), `aliases` and `generate`). Base rules are named by `id`, `name` or file name, and are loaded together with the correlations (`load_all`).

**SQL selects, Rust windows.** A correlation becomes one query: every event any base rule matches, with a bit per base rule (one event can match several), its group-by values read through that base rule's own log-source mapping (so aliases can join WAF, origin and app logs by request ID), and the counted field. `soc_sigma::correlation::evaluate` then groups the rows and slides the timespan in time order. Windowing in Rust avoids window functions and self-joins, which the query checks, the local store and GreptimeDB would all have to support the same way, and one small engine does all four types.

**Scheduling.** A correlation is a managed alert rule with a `correlation` plan. Its query reads events received before `$window_end` whose time reaches back one timespan, plus the longest `delay` of its base rules' log sources (late logs), before `$window_start`. `delay` is set per log source in `mappings.yml`: 5 minutes for agent and syslog sources, one hour for bucket and API sources and when unset. A fixed hour made a one-minute rule over every program start read an hour of them at each run. Only groups whose matching span contains an event received in this window alert, so each completion alerts once and late events still complete a group. The alert's rows are the groups: group values, first and last time, event count, distinct count for `value_count`, and up to 50 event ids, so the AI agent and analysts can go to the raw events.

**Limits.** The query is capped by the row limit (10 000), newest events first: a cut leaves out the oldest context, never the new events that complete a group (oldest first, a cut dropped exactly those, and they were never reported). A cut is logged and may still miss groups that need the left-out events. Events without a group-by value cannot join a group; the scheduler logs how many of the window's new events it left out, so each one is reported once (audit records need `node=`, which `soc-agent` adds, see ADR 0019). A burst that goes on past one window alerts again in later windows, within the rule's throttle. Base rules used only by correlations with `generate: false` (Sigma's default) do not alert on their own. Nested correlations (a correlation over correlations) are not supported.

## 繁體中文

**原因。** 單一事件規則無法表達「同一來源試了很多帳號」、「一分鐘內 20 個不同指令」或「這個 session 進入了管理後台」。管理後台試點在 11 個情境中回答了 0 個，CyberStrike 重播中 AI 驅動入侵的節奏也只能靠手寫 SQL 看出。

**內容。** `soc-sigma` 讀取 Sigma 關聯規則（`event_count`、`value_count`、`temporal`、`temporal_ordered`，支援 `group-by`、`timespan`、`condition`（`gt`、`gte`、`lt`、`lte`、`eq`）、`aliases` 和 `generate`）。基礎規則以 `id`、`name` 或檔名指定，並與關聯規則一起載入（`load_all`）。

**SQL 選取、Rust 開窗。** 一條關聯規則變成一個查詢：任一基礎規則命中的所有事件，每條基礎規則一個位元（一個事件可同時命中多條），群組欄位透過該基礎規則自己的日誌來源對應讀取（因此 aliases 可以用請求 ID 串起 WAF、源站與應用日誌），以及要計數的欄位。接著 `soc_sigma::correlation::evaluate` 將資料分組，依時間順序滑動 timespan。在 Rust 裡開窗，可避免視窗函式和自我連接（查詢檢查、本機儲存與 GreptimeDB 都必須以相同方式支援），並用一個小引擎處理四種類型。

**排程。** 關聯規則是帶有 `correlation` 計畫的受管告警規則。其查詢讀取在 `$window_end` 之前收到、時間往前回溯到 `$window_start` 之前一個 timespan，再加上其基礎規則日誌來源中最長的 `delay`（延遲日誌）的事件。`delay` 在 `mappings.yml` 中逐一設定：代理與 syslog 來源為 5 分鐘，儲存桶與 API 來源及未設定時為一小時。固定一小時會讓一條一分鐘的規則每次執行都讀取一小時的所有程式啟動。只有「符合條件的時間段內含有本視窗收到的事件」的群組才會告警，因此每次完成只告警一次，延遲到達的事件仍可促成群組。告警的每一列是一個群組：群組值、首末時間、事件數、`value_count` 的不同值數量，以及最多 50 個事件 ID，方便 AI 代理與分析師回到原始事件。

**限制。** 查詢受列數上限（10 000）限制，且先取最新的事件：截斷時略去的是最舊的背景事件，絕不是促成群組的新事件（若先取最舊的，被截掉的正是這些新事件，而且永遠不會被回報）。截斷會被記錄，仍可能漏掉需要被略去事件的群組。缺少 group-by 值的事件無法加入群組，排程器會記錄該視窗新事件中略去了多少，因此每個事件只回報一次（稽核記錄需要 `node=`，由 `soc-agent` 加上，見 ADR 0019）。持續超過一個視窗的爆發會在之後的視窗再次告警，次數受規則的節流限制。只被 `generate: false`（Sigma 預設）的關聯規則使用的基礎規則不會單獨告警。不支援巢狀關聯（關聯規則再引用關聯規則）。
