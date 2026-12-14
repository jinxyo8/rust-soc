# ADR 0020: Sigma correlation rules / Sigma 關聯規則

Status: accepted, 2026-12-03

## English

**Why.** Single-event rules cannot say "one source tried many accounts", "twenty different commands in a minute" or "this session got into the admin backend". The admin-access pilot answered its question for 0 of 11 scenarios, and the CyberStrike replay showed the tempo of an AI-driven intrusion only through hand-written SQL.

**What.** `soc-sigma` reads Sigma correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`, with `group-by`, `timespan`, `condition` (`gt`, `gte`, `lt`, `lte`, `eq`), `aliases` and `generate`). Base rules are named by `id`, `name` or file name, and are loaded together with the correlations (`load_all`).

**SQL selects, Rust windows.** A correlation becomes one query: every event any base rule matches, with a bit per base rule (one event can match several), its group-by values read through that base rule's own log-source mapping (so aliases can join WAF, origin and app logs by request ID), and the counted field. `soc_sigma::correlation::evaluate` then groups the rows and slides the timespan in time order. Windowing in Rust avoids window functions and self-joins, which the query checks, the local store and GreptimeDB would all have to support the same way, and one small engine does all four types.

**Scheduling.** A correlation is a managed alert rule with a `correlation` plan. Its query reads events received before `$window_end` whose time reaches back one timespan, plus the longest `delay` of its base rules' log sources (late logs), before `$window_start`. `delay` is set per log source in `mappings.yml`: 5 minutes for agent and syslog sources, one hour for bucket and API sources and when unset. A fixed hour made a one-minute rule over every program start read an hour of them at each run. Only groups whose matching span contains an event received in this window alert, so each completion alerts once and late events still complete a group. The alert's rows are the groups: group values, first and last time, event count, distinct count for `value_count`, and up to 50 event ids, so the AI agent and analysts can go to the raw events.

*Update (2026-12-14, trustworthy pilot).* For `event_count` and `value_count` a match is now a whole burst (every span that meets the condition, joined while they follow within one timespan), and each group's burst is its own alert with one row. A burst that continues in later runs does not alert or notify again (#102); its new events are added to its alert through an evidence line in the alert history, so its evidence stays complete. Before, the first span per group was reported and later spans were dropped, so a long burst lost its later evidence (5 of the 16 steps of the Discovery replay) and two bursts in one run became one alert. Readers that follow new alerts (cases, AI triage) see an alert as first raised; the alert list and detail show its latest evidence.

*更新（2026-12-14，可信試點）。* `event_count` 與 `value_count` 的比對結果現在是整段爆發（所有符合條件的區間，相隔不超過一個 timespan 的合併），每個群組的每段爆發各為一則只有一列的告警。在之後的執行中延續的爆發不會再告警或通知（#102）；它的新事件透過告警歷史中的證據行加入原告警，證據保持完整。之前每組只回報第一個區間、後續區間被丟棄，因此長時間爆發會失去後段證據（Discovery 重播 16 個步驟中的 5 個），同一次執行中的兩段爆發也會被併成一則告警。追蹤新告警的讀取者（案件、AI 分診）看到的是告警最初的樣子；告警清單與詳情顯示最新證據。

**Limits.** The query returns newest events first. *Update (2026-12-14):* the scheduler no longer evaluates a cut input. It reads the query in pages of the row limit (`LIMIT`/`OFFSET` over a total order: time, uid, received time) until every event is in. With more than `[alerts] max_correlation_events` (default 250,000) the run fails like a query error: the window does not move, the rule shows the error and health lists it as failing, and the next run retries the window. Before, one capped query (10 000 rows) was evaluated with a log line, and at about 15 matching events a second across the fleet it missed groups silently. Events without a group-by value cannot join a group; the scheduler logs how many of the window's new events it left out, so each one is reported once (audit records need `node=`, which `soc-agent` adds, see ADR 0019). A burst that goes on past one window alerts again in later windows, within the rule's throttle. Base rules used only by correlations with `generate: false` (Sigma's default) do not alert on their own. Nested correlations (a correlation over correlations) are not supported.

## 繁體中文

**原因。** 單一事件規則無法表達「同一來源試了很多帳號」、「一分鐘內 20 個不同指令」或「這個 session 進入了管理後台」。管理後台試點在 11 個情境中回答了 0 個，CyberStrike 重播中 AI 驅動入侵的節奏也只能靠手寫 SQL 看出。

**內容。** `soc-sigma` 讀取 Sigma 關聯規則（`event_count`、`value_count`、`temporal`、`temporal_ordered`，支援 `group-by`、`timespan`、`condition`（`gt`、`gte`、`lt`、`lte`、`eq`）、`aliases` 和 `generate`）。基礎規則以 `id`、`name` 或檔名指定，並與關聯規則一起載入（`load_all`）。

**SQL 選取、Rust 開窗。** 一條關聯規則變成一個查詢：任一基礎規則命中的所有事件，每條基礎規則一個位元（一個事件可同時命中多條），群組欄位透過該基礎規則自己的日誌來源對應讀取（因此 aliases 可以用請求 ID 串起 WAF、源站與應用日誌），以及要計數的欄位。接著 `soc_sigma::correlation::evaluate` 將資料分組，依時間順序滑動 timespan。在 Rust 裡開窗，可避免視窗函式和自我連接（查詢檢查、本機儲存與 GreptimeDB 都必須以相同方式支援），並用一個小引擎處理四種類型。

**排程。** 關聯規則是帶有 `correlation` 計畫的受管告警規則。其查詢讀取在 `$window_end` 之前收到、時間往前回溯到 `$window_start` 之前一個 timespan，再加上其基礎規則日誌來源中最長的 `delay`（延遲日誌）的事件。`delay` 在 `mappings.yml` 中逐一設定：代理與 syslog 來源為 5 分鐘，儲存桶與 API 來源及未設定時為一小時。固定一小時會讓一條一分鐘的規則每次執行都讀取一小時的所有程式啟動。只有「符合條件的時間段內含有本視窗收到的事件」的群組才會告警，因此每次完成只告警一次，延遲到達的事件仍可促成群組。告警的每一列是一個群組：群組值、首末時間、事件數、`value_count` 的不同值數量，以及最多 50 個事件 ID，方便 AI 代理與分析師回到原始事件。

**限制。** 查詢先取最新的事件。*更新（2026-12-14）：* 排程器不再評估被截斷的輸入，而是以列數上限分頁讀取（以 time、uid、received time 全序做 `LIMIT`/`OFFSET`），直到讀完所有事件。超過 `[alerts] max_correlation_events`（預設 250,000）時，本次執行如同查詢錯誤般失敗：視窗不前進、規則顯示錯誤、健康狀態列為失敗，下一次執行重試同一視窗。以往只評估一次受上限（10 000 列）限制的查詢並記錄一行日誌，全體主機每秒約 15 個相符事件時就會默默漏掉群組。缺少 group-by 值的事件無法加入群組，排程器會記錄該視窗新事件中略去了多少，因此每個事件只回報一次（稽核記錄需要 `node=`，由 `soc-agent` 加上，見 ADR 0019）。持續超過一個視窗的爆發會在之後的視窗再次告警，次數受規則的節流限制。只被 `generate: false`（Sigma 預設）的關聯規則使用的基礎規則不會單獨告警。不支援巢狀關聯（關聯規則再引用關聯規則）。
