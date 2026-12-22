# ADR 0003: Scheduled-query alerts / 定时查询告警

Status: accepted, 2026-11-27

## English

**What.** Alert rules are checked SQL that runs on a schedule (`soc-detect`). When a rule returns more rows than its threshold, an `Alert` goes to its channels (`soc-notify`: webhook, email) and into the alert history. Rules are managed through `/api/v1/alerts`; channels are defined in the server config.

**Windows.** A rule may use `$window_start` and `$window_end`, filled in on each run. Filtering `received_time` on them checks each newly arrived event exactly once: the next window starts where the last one ended, a failed run retries its window, a restart resumes from saved state, and `$window_end` lags now by `settle_secs` so events accepted by the WAL have reached storage. Rules still need a bound on `time`, like every query. After a long outage a rule resumes from `max_catch_up_hours` ago and logs a warning.

**Delivery.** Channels are tried at the same time; transient failures (network, 5xx, 408, 429, SMTP 4xx) are retried with backoff, permanent ones are not. A fire is recorded before delivery, so a crash mid-delivery does not fire twice (at most once per channel). Webhooks are signed with HMAC-SHA256 over `"{timestamp}.{body}"` when `secret_env` is set. Secrets and URLs that may hold tokens come from environment variables and never appear in errors.

**Contract.** The `Alert` payload is versioned (`version: 1`): add fields freely, rename or remove only with a new version.

**Later.** Sigma and correlation detectors implement the same detection module; Slack, Teams and Jira channels implement `Notifier`.

**Update (2026-12-22): sending on its own.** While the scheduler runs, it hands a run's alerts to a sending task and goes on with the next rule. Before, a rule waited for its channels, three tries with a pause included, so one webhook that did not answer delayed every rule after it by about half a minute per run that fired. Up to 32 runs' alerts go out at a time and 1,000 wait; past that the rules wait. At a stop, sending gets ten seconds; the rest is still "delivering" and goes out at the next start, so delivery stays at least once.

## 中文

**内容。** 告警规则是按计划运行的、经过检查的 SQL（`soc-detect`）。当规则返回的行数超过阈值时，生成一条 `Alert`，发送到规则指定的通道（`soc-notify`：Webhook、邮件），并写入告警历史。规则通过 `/api/v1/alerts` 管理；通道在服务端配置文件中定义。

**时间窗口。** 规则可以使用 `$window_start` 和 `$window_end`，每次运行时自动填入。用它们过滤 `received_time`，每个新到达的事件只检查一次：下一个窗口从上一个窗口结束处开始，运行失败会重试同一窗口，重启后从保存的状态继续，`$window_end` 比当前时间晚 `settle_secs`，确保 WAL 已接收的事件已写入存储。与所有查询一样，规则仍须限定 `time` 范围。长时间停机后，规则从 `max_catch_up_hours` 之前继续，并记录警告。

**投递。** 各通道同时发送；临时故障（网络、5xx、408、429、SMTP 4xx）按退避策略重试，永久性错误不重试。触发记录先于投递写入，因此投递过程中崩溃不会重复触发（每个通道最多一次）。设置 `secret_env` 后，Webhook 用 HMAC-SHA256 对 `"{timestamp}.{body}"` 签名。密钥和可能包含令牌的 URL 只从环境变量读取，且不会出现在错误信息中。

**契约。** `Alert` 负载带版本号（`version: 1`）：可以自由新增字段，改名或删除需要新版本。

**后续。** Sigma 与关联检测器放在同一检测模块中；Slack、Teams、Jira 通道实现 `Notifier`。

**Update (2026-12-14): crash-safe order.** A run used to save its state (window end, last fire) before it wrote its alerts, so a stop or a failed write in between lost the alerts with their window. Now a run writes its alerts to the history first (deliveries "delivering"), then saves its state, then delivers. An alert's id is a version 5 UUID of its rule, window and group (and a burst's first event), so a run repeated after a stop finds the alerts it already wrote and neither writes nor sends them again. A failed history write fails the run with its state as before, so the window is tried again. When the scheduler starts it sends alerts that a stop left "delivering" (fired in the last 24 hours) to the channels still waiting. The history is read from the rotated file and the current one, so every alert the volume chart counts can be found, and `GET /alerts/fired` pages with a cursor (`after` = `X-Next-Cursor`) that alerts fired meanwhile do not shift. Readers that poll for new alerts (automatic cases, AI triage) still see an alert as first written, not evidence a burst adds later.

**更新（2026-12-14）：防当机的顺序。** 以前一次运行先保存状态（窗口终点、上次触发），再写告警，中间停机或写入失败会让告警连同窗口一起丢失。现在一次运行先把告警写入历史（投递状态为 "delivering"），再保存状态，最后投递。告警 ID 是由规则、窗口与分组（以及爆发的第一个事件）生成的第 5 版 UUID，因此停机后重跑的运行会找到已写入的告警，既不重写也不重发。历史写入失败时本次运行以原状态失败，窗口会重试。调度器启动时，会把停机前停在 "delivering"（24 小时内触发）的告警送到仍在等待的通道。历史会读取轮转后的旧文件和当前文件，因此告警量图表计入的每个告警都能找到；`GET /alerts/fired` 以游标分页（`after` = `X-Next-Cursor`），期间新触发的告警不会让页面错位。轮询新告警的读取方（自动案件、AI 分诊）仍只看到告警首次写入的内容，看不到爆发之后追加的证据。

**更新（2026-12-22）：寄送獨立進行。** 排程器執行時，會把一次執行的告警交給寄送工作，然後繼續下一條規則。以往規則會等待其通道（包含三次嘗試與間隔），因此一個沒有回應的 webhook 會讓之後的每條規則，在每次觸發時延遲約半分鐘。同時最多寄送 32 次執行的告警，另有 1,000 次可排隊；超過時規則才會等待。停止時寄送有十秒時間；其餘仍標示為「delivering」，在下次啟動時送出，因此仍是至少送達一次。
