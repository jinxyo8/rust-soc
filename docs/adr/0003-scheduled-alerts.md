# ADR 0003: Scheduled-query alerts / 定时查询告警

Status: accepted, 2026-11-27

## English

**What.** Alert rules are checked SQL that runs on a schedule (`soc-detect`). When a rule returns more rows than its threshold, an `Alert` goes to its channels (`soc-notify`: webhook, email) and into the alert history. Rules are managed through `/api/v1/alerts`; channels are defined in the server config.

**Windows.** A rule may use `$window_start` and `$window_end`, filled in on each run. Filtering `received_time` on them checks each newly arrived event exactly once: the next window starts where the last one ended, a failed run retries its window, a restart resumes from saved state, and `$window_end` lags now by `settle_secs` so events accepted by the WAL have reached storage. Rules still need a bound on `time`, like every query. After a long outage a rule resumes from `max_catch_up_hours` ago and logs a warning.

**Delivery.** Channels are tried at the same time; transient failures (network, 5xx, 408, 429, SMTP 4xx) are retried with backoff, permanent ones are not. A fire is recorded before delivery, so a crash mid-delivery does not fire twice (at most once per channel). Webhooks are signed with HMAC-SHA256 over `"{timestamp}.{body}"` when `secret_env` is set. Secrets and URLs that may hold tokens come from environment variables and never appear in errors.

**Contract.** The `Alert` payload is versioned (`version: 1`): add fields freely, rename or remove only with a new version.

**Later.** Sigma and correlation detectors implement the same detection module; Slack, Teams and Jira channels implement `Notifier`.

## 中文

**内容。** 告警规则是按计划运行的、经过检查的 SQL（`soc-detect`）。当规则返回的行数超过阈值时，生成一条 `Alert`，发送到规则指定的通道（`soc-notify`：Webhook、邮件），并写入告警历史。规则通过 `/api/v1/alerts` 管理；通道在服务端配置文件中定义。

**时间窗口。** 规则可以使用 `$window_start` 和 `$window_end`，每次运行时自动填入。用它们过滤 `received_time`，每个新到达的事件只检查一次：下一个窗口从上一个窗口结束处开始，运行失败会重试同一窗口，重启后从保存的状态继续，`$window_end` 比当前时间晚 `settle_secs`，确保 WAL 已接收的事件已写入存储。与所有查询一样，规则仍须限定 `time` 范围。长时间停机后，规则从 `max_catch_up_hours` 之前继续，并记录警告。

**投递。** 各通道同时发送；临时故障（网络、5xx、408、429、SMTP 4xx）按退避策略重试，永久性错误不重试。触发记录先于投递写入，因此投递过程中崩溃不会重复触发（每个通道最多一次）。设置 `secret_env` 后，Webhook 用 HMAC-SHA256 对 `"{timestamp}.{body}"` 签名。密钥和可能包含令牌的 URL 只从环境变量读取，且不会出现在错误信息中。

**契约。** `Alert` 负载带版本号（`version: 1`）：可以自由新增字段，改名或删除需要新版本。

**后续。** Sigma 与关联检测器放在同一检测模块中；Slack、Teams、Jira 通道实现 `Notifier`。
