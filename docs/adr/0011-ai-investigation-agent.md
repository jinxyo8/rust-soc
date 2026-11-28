# ADR 0011: An AI investigation agent that only reads / 只读的 AI 调查代理

Status: accepted, 2026-11-28

## English

**What.** `soc-investigate` runs an investigation on an alert or a case. The model gets a brief: the alert's rule, time window, sample rows and analyst notes, or the case's title, comments and alerts. Then it loops: propose one query, see a sample of the result, decide the next query. It finishes with a summary, a suggested verdict (`true_positive`, `benign`, `false_positive`, `unknown`) with confidence, findings and next steps. The report is added as a note on the alert, or a comment on the case, under the name of the analyst who asked.

**It reads; people decide.** The agent has exactly one capability: running queries through `QueryEngine`, as a pipe (preferred) or as SQL. The same checks apply as on the search page: read-only, a bounded time range, row limits and timeouts. It cannot change an alert's or a case's status, assignee or verdict, notify anyone, or call anything outside the log store. Its verdict is labelled a suggestion. Starting an investigation needs the analyst role.

**Bounded.** At most `investigate_steps` queries (default 6, at most 20), then one turn to finish. The model sees at most 20 rows per result, with long cells cut. A model that ignores the protocol three times, or never finishes, ends the run with an "unfinished" report that still lists every query it ran.

**Masking holds across the conversation.** With an external provider and `mask_fields` on, one `Masker` masks the brief and every result. The same IP is `IP_1` in the alert, in later results and in the model's queries. Placeholders in the model's queries are put back before checking and running, and the report shows real values. Masking is off for providers marked `external = false`.

**What masking does not cover.** Masking replaces IPs, emails and 12-digit account ids. User names, host names, URLs, API operation names and message text are sent as they are, and the agent sends many more rows than ask mode. Deployments that must not send those to an outside provider should use a model on their own network (`external = false`).

**Cost and size.** Each result sent to the model is capped at 20 rows and 12 000 characters, and leaves out `raw_data` and `unmapped` unless they are the only columns asked for. The whole conversation is re-sent on every turn, so this keeps it small enough for smaller models and cheap on paid APIs. At most `investigate_concurrent` investigations run at once (default 2), and each user may start `investigate_per_user_hour` per hour (default 20). Over either limit the API answers 429.

**Provider-agnostic protocol.** The model answers with one JSON object (`{"action":"query",...}` or `{"action":"finish",...}`) in its text reply. This works with any OpenAI-compatible endpoint (DeepSeek, proxies, vLLM, Ollama) without relying on a provider's tool-calling format.

**Audit.** Each investigation writes one AI audit record: who asked, the provider, the masked brief and every SQL statement that ran. The API audit log records the alert or case and the outcome.

**Later.** Streaming progress to the page, agent-proposed (not executed) response actions for the SOAR work, investigations started automatically for critical alerts, and evaluation sets of past alerts with known verdicts to measure the agent.

## 中文

**内容。** `soc-investigate` 对告警或案件进行调查。模型首先得到一份简报：告警的规则、时间窗、样例数据行和分析员备注，或者案件的标题、评论和所含告警。随后循环进行：提出一条查询，查看部分结果，再决定下一条查询。最后给出总结、带置信度的建议结论（`true_positive`、`benign`、`false_positive`、`unknown`）、发现和下一步建议。报告以发起调查的分析员名义，作为备注添加到告警上，或作为评论添加到案件中。

**代理只读，由人决策。** 代理只有一项能力：通过 `QueryEngine` 运行查询，可以是管道（优先）或 SQL。适用与搜索页面相同的检查：只读、有界的时间范围、行数限制和超时。它无法修改告警或案件的状态、负责人或处置结论，无法发送通知，也无法调用日志库以外的任何东西。它的结论标注为建议。发起调查需要分析员角色。

**有界。** 最多运行 `investigate_steps` 条查询（默认 6 条，最多 20 条），然后有一轮用于结束。每个结果模型最多看到 20 行，过长的单元格会被截断。模型连续三次不遵守协议或始终不结束时，运行会终止，并生成一份“未完成”的报告，其中仍列出它运行过的每条查询。

**脱敏贯穿整个对话。** 使用外部模型且开启 `mask_fields` 时，由同一个 `Masker` 对简报和每个结果进行脱敏。同一个 IP 在告警、后续结果和模型查询中都是 `IP_1`。模型查询中的占位符在检查和运行前还原，报告中显示真实值。对标记为 `external = false` 的模型不进行脱敏。

**脱敏不覆盖的内容。** 脱敏替换 IP、邮箱和 12 位账号 ID。用户名、主机名、URL、API 操作名和消息文本会原样发送，而且代理发送的数据行远多于提问模式。不能把这些内容发给外部提供方的部署，应使用部署在自己网络中的模型（`external = false`）。

**成本与大小。** 每次发送给模型的结果最多 20 行、12 000 个字符，且不含 `raw_data` 和 `unmapped`，除非只查询这两列。整个对话每一轮都会重发，因此这样可以让对话足够小，适合较小的模型，在付费 API 上也更省钱。同时最多运行 `investigate_concurrent` 个调查（默认 2 个），每个用户每小时最多发起 `investigate_per_user_hour` 个（默认 20 个）。超出任一限制时 API 返回 429。

**与模型提供方无关的协议。** 模型在文本回复中给出一个 JSON 对象（`{"action":"query",...}` 或 `{"action":"finish",...}`）。这适用于任何兼容 OpenAI 的接口（DeepSeek、代理、vLLM、Ollama），不依赖特定提供方的工具调用格式。

**审计。** 每次调查写入一条 AI 审计记录：发起人、模型提供方、脱敏后的简报以及运行过的每条 SQL。API 审计日志记录告警或案件及结果。

**后续。** 在页面上实时显示进度、由代理提出（但不执行）响应动作以配合 SOAR 工作、对严重告警自动发起调查，以及用已知结论的历史告警组成评测集来衡量代理效果。
