# ADR 0012: Response playbooks that wait for approval / 需要批准的响应剧本

Status: accepted, 2026-11-28

## English

**What.** `soc-respond` adds playbooks: named lists of steps in the config (`[[playbooks]]`). Three actions exist:
- `notify`: send the alert to a configured channel, a signed webhook or email.
- `open_case`: open a case with the alert. Skipped when the alert is in a case already.
- `case_comment`: comment on the alert's case.

A playbook can carry a `when` filter: rule ids, a rule origin prefix such as `sigma:`, text in the rule name, and a minimum severity.

**Proposed, then approved.** When an alert fires that matches a playbook's `when`, a run is proposed with the plan spelled out, for example "open a case: Root use: AWS Root Account Used". Analysts can also propose any playbook for any alert. A playbook without `when` is only used that way. **Nothing runs until an analyst approves.** Proposing, approving and rejecting are recorded with the user and time, along with a rejection reason when one is given. This is the default for every action because responses change things for people: they page someone, or open work that someone has to close. Unattended actions can come later, per playbook, once teams trust them.

**Running.**
- An approval moves the run from pending to running under a lock, so a run never executes twice.
- Steps run in order and stop at the first failure. Each step's result (ok, and what happened) is kept with the run.
- Cases are opened and commented on in the approver's name. A notification's description says which playbook sent it and who approved it.
- If the server stops mid-run, the run is marked `unknown` on the next start rather than run again, because some steps may already have happened. (Changed 2026-12-31: it was `failed`, which says that nothing happened. See ADR 0049.)
- Each step's start is saved before the step begins, so the record names the step that was cut off. A step whose start cannot be saved does not begin.

**Finishing what was approved.** The steps of an approved run execute in their own task, so a client that disconnects or a proxy that times out cannot cut a run off part-way. The audit log gets two records: `response.approve` (who approved what, with the plan) when the decision is made, before any step runs, and `response.finished` (status and each step's result) when the steps finish, written even if storing the results fails. A crash between the two still leaves the decision on record. A run that is still executing is never pruned. If its record is missing when the steps finish, it is stored again rather than lost.

**Proposals expire.** A run nobody decides on within 7 days is marked `expired`, with that reason, so a noisy rule cannot pile up pending runs without limit. Reading, proposing, approving and rejecting all look at the time first; until 2026-12-31 only the scan for new alerts did, so on a server without alert rules nothing expired.

**Matching each alert once.** The responder reads the alert history, which `soc-detect` writes, and keeps a position: the newest `fired_at` it has seen, plus the ids at that instant. Each alert is matched once, across restarts. On first start, alerts already in the history get no proposals. If the history is empty, there is nothing to skip, so every alert that appears afterwards is matched, including one stamped just before the first scan. The history file is read on a blocking thread, off the async runtime, and only from where the last scan stopped: `AlertHistory::read_since` returns the complete lines after a position and finishes the old file first when the history rotated in between. After a restart the first scan reads the file once; the saved cursor keeps alerts from being matched twice. This keeps `soc-detect` free of response logic.

**Validated at start.** Playbook names must be unique. Each playbook needs at least one step, and every `notify` must name an existing channel. Steps with unknown actions are rejected when the config is read, so a typo cannot become an action nobody meant.

**Not included.** Actions on outside systems, such as disabling a cloud user, revoking keys or blocking an IP. They need credentials with write access and careful scoping. When added, they go behind the same approval, with a per-action allow list.

**Later.** Per-playbook auto-approval for safe actions, a two-person rule for sensitive ones, the AI agent suggesting a playbook in its report, and cloud actions.

## 中文

**内容。** `soc-respond` 新增剧本：配置中（`[[playbooks]]`）命名的步骤列表。共有三种动作：
- `notify`：将告警发送到已配置的通道，即带签名的 Webhook 或邮件。
- `open_case`：为该告警创建案件；告警已在案件中时跳过。
- `case_comment`：在告警所属案件中添加评论。

剧本可以带 `when` 过滤条件：规则 ID、规则来源前缀（如 `sigma:`）、规则名称中包含的文本以及最低级别。

**先提议，后批准。** 当触发的告警符合剧本的 `when` 条件时，系统会提议一次运行，并写明执行计划，例如“open a case: Root use: AWS Root Account Used”。分析员也可以为任意告警提议任意剧本；没有 `when` 的剧本只能这样使用。**在分析员批准之前，不会执行任何操作。** 提议、批准和拒绝都会记录操作人和时间，拒绝时若给出原因也会一并记录。之所以对所有动作都默认要求批准，是因为响应会影响到人：它会通知某人，或产生需要有人处理的工作。等团队建立信任后，可以再按剧本开放无人值守的动作。

**执行。**
- 批准时在锁内将运行从“待批准”转为“运行中”，因此一次运行绝不会被执行两次。
- 步骤按顺序执行，遇到第一个失败即停止。每一步的结果（是否成功、发生了什么）都与运行一起保存。
- 案件以批准人的名义创建和评论；通知的描述会注明来自哪个剧本、由谁批准。
- 如果服务器在运行过程中停止，下次启动时该运行会被标记为 `unknown`（结果不明），而不会再次执行，因为部分步骤可能已经完成。（2026-12-31 变更：此前标记为 `failed`，等于说什么都没有发生。见 ADR 0049。）
- 每个步骤在开始之前都会先保存，因此记录会指出被中断的是哪一步。无法保存开始记录的步骤不会执行。

**执行完已批准的运行。** 已批准运行的步骤在独立的任务中执行，因此客户端断开或代理超时都不会让运行中途停止。审计日志有两条记录：做出决定时、任何步骤执行之前写入 `response.approve`（谁批准了什么，以及执行计划）；步骤完成时写入 `response.finished`（状态和每一步的结果），即使保存结果失败也会写入。即使两者之间发生崩溃，批准决定也已留档。仍在执行的运行绝不会被清理；如果步骤完成时找不到其记录，会重新保存而不会丢失。

**提议会过期。** 7 天内无人处理的运行会被标记为 `expired` 并注明原因，因此噪声较大的规则不会无限累积待批准的运行。读取、提议、批准和拒绝都会先检查时间；2026-12-31 之前只有扫描新告警时才检查，因此在没有告警规则的服务器上提议不会过期。

**每条告警只匹配一次。** 响应器读取由 `soc-detect` 写入的告警历史，并记录一个位置：已看到的最新 `fired_at`，以及该时刻的告警 ID。每条告警只匹配一次，重启后也是如此。首次启动时，历史中已有的告警不会产生提议；如果历史为空，就没有需要跳过的内容，之后出现的每条告警都会被匹配，包括时间戳略早于首次扫描的告警。告警历史文件在阻塞线程中读取，不占用异步运行时，并且只从上次扫描停止的位置读起：`AlertHistory::read_since` 返回某个位置之后的完整行，若期间发生过轮转，会先读完旧文件。重启后首次扫描会完整读取一次文件，已保存的游标保证告警不会被重复匹配。这样 `soc-detect` 中不需要任何响应逻辑。

**启动时校验。** 剧本名称必须唯一；每个剧本至少有一个步骤，每个 `notify` 都必须指向已存在的通道。读取配置时会拒绝未知动作的步骤，因此拼写错误不会变成没人想要的动作。

**未包含。** 对外部系统的操作，例如停用云用户、吊销密钥或封禁 IP。这些操作需要有写权限的凭据，并且需要谨慎限定范围。以后加入时，会放在同样的批准流程之后，并为每个动作设置允许清单。

**后续。** 按剧本为安全动作开放自动批准、敏感动作的双人复核、AI 代理在报告中建议剧本，以及云端动作。
