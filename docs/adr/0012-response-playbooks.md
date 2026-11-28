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
- If the server stops mid-run, the run is marked failed on the next start rather than run again, because some steps may already have happened.

**Matching each alert once.** The responder reads the alert history, which `soc-detect` writes, and keeps a position: the newest `fired_at` it has seen, plus the ids at that instant. Each alert is matched once, across restarts. On first start, alerts already in the history get no proposals. This keeps `soc-detect` free of response logic.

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
- 如果服务器在运行过程中停止，下次启动时该运行会被标记为失败，而不会再次执行，因为部分步骤可能已经完成。

**每条告警只匹配一次。** 响应器读取由 `soc-detect` 写入的告警历史，并记录一个位置：已看到的最新 `fired_at`，以及该时刻的告警 ID。每条告警只匹配一次，重启后也是如此。首次启动时，历史中已有的告警不会产生提议。这样 `soc-detect` 中不需要任何响应逻辑。

**启动时校验。** 剧本名称必须唯一；每个剧本至少有一个步骤，每个 `notify` 都必须指向已存在的通道。读取配置时会拒绝未知动作的步骤，因此拼写错误不会变成没人想要的动作。

**未包含。** 对外部系统的操作，例如停用云用户、吊销密钥或封禁 IP。这些操作需要有写权限的凭据，并且需要谨慎限定范围。以后加入时，会放在同样的批准流程之后，并为每个动作设置允许清单。

**后续。** 按剧本为安全动作开放自动批准、敏感动作的双人复核、AI 代理在报告中建议剧本，以及云端动作。
