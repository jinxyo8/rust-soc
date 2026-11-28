# ADR 0008: Alert triage and cases / 告警分诊与案件

Status: accepted, 2026-11-27

## English

**What.** A new crate, `soc-cases`, adds triage to fired alerts and cases that group them. It reads fired alerts from `soc-detect`'s history and keeps its own records; `soc-detect` does not know about triage, and alert rules do not know about cases.

**Alert triage.** Each fired alert has a status (`new`, `acknowledged`, `closed`), an assignee, notes, the case it belongs to, and who changed it last. An alert without a record is new. Closing needs a disposition — `true_positive`, `benign` or `false_positive` — so the queue doubles as a measure of rule quality: false positives per rule show which detections need tuning. Reopening clears the disposition; notes are kept.

**Cases.** A case has a title, description, severity, status (`open`, `in_progress`, `closed`), assignee, its alerts and a timeline. The timeline is append-only: creation, comments, status changes, assignments, edits, alerts added or removed, each with the user and time. An alert belongs to at most one case, so counts do not double. A case keeps a short copy of each alert (rule, severity, time, row count), so it still reads well after the alert history file rotates. Closing a case needs a disposition, which its alerts that are still open receive too.

**Storage.** Triage and cases live in one JSON file (`cases.json` in the data directory), written atomically, so a change to both (adding alerts to a case, closing a case) is saved together or not at all. This suits the expected volume of a small team (thousands of alerts). If that grows, the records move behind a trait to a database without changing the API.

**Access.** Viewers read; analysts and admins change. Assignees must be existing, enabled accounts (any name while no account exists). Each change is written to the audit log with the acting user.

**Later.** Alert grouping (one alert per entity and rule over a time window), SLA timers and escalation, attachments and evidence, linking a case to saved searches, per-rule false-positive rates on the rules page.

## 中文

**内容。** 新增 crate `soc-cases`，为已触发的告警提供分诊，并提供用于归集告警的案件。它从 `soc-detect` 的历史记录读取已触发告警，并保存自己的记录；`soc-detect` 不感知分诊，告警规则也不感知案件。

**告警分诊。** 每条已触发告警都有状态（`new`、`acknowledged`、`closed`）、负责人、备注、所属案件，以及最近修改人。没有记录的告警视为新告警。关闭时必须给出处置结论——`true_positive`（真实威胁）、`benign`（正常行为）或 `false_positive`（误报）——因此告警队列同时可以衡量规则质量：按规则统计的误报数可以指出哪些检测规则需要调优。重新打开会清除处置结论，备注保留。

**案件。** 案件包含标题、描述、级别、状态（`open`、`in_progress`、`closed`）、负责人、所含告警和时间线。时间线只追加不修改：创建、评论、状态变更、分配、编辑、添加或移除告警，每项都记录操作人和时间。一条告警最多属于一个案件，避免重复计数。案件保存每条告警的简要副本（规则、级别、时间、行数），因此告警历史文件轮转后案件仍然完整可读。关闭案件时必须给出处置结论，案件中仍未关闭的告警也会以该结论关闭。

**存储。** 分诊记录和案件保存在同一个 JSON 文件中（数据目录下的 `cases.json`），以原子方式写入，因此同时涉及两者的修改（向案件添加告警、关闭案件）要么一起保存，要么都不保存。这适合小团队的预期规模（数千条告警）。规模增长后，可将记录放到 trait 之后改用数据库，而无需修改 API。

**权限。** 查看者只读；分析员和管理员可以修改。负责人必须是已存在且已启用的账号（尚无账号时可填任意名称）。每次修改都会连同操作人写入审计日志。

**后续。** 告警归并（同一实体、同一规则在时间窗内合并为一条）、SLA 计时与升级、附件与证据、将案件与保存的搜索关联、在规则页面显示每条规则的误报率。
