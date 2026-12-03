# ADR 0021: Group related alerts into cases automatically / 自動將相關告警合併成案件

Status: accepted, 2026-12-03

## English

**Why.** One intrusion sets off several rules: on one host, a web server shell, an SSH key change and a SUID search are three alerts of medium or high severity, each easy to dismiss alone. Analysts should see one story, and its severity should reflect that several independent rules agree.

**What.** `soc_cases::grouping::Grouper` reads new alerts from the history (like automatic triage) and calls `CaseService::group_alert`:

- **Subject** is taken from the alert's rows, in this order: host, session, user, source address. Host first, because accounts like `root` or `www-data` exist on every server and would join unrelated alerts. Correlation alerts name their group-by column (`ComputerName`, `session_id`), so they group too. Sigma detection queries now return `device_hostname` and `uid`.
- **A case opens at the second alert** about a subject within the window (one hour by default), so a lone alert stays a lone alert and the case list does not mirror the alert queue. Later alerts join while the case is open and was updated within the window. Closed cases are never reopened.
- **Severity** is the highest of the alerts, raised one level once they come from `escalate_after_rules` (3) different rules. Raising is recorded in the timeline.
- **Hands off the queue.** Grouped alerts stay `new`; the case is a view, not a decision. Analysts change automatic cases like any other.

**Not included.** Notifications when a case is raised (step 6 of the roadmap: the AI layer escalates and notifies), merging two cases when a later alert links their subjects, and per-rule weights.

## 繁體中文

**原因。** 一次入侵會觸發多條規則：同一主機上，網站伺服器的 shell、修改 SSH 金鑰、搜尋 SUID 是三條 medium 或 high 的告警，單獨看都容易被忽略。分析師應該看到一個完整的事件，而其嚴重度應反映多條獨立規則同時命中。

**內容。** `soc_cases::grouping::Grouper` 像自動研判一樣從告警歷史讀取新告警，並呼叫 `CaseService::group_alert`：

- **對象**依序從告警資料列中取：主機、session、使用者、來源位址。主機優先，因為 `root`、`www-data` 這類帳號每台伺服器都有，會把無關的告警併在一起。關聯規則的告警會帶出 group-by 欄位（`ComputerName`、`session_id`），因此也能歸組。Sigma 偵測查詢現在會回傳 `device_hostname` 與 `uid`。
- **第二條告警出現時才建立案件**（同一對象、視窗內，預設一小時），因此單一告警仍是單一告警，案件清單不會變成告警佇列的翻版。之後的告警在案件未關閉、且在視窗內有更新時加入。已關閉的案件不會重新開啟。
- **嚴重度**取告警中的最高等級，當告警來自 `escalate_after_rules`（3）條不同規則時提高一級，並記錄在時間軸上。
- **不動佇列。** 被歸入的告警維持 `new`；案件是一種檢視，不是結論。分析師可像其他案件一樣修改自動案件。

**未包含。** 案件升級時發通知（路線圖第 6 步：由 AI 層升級與通知）、後來的告警把兩個對象連起來時合併案件，以及依規則設定權重。
