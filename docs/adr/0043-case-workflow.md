# ADR 0043: Case workflow: response plans, observables, TLP/PAP and metrics / 案件流程：回應計畫、可觀察指標、TLP/PAP 與指標

Status: accepted, 2026-12-19 (build spec 8, "case workflow depth")

## English

**Why.** A case so far held alerts, a status, an assignee and a timeline. The SOAR and case tools in the comparison (TheHive, Splunk SOAR, XSOAR, Sentinel incidents) add three things analysts lean on every day: a response plan that says what to do for this kind of incident, the indicators pulled out of the alerts with what is already known about them, and numbers on how fast the team acknowledges and closes. Without them every analyst works from memory and nobody can show response times.

**What.**

- **Response plans.** `[[case_templates]]` in the config: `name`, `description`, `rules` (rule ids or names, names ignore case, a trailing `*` matches a prefix), `attack` (tactics such as `credential-access`, or techniques such as `T1552`, which also match their sub-techniques) and `tasks` (1 to 50). They are checked at start. On every save, a case that has alerts, no plan yet and is not closed gets the first plan that matches, so automatic grouping, escalation and analysts all get plans the same way; the timeline shows `template_applied` by "response plan". An analyst can apply another plan by hand (its tasks are added; the same plan twice is refused) or add tasks of their own.
- **Tasks.** Each has an id (1, 2, 3...), title, status (`todo`, `in_progress`, `done`, `skipped`), owner (an account, checked like assignees), the plan it came from, and who finished it and when. Every change shows on the timeline as a `task` event with the task's state after it.
- **Observables.** When alerts join a case, IPs, users, hosts, hashes and domains are pulled from their entity and sample rows: by column name (`*_ip`, `*hostname*`, `*user_name*`, `*hash*`/`sha256`, `*domain*`, URL hosts), and IP addresses by value in columns with no known kind. Free text is not scanned, to keep noise out. At most 500 per case are kept on the case (`observables`); cases from before this change get them on first read. `GET /cases/{id}/observables` adds threat-intel matches (ADR 0034) and the other cases that hold the same observable.
- **TLP and PAP.** `tlp` (`clear`, `green`, `amber`, `amber+strict`, `red`) and `pap` (`clear`, `green`, `amber`, `red`) on every case, `amber` by default, set through `PATCH /cases/{id}` and shown as tags and on the report.
- **Metrics.** `GET /cases/metrics?days=30` (1 to 365): cases opened in the window, in total and by severity: opened, closed, still open, time to acknowledge (opened until a person first changes status, assigns, comments or works a task; automatic grouping and plans do not count) and time to close (until the last close), each as count, mean and median, plus open and finished tasks. The Cases page shows a strip with the last 30 days.
- **Report.** `GET /cases/{id}/report` downloads the case as Markdown: TLP and PAP first, then the fields, description, tasks as a checklist, alerts, observables and the timeline. The case page has a Report button.

**Not included.** The spec's "done when" (a Caldera replay case opening with the right plan and its metrics on the dashboard) needs the lab; the tests cover a plan picked by rule and by technique. Observables are not refreshed when an alert in the case gains evidence later. Metrics are on the Cases page, not yet a dashboard panel. No SLA targets or alerts on breached ones.

## 中文

**為什麼。** 過去的案件只有告警、狀態、負責人與時間軸。比較中的 SOAR 與案件工具（TheHive、Splunk SOAR、XSOAR、Sentinel 事件）多了三項分析師每天依賴的功能：說明此類事件該做什麼的回應計畫、從告警中取出的指標及已知情報，以及團隊確認與結案速度的數據。少了這些，每位分析師只能憑記憶處理，也沒人能提出回應時間。

**做了什麼。**

- **回應計畫。** 設定檔中的 `[[case_templates]]`：`name`、`description`、`rules`（規則 ID 或名稱，名稱不分大小寫，結尾 `*` 比對前綴）、`attack`（如 `credential-access` 的戰術，或如 `T1552` 的技術，也會比對其子技術）與 `tasks`（1 到 50 項），啟動時檢查。每次儲存時，有告警、尚無計畫且未結案的案件會套用第一個符合的計畫，因此自動歸組、升級與分析師手動建立的案件都以相同方式取得計畫；時間軸以「response plan」記錄 `template_applied`。分析師可手動套用其他計畫（加入其任務；同一計畫不可重複套用），或自行新增任務。
- **任務。** 每項任務有編號（1、2、3…）、標題、狀態（`todo`、`in_progress`、`done`、`skipped`）、負責人（帳號，檢查方式同指派）、來源計畫，以及完成者與完成時間。每次變更都以 `task` 事件記錄在時間軸，內容為變更後的狀態。
- **可觀察指標。** 告警加入案件時，會從其實體與樣本資料列取出 IP、使用者、主機、雜湊與網域：依欄位名稱（`*_ip`、`*hostname*`、`*user_name*`、`*hash*`／`sha256`、`*domain*`、URL 主機），而沒有已知類型的欄位只依值辨識 IP 位址。為避免雜訊，不掃描自由文字。每個案件最多保存 500 筆（`observables`）；變更前的舊案件在首次讀取時產生。`GET /cases/{id}/observables` 另附威脅情資比對結果（ADR 0034）及含有相同指標的其他案件。
- **TLP 與 PAP。** 每個案件都有 `tlp`（`clear`、`green`、`amber`、`amber+strict`、`red`）與 `pap`（`clear`、`green`、`amber`、`red`），預設 `amber`，透過 `PATCH /cases/{id}` 設定，並以標籤顯示及列在報告中。
- **指標。** `GET /cases/metrics?days=30`（1 到 365）：時間窗內新增的案件，總計及依嚴重級別列出新增、結案、仍未結案、確認時間（從建立到有人首次變更狀態、指派、評論或處理任務；自動歸組與計畫不算）與結案時間（到最後一次結案），各以數量、平均與中位數呈現，另有未完成與已完成任務數。案件頁顯示近 30 天的摘要列。
- **報告。** `GET /cases/{id}/report` 以 Markdown 下載案件：先列 TLP 與 PAP，再列欄位、描述、任務核取清單、告警、可觀察指標與時間軸。案件頁有「報告」按鈕。

**未包含。** 規格的完成條件（Caldera 重播產生的案件套用正確計畫，且指標出現在儀表板）需要實驗室環境；測試涵蓋依規則與依技術選出計畫。案件中的告警後續增加證據時，不會更新可觀察指標。指標顯示在案件頁，尚未成為儀表板面板。沒有 SLA 目標或逾時告警。
