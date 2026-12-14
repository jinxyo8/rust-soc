# ADR 0026: Scoring detection against adversary emulation / 以攻擊模擬為偵測評分

Status: accepted, 2026-12-04; amended 2026-12-05 (host and time no longer credit a step, events are labelled, every alert of the period is counted)

## English

**Why.** Steps 1 to 8 of the roadmap added telemetry, rules, correlation,
cases and AI. Whether they catch an attack was shown once, by hand, in the
2026-12-03 CyberStrike assessment. The last step asks for a repeatable
measure, with MITRE Caldera, which runs ATT&CK techniques on lab hosts and
records each command it ran.

**What.** A crate, `soc-harness`, and a command, `soc-server harness
caldera <event-logs.json>`:

1. *The run.* Caldera's operation event logs (a JSON list, one entry per
   command: host, command, process id, the times it was handed out and
   finished, status, ATT&CK tactic and technique) become steps. Every field
   is optional; an entry without a time is left out and counted. Commands
   that look like base64 text are shown decoded. Steps that did not run
   (negative status) are listed, not scored.
2. *The alerts.* The server's alert history (`alert_history.jsonl` and its
   rotated copy). Each alert's sample rows are its evidence: an event (its
   `time`, `device_hostname` and `message`) or, for correlation alerts, a
   group's `first_time` to `last_time` and its group-by host
   (`ComputerName`). Alerts below `low` are left out, since informational
   building blocks (such as "program started") match every command.
3. *Ties.* A row ties to a step when its time falls within the step's time,
   widened by a clock allowance (10 s), and it is not about another host.
   The tie is *command* (the row's command line runs the step's command, or
   is a whole command of it, compared word by word after a leading `sh -c`),
   *host and time*, or *time only* when the row names no host. Steps tied
   by command or by host and time are detected; time only is "possible".
4. *Scorecard.* Steps, techniques, time from a step's end to its first
   alert, and alerts that tie to no step, as Markdown (EN with 繁中
   headings) and optionally JSON.

The same scorer runs in CI on a replay: `content/harness/cyberstrike/`
holds a synthetic intrusion as Caldera-format event logs plus the logs the
hosts would send; `crates/soc-harness/tests/cyberstrike.rs` parses them,
runs every bundled rule the way the scheduler does (correlations through
`evaluate`, alerts built with the scheduler's columns), scores, and compares
with the committed `REPORT.md`. A change in detection is a diff there.

**Decisions.**

- *Files, not Caldera's API.* The scorer reads the event logs Caldera
  exports. rust-soc then holds no Caldera key, the command works offline
  and on old runs, and a change in Caldera's API cannot break it.
  *Rejected:* fetching the event logs and starting operations from
  rust-soc; that would also make rust-soc able to steer an agent network.
- *Evidence from the alert, not the store.* Live alerts keep at most 20
  sample rows; ties use them rather than querying events again, so a score
  shows what an analyst would have seen in the alert. A step whose events
  are only past the 20th row of an alert is reported missed.
- *Time only does not count.* Web access logs name no host, so a web rule
  that fires during a step may be about another site. It is shown, not
  counted.
- *No process id ties.* Caldera records the process it started, and audit
  events have `pid`, but alerts do not carry it, and the command's own
  children have other ids. Command text is compared instead. (Amended
  2026-12-05: see below, where a replay labels the events by lineage.)

**Results (CyberStrike-like replay).** With the v0.4.0 rules: 11 of 14
steps detected (8 by their own command), 11 of 14 techniques, 3 possible
(web-log alerts name no host: commands and data moved through the portal's
own page, T1190 and T1041, and web shells planted on a peer), none missed,
no unexplained alert. On 2026-12-03 the same intrusion raised one alert
(`sudo -l`). When this harness was added (#81) it was 9 detected and 4
missed; the four rules in v0.4.0 came from those misses. See `content/harness/cyberstrike/README.md` and
`docs/caldera-lab.md`.

**Not done.** Fetching event logs from Caldera; Windows hosts (no Windows
telemetry yet); a regression replay of a real Caldera run (the layout of
the event logs was written from Caldera's documentation and should be
checked against a real export); scoring the AI layer (escalations, hunt
leads) separately from rules.

**Also in this change.** An investigator's cloud tool call that the
provider answered with an error (`isError`, or an error page) now counts as
live data like a result: its text reached the model, so the run's verdict
can no longer dismiss or escalate on its own (a follow-up from ADR 0025).

### Amendment, 2026-12-05: credit by evidence, and count the whole period

**Why.** The review of the risk-based detection plan found that this scorer
was both too generous and too narrow. Too generous: any alert on a step's
host at the step's time counted as a detection, so another job on a busy
host credited the step, and one alert could credit several steps (in the
CyberStrike replay, `sudo -l` and pkexec were each credited with the
other's alert). Too narrow: an alert outside every operation was dropped, so
a period with no operation could not be measured, and nothing counted what
the rules cost on everyday work.

**What changed.**

1. *Detected means attributed.* A step is detected when an alert's evidence
   is an event the step started, or runs the step's own command. An alert on
   the step's host at the step's time with nothing tying it to the step is
   *ambiguous* and is not counted. Time only stays "possible".
2. *Labels from process lineage.* This amends "No process id ties". Alerts
   still carry no process id, but they carry the ids of the events behind
   them (`uid`, and `event_uids` for a correlation), and a replay has those
   events. A manifest can ask for `process-lineage` labels: the process each
   step started (Caldera's `pid`), its descendants (`ppid`), and the lines
   those processes wrote (a syslog `proc_id`), on the step's host within its
   time, each event owned by one step. An alert ties to a step when one of
   its events is the step's. A command match is dropped when the labels show
   the event belongs to another step or to none. With no labels (the live
   command, which has the alerts but not the events) the command text
   decides, as before.
3. *Campaign manifest.* `manifest.json`: a campaign id and title, a period,
   and operations (id, event log, label method). Step ids are
   `<operation id>#<n>`. Only the scorer reads it; detection never does. A
   campaign may have no operation.
4. *Exposure.* Every alert in the period is counted per entity
   (`host:<name>`, or `(no host)` for evidence that names none) and UTC day:
   alerts, distinct rules, alerts tied to a step, and the cases rust-soc's
   own grouper opened. Alerts outside every operation are benign by
   construction; in a period with no operation, all of them are.
5. *Checks.* `content/harness/benign-interval/` is two hours of everyday
   activity with no operation (the lab hosts of the Discovery replay): the
   rules raise 4 alerts, all benign, in one entity and one case. The
   Discovery test also moves its operation onto the host and time of that
   Jenkins build and asserts that it detects no step (6 are ambiguous). Two
   replays give the same report.

**Results.** The headline numbers hold, because those detections rest on
the steps' own events: Discovery 16 of 16 steps (13 of them by host and time
only before, now each by an event the step started), CyberStrike 11 of 14
(3 possible), none missed. What changed is what the numbers mean and what is
counted: CyberStrike's three web-log alerts, which name no host, are now
listed as alerts in the run that tie to no step, and each report has an
Exposure table.

**Replays on the real scheduler (2026-12-14).** A replay no longer calls
the correlation evaluator itself. It loads the rules the way the server
does (`soc_server::detections::load`: building blocks left out,
exceptions applied) and drives `soc_detect::AlertService::run_due` on a
replay clock (`QueryEngine::with_clock` pins `now()` in every query to
it). Each event counts as received when it happened; every rule runs each
5 minutes with the 60 s settle delay, windows, burst suppression, the
throttle and 20-row alert samples, and the scored alerts are what the
alert history holds. Runs whose window received nothing, and rules whose
query finds no event in the whole replay, are left out, which cannot
change what is raised. Each report adds a "From match to message" table:
per rule, the raw matches over the whole replay, the alerts stored, their
rows, the notifications sent and the matches held back. The new baseline
is lower, and is the true one: in the Discovery replay the burst
suppression of #102 holds back the background-process burst's later
matches and with them the only evidence of steps 9 to 13 (11 of 16
detected, was 16), and the benign interval shows one long burst alerting
twice. The next fix (per-group burst evidence, 2026-12-14) brought the
Discovery replay back to 16 of 16, and showed the benign interval's two
alerts to be two separate builds.

**Known limits.** Replays have no latency: alerts fire on the replay
clock, and events are received when they happen. Cases follow a replay
clock. The live command has no events, so it cannot label:
it reports host-and-time-only alerts as ambiguous instead of detected, and
its JSON card is nested under `operations`.

## 繁體中文

**原因。** 路線圖第 1 到 8 步加入了記錄來源、規則、關聯、案件與 AI。它們能否
抓到攻擊，只在 2026-12-03 的 CyberStrike 評估中手動驗證過一次。最後一步要求
一個可重複的衡量方式，使用 MITRE Caldera：它在實驗主機上執行 ATT&CK 技術，
並記錄執行過的每個指令。

**內容。** 新增 `soc-harness` crate 與 `soc-server harness caldera
<event-logs.json>` 指令：

1. *演練。* Caldera 的演練事件紀錄（JSON 清單，每個指令一筆：主機、指令、
   程序 ID、下發與完成時間、狀態、ATT&CK 戰術與技術）轉成步驟。每個欄位都可
   省略；沒有時間的紀錄會被略過並計數。看起來是 base64 文字的指令會解碼顯示。
   沒有執行的步驟（狀態為負數）會列出但不評分。
2. *告警。* 伺服器的告警歷史（`alert_history.jsonl` 與其輪替檔）。每個告警的
   樣本資料列就是證據：一個事件（`time`、`device_hostname`、`message`），或
   關聯告警中一個群組的 `first_time` 到 `last_time` 與其分組主機
   （`ComputerName`）。低於 `low` 的告警不計入，因為「程式啟動」這類資訊等級
   的基礎規則會命中每一個指令。
3. *對應。* 資料列的時間落在步驟時間內（加上 10 秒的時鐘容差），且不是關於
   另一台主機時，即對應到該步驟。對應分為*指令*（資料列的指令列執行了該步驟
   的指令，或是其中一個完整指令；去掉開頭的 `sh -c` 後逐字比對）、*主機與
   時間*，以及資料列沒有主機名稱時的*僅時間*。以指令或主機與時間對應的步驟
   算已偵測；僅時間只算「可能」。
4. *評分表。* 步驟、技術、從步驟結束到第一個告警的時間，以及沒有對應任何
   步驟的告警，輸出為 Markdown（英文，標題附繁中），也可輸出 JSON。

同一個評分器也在 CI 中對重播資料執行：`content/harness/cyberstrike/` 存放一段
模擬入侵（Caldera 格式的事件紀錄，以及主機會送出的記錄）；
`crates/soc-harness/tests/cyberstrike.rs` 解析這些記錄，以排程器的方式執行
所有內建規則（關聯規則經 `evaluate`，告警使用排程器的欄位），評分後與提交的
`REPORT.md` 比對。偵測結果一改變，就會在該檔案中顯示差異。

**決策。**

- *讀檔案，不呼叫 Caldera 的 API。* 評分器讀取 Caldera 匯出的事件紀錄。如此
  rust-soc 不保存 Caldera 金鑰，指令可離線執行、也能評舊的演練，Caldera API
  的變動也不會影響它。*未採用：* 由 rust-soc 取得事件紀錄並啟動演練；那也會讓
  rust-soc 有能力操控一整個代理程式網路。
- *證據取自告警，而非儲存。* 實際告警最多保留 20 列樣本；對應使用這些樣本，
  不重新查詢事件，因此評分反映分析師在告警中實際看到的內容。若某步驟的事件
  都在告警第 20 列之後，會被列為漏掉。
- *僅時間不計入。* 網站存取記錄沒有主機名稱，因此在步驟期間觸發的網站規則
  可能是關於另一個網站。它會列出，但不計入。
- *不以程序 ID 對應。* Caldera 會記錄它啟動的程序，稽核事件也有 `pid`，但
  告警不帶這個欄位，而且指令產生的子程序 ID 也不同。因此改為比對指令文字。
  （2026-12-05 修訂：見下方，重播改以程序譜系標註事件。）

**結果（CyberStrike 類重播）。** 加上 v0.4.0 的規則後：14 個步驟中偵測到
11 個（8 個由針對該步驟本身指令的告警偵測到），技術 14 個中 11 個，3 個可能
偵測（網站記錄告警沒有主機名稱：透過入口網站本身頁面送出的指令與取回的資料
T1190、T1041，以及在另一台主機放置的 web shell），沒有漏掉，也沒有無法解釋的
告警。2026-12-03 時，同一段入侵只觸發一個告警（`sudo -l`）。這個評分工具加入
時（#81）是偵測 9 個、漏掉 4 個；v0.4.0 的四條規則就是針對這些漏洞。
詳見 `content/harness/cyberstrike/README.md` 與
`docs/caldera-lab.md`。

**尚未完成。** 從 Caldera 取得事件紀錄；Windows 主機（尚無 Windows 記錄來源）；
以真實 Caldera 演練建立回歸重播（事件紀錄格式是依 Caldera 說明文件撰寫，
應以真實匯出檔核對）；把 AI 層（升級、狩獵線索）與規則分開評分。

**同時修正。** 調查者的雲端工具呼叫若被服務商以錯誤回應（`isError` 或錯誤
頁面），現在與正常結果一樣算作即時資料：它的文字已送到模型，因此該次調查的
結論不能再自行駁回或升級告警（ADR 0025 的後續事項）。


### 修訂，2026-12-05：依證據計分，並計入整段期間

**原因。** 風險導向偵測計畫的審查發現，這個評分器既太寬鬆、又太狹窄。太寬鬆：
只要告警落在步驟的主機與時間就算偵測，所以繁忙主機上的其他工作也能替步驟加分，
一個告警也能替好幾個步驟加分（在 CyberStrike 重播中，`sudo -l` 與 pkexec 各被
記上對方的告警）。太狹窄：不在任何演練期間的告警會被丟掉，因此沒有演練的期間
無法衡量，也沒有任何數字說明規則在日常工作上的代價。

**變更。**

1. *已偵測表示有證據歸屬。* 告警的證據是該步驟啟動的事件、或執行該步驟自己的
   指令時，該步驟才算已偵測。告警只是在該步驟的主機與時間，卻沒有任何證據連到
   該步驟，則是*不明確*，不計入。僅時間仍是「可能」。
2. *以程序譜系標註。* 這修訂了「不以程序 ID 對應」。告警仍不帶程序 ID，但它帶有
   背後事件的 ID（`uid`，關聯告警則是 `event_uids`），而重播有這些事件。清單可要求
   `process-lineage` 標註：每個步驟啟動的程序（Caldera 的 `pid`）、其子程序
   （`ppid`），以及這些程序寫下的記錄行（syslog 的 `proc_id`），限於步驟所在主機、
   步驟期間內，每個事件只屬於一個步驟。告警的某個事件屬於該步驟時，兩者即對應。
   若標註顯示事件屬於另一個步驟或不屬於任何步驟，指令比對就不採用。沒有標註時
   （實際執行的指令只有告警、沒有事件）則照舊以指令文字判斷。
3. *戰役清單。* `manifest.json`：戰役 id 與標題、期間，以及演練（id、事件紀錄、
   標註方式）。步驟編號為 `<演練 id>#<序號>`。只有評分器讀取，偵測從不讀取。
   戰役可以沒有任何演練。
4. *曝險。* 期間內的每個告警都依實體（`host:<名稱>`，證據沒有主機時為
   `(no host)`）與 UTC 日期計數：告警數、不同規則數、對應到步驟的告警數，以及
   rust-soc 自己的歸組器開啟的案件。不在任何演練期間的告警依定義屬正常；沒有
   演練的期間，全部都是。
5. *檢查。* `content/harness/benign-interval/` 是沒有任何演練的兩小時日常活動
   （Discovery 重播的那兩台實驗主機）：規則發出 4 個告警，全部是正常活動，
   落在 1 個實體、1 個案件。Discovery 測試另外把演練挪到那次 Jenkins 建置的
   主機與時間，並斷言它偵測不到任何步驟（6 個不明確）。兩次重播產生相同的報告。

**結果。** 主要數字不變，因為這些偵測本來就建立在步驟自己的事件上：Discovery
16 個步驟全部偵測到（其中 13 個以前只靠主機與時間，現在每一個都有該步驟啟動的
事件為證），CyberStrike 14 個中 11 個（3 個可能），沒有漏掉。改變的是數字的
意義與計入的範圍：CyberStrike 沒有主機名稱的 3 個網站記錄告警，現在列為演練期間
未對應任何步驟的告警，每份報告也多了「曝險」表。

**以真正的排程器重播（2026-12-14）。** 重播不再自行呼叫關聯評估。它以伺服器
的方式載入規則（`soc_server::detections::load`：不含建構用規則、套用例外），並在
重播時鐘上驅動 `soc_detect::AlertService::run_due`（`QueryEngine::with_clock` 把
每個查詢中的 `now()` 固定為該時間）。每個事件視為在發生時收到；每條規則每 5 分鐘
執行一次，套用 60 秒等待延遲、視窗、突發抑制、節流與每則告警 20 列的樣本，評分的
告警即告警歷史中的內容。視窗內沒有收到事件的執行，以及在整段重播中查不到任何事件的
規則會略過，這不會改變產生的告警。每份報告新增「從比對到通知」表：每條規則在整段
重播的原始比對數、存入的告警、其列數、送出的通知與被壓下的比對。新的基準較低，但是
真實的：在 Discovery 重播中，#102 的突發抑制壓下了背景程序突發後續的比對，連帶
步驟 9 到 13 唯一的證據（偵測 16 個中的 11 個，原為 16）；正常區間重播也顯示一段
長時間突發告警了兩次。下一個修正（每組爆發的證據，2026-12-14）使 Discovery 重播
恢復為 16 個全部偵測，並顯示正常區間的兩則告警其實是兩次不同的建置。

**已知限制。** 重播沒有延遲：告警在重播時鐘上觸發，事件在發生時收到。案件依重播
時鐘計算。實際執行的指令沒有事件，無法標註：它會把只有主機與時間相符的告警標為
不明確，而不是已偵測，它的 JSON 評分表也改為放在 `operations` 之下。
