# ADR 0026: Scoring detection against adversary emulation / 以攻擊模擬為偵測評分

Status: accepted, 2026-12-04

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
  children have other ids. Command text is compared instead.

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
