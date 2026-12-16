# ADR 0031: One alert per entity for every rule / 每條規則按實體告警

Status: accepted, 2026-12-16 (v0.7, part 1 of "entity context")

## English

**Why.** A single-event rule made one alert per run for every matching row. When 21 hosts matched in the same minute, that was one alert with 20 sample rows; the automatic case took only the first host, the other 20 never got a case, and the notification said "21 rows" without saying about whom. #106 fixed this for correlations only. Every later part of v0.7 (asset importance, threat-intel hits, the entity page) needs an alert to be about one host, user or address, and so does the company pilot (one alert per Qingteng finding and host).

**What.**

- **Entity.** A single-event rule splits a run's rows by entity, in the order automatic cases use (ADR 0021): the host (`device_hostname`, `ComputerName`, `hostname`, `host`), the session, the user, the source address. Host first, because `root` and `www-data` exist everywhere. The list lives in `soc_detect::entity` and cases use the same code. Rows that name no entity share one alert, with the alert id a run had before (rule, window, empty group), so such rules behave as before.
- **Rules can choose.** `group_by` on an alert rule (API, `RuleInput`) or `group-by:` in a Sigma rule (rust-soc's own key) lists kinds (`host`, `session`, `user`, `ip`) or result columns; a threshold then counts the rows of each group. `[]` keeps one alert per run. A rule with a threshold and no `group_by` is a volume rule and keeps one alert per run, since its threshold counts the run's rows.
- **Alert fields.** `Alert.entity` (`host:web01`, or `column=value` pairs for named columns), `summary_of` and `digest_of` are new, optional fields of the webhook payload (version stays 1: fields were only added). Correlation alerts name their group the same way (`ComputerName` is a host).
- **Activity that goes on adds evidence.** The rule state remembers each entity it alerted on (`RuleState.entities`, at most 10,000, least recently seen forgotten first). An entity that matches again while it was seen within the quiet period (15 minutes, or twice the rule's interval if longer) and its alert is younger than an hour adds its rows to that alert, and notifies no one. After a quiet period it alerts again; after an hour of steady activity it alerts again as a reminder (as bursts do, #106). A windowed rule sees each event once, so its rows are added (`add_evidence`: a history line with `add: true`; the sample keeps the first 10 and the newest 10 rows, repeats left out; a line repeated for the same window, after a stop, counts once). A lookback rule sees the same events again, so its latest look replaces the evidence.
- **Throttle per entity.** `throttle_secs` now holds back new alerts per entity (and per correlation group) instead of for the whole rule: while an entity's alert is within the throttle, its activity adds evidence to that alert; other entities still alert. A throttled correlation run still tracks its bursts (it used to return before tracking, so a burst could alert again the moment the throttle ended).
- **Cap and summary.** One run raises at most `[alerts] max_entity_alerts` alerts (default 50, 0 = no limit), entities in name order so a repeated run picks the same ones. The rest share one summary alert (`summary_of` = how many; first row of each; total row count), and their later activity adds to it. A summary joins no case.
- **Digest.** When a run raises several alerts, each channel gets one digest (`digest_of` = the alert ids; a row per alert with its entity, row count and id) instead of one message per alert; `[alerts] digest = false` turns it off. Each alert records the digest's delivery result. Alerts a stop left undelivered are resumed per run, as a digest too. Digests are only sent, never stored.
- **Readers that follow the history.** `read_since_with_evidence` returns evidence updates with new alerts. Automatic cases update the alert's row count in every case that holds it; an open automatic case counts as updated (so later alerts about its subject still join) and gets one timeline line per alert, `evidence_added`, updated in place. AI triage gives an alert one second look once its rows have doubled since its automatic report, within the hour; never a third. Updates written after a rotation already reach `recent()` and `find()` (#109 reads both files).

**Not included.** Alert history size: per-entity alerts fill the 20 MB history faster; if it cannot hold 30 days at the demo's volume, a separate alert store gets its own ADR. Asset importance, lists and threat intel are parts 2 to 4 of v0.7. A run's alerts are still written one line each; there is no bulk write.

**Compatibility.** Existing single-event rules with threshold 0 now raise one alert per entity: a run that matched 21 hosts raises 21 alerts and one digest per channel. Alert counts per rule per day (#97) go up for such rules, while notifications go down. Webhook receivers that expect one message per alert should set `digest = false`. Rolling back to v0.6 reads `add: true` evidence lines as replacements, so evidence shown for those alerts would be partial.

## 繁體中文

**原因。** 單一事件規則以往每次執行只產生一則告警，包含所有符合的列。同一分鐘 21 台主機符合時，只有一則含 20 列樣本的告警；自動案件只取第一台主機，其他 20 台沒有案件，通知只寫「21 筆」，卻沒說是哪些對象。#106 只修了關聯規則。v0.7 其後各部分（資產重要性、威脅情資命中、實體頁）都需要「一則告警對應一個主機、使用者或位址」，公司試點也是（每個青藤發現、每台主機一則告警）。

**內容。**

- **實體。** 單一事件規則依實體拆分一次執行的資料列，順序與自動案件相同（ADR 0021）：主機（`device_hostname`、`ComputerName`、`hostname`、`host`）、工作階段、使用者、來源位址。主機優先，因為 `root`、`www-data` 到處都有。清單放在 `soc_detect::entity`，案件使用同一份程式。沒有實體的列共用一則告警，告警 ID 與以往相同（規則、時間窗、空群組），因此這類規則行為不變。
- **規則可自訂。** 告警規則的 `group_by`（API、`RuleInput`）或 Sigma 規則的 `group-by:`（rust-soc 自有欄位）可列出種類（`host`、`session`、`user`、`ip`）或結果欄位；此時門檻計算每個群組的列數。`[]` 維持每次執行一則告警。有門檻但未設 `group_by` 的規則是「量」規則，門檻計算整次執行的列數，因此維持一則告警。
- **告警欄位。** `Alert.entity`（`host:web01`，指定欄位時為 `欄位=值` 組合）、`summary_of`、`digest_of` 是 webhook 內容新增的選用欄位（只新增欄位，版本仍為 1）。關聯規則的告警以相同方式標示群組（`ComputerName` 視為主機）。
- **持續的活動加入證據。** 規則狀態記住已告警的實體（`RuleState.entities`，最多 10,000 個，最久未見者先移除）。實體在安靜期（15 分鐘，或規則間隔的兩倍，取較長者）內再次符合、且其告警不到一小時，就把新資料列加入原告警，不再通知。安靜一段時間後會重新告警；持續活動滿一小時則再告警一次作為提醒（與 #106 的爆發相同）。有時間窗的規則每個事件只看一次，所以列會「加入」（`add_evidence`：歷史中 `add: true` 的一行；樣本保留最早 10 列與最新 10 列，不重複；停機後重跑同一時間窗所寫的重複行只算一次）。回溯型規則會重複看到同樣的事件，因此以最新一次結果取代證據。
- **節流改為每個實體。** `throttle_secs` 改為對每個實體（以及每個關聯群組）抑制新告警，而非整條規則：實體的告警仍在節流期內時，其活動加入該告警；其他實體照常告警。被節流的關聯規則執行仍會追蹤爆發（以往在追蹤前就返回，節流一結束同一爆發可能又告警）。
- **上限與摘要。** 每次執行最多產生 `[alerts] max_entity_alerts` 則告警（預設 50，0 = 不限），依實體名稱排序，重跑時選到同樣的實體。其餘合併為一則摘要告警（`summary_of` = 數量，每個實體列出第一筆，加總筆數），之後的活動也加入摘要。摘要不加入任何案件。
- **彙整通知。** 一次執行產生多則告警時，每個通道只收到一則彙整通知（`digest_of` = 告警 ID；每則告警一列：實體、筆數、ID），而非每則一封；`[alerts] digest = false` 可關閉。每則告警都記錄彙整通知的送達結果。停機時未送出的告警，重啟後也依執行分組、以彙整方式送出。彙整通知只送出，不寫入歷史。
- **追蹤歷史的讀取者。** `read_since_with_evidence` 會連同新告警一起回傳證據更新。自動案件會更新所有含該告警的案件中的筆數；開啟中的自動案件視為已更新（之後同一對象的告警仍會加入），時間軸每則告警一行 `evidence_added`，原地更新。AI 自動研判在告警筆數比自動報告時增加一倍以上、且仍在一小時內時，再研判一次；不會有第三次。輪替後寫入的更新本來就會出現在 `recent()` 與 `find()`（#109 會讀兩個檔案）。

**未包含。** 告警歷史大小：按實體告警會讓 20 MB 的歷史更快填滿；若在示範站的量下存不滿 30 天，獨立的告警儲存另寫 ADR。資產重要性、清單與威脅情資是 v0.7 第 2 到 4 部分。一次執行的告警仍逐行寫入，沒有批次寫入。

**相容性。** 現有門檻為 0 的單一事件規則改為按實體告警：一次執行符合 21 台主機時，產生 21 則告警、每個通道一則彙整通知。這類規則的「每日每規則告警數」（#97）會增加，通知則會減少。需要每則告警一封訊息的 webhook 接收端請設定 `digest = false`。若退回 v0.6，`add: true` 的證據行會被當成取代，這些告警顯示的證據會不完整。
