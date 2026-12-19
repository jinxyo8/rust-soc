# ADR 0036: ATT&CK coverage and rule metadata / ATT&CK 覆蓋率與規則中繼資料

Status: accepted, 2026-12-19 (v0.8 detection engineering, spec 1)

## English

**Why.** Every commercial SIEM (Splunk ES Security Content, Sentinel's MITRE page, Elastic's coverage view, Google SecOps curated detections) answers "which attacker techniques can we see, and which are we blind to?". rust-soc's Sigma rules already carry `attack.*` tags, but `AlertRule` dropped them, so alerts, cases and the UI never knew a technique, and nobody could tell that a rule existed but watched a log source that sends nothing.

**What.**

- **A pinned matrix.** `content/attack/enterprise-attack.json` holds ATT&CK Enterprise (v20.1 now): tactics in matrix order, every live technique and sub-technique with its tactics, the techniques MITRE revoked with the one that replaced each (`revoked`), and tactics older releases had (`tactic_aliases`: v20 split Defense Evasion into Stealth and Defense Impairment). `scripts/attack/gen_matrix.py` builds it from MITRE's STIX bundle and records the bundle's SHA-256; the file carries the attribution MITRE's terms of use ask for. A new crate, `soc-attack`, reads it, parses tags and works out coverage, and has no other rust-soc dependency.
- **Rule metadata.** `AlertRule` and `ManagedRule` gain `attack` (technique ids such as `T1059.004` and tactic names such as `persistence`), `tags` (free text; a Sigma rule's tags as written) and `source_types`. `RuleInput` takes `attack` and `tags`; references are checked (`attack.t1059.004`, `t1059.004` and `T1059.004` all become `T1059.004`; group and software ids such as `attack.g0007` are not references). All are `#[serde(default)]` and left out when empty, so `alert_rules.json` written by 0.6 loads unchanged. A Sigma rule's `source_types` come from its log source through the mappings; a correlation takes the union of its own and its base rules' references and sources; a custom rule's sources are the `source_type = '…'` and `source_type IN (…)` literals in its SQL, and none means "any source". A changed tag counts as a rule change at the next sync.
- **On alerts.** Each fired alert copies the rule's `attack` (a digest has the union of its alerts'). Cases keep it per alert (`CaseAlert.attack`), and email, Slack and Telegram text show an `ATT&CK:` line. The webhook payload gains the `attack` field (left out when empty).
- **Coverage.** `GET /api/v1/coverage?days=30` (viewer) returns every technique and sub-technique with its rules, their log sources and newest event, alerts and true positives in the window (from the alert history, as `/alerts/volume` counts them), and a level: **covered** (an enabled rule whose log source sent an event in the last 7 days), **blind** (rules exist, but each is disabled or its sources sent nothing), **none**. A technique's `rollup` is the best of itself and its sub-techniques. Tactics get counts and the rules tagged with only the tactic. A rule tagged with a revoked id counts for its replacement (`tagged_as` says so). Rules with no technique and references the matrix does not know are listed. Whether a source is live is one checked query: `SELECT source_type, max(received_time) … GROUP BY source_type` over 8 days of `time`.
- **Navigator.** `GET /api/v1/coverage/navigator` downloads an ATT&CK Navigator layer (format 4.5, scores 2/1/0, rule names in the comment). `soc_attack::navigator::check_layer` checks a layer against the format's property table (MITRE publishes no JSON schema); the tests run it on the bundled matrix.
- **UI.** A Coverage page: tactics as columns, techniques as cells coloured by rollup level, a count of rules; filters for techniques with rules and blind spots, a search, the days of alerts, and the Navigator download. A technique shows its rules (live, disabled or silent source, with its sources and last event), alerts (linked to the Alerts page), true positives and sub-techniques. ATT&CK chips appear on the rule, alert and case pages and open the technique.
- **Tested by replay.** `soc-server harness caldera` records, per technique its steps used, how many steps ran and how many an alert detected (`Scorecard::techniques`) in `coverage_replays.json` in the data folder; a later run replaces the techniques it tested. Coverage adds `replay` to those techniques, the page marks a cell `R` when a replay detected it (or one of its sub-techniques), and the Navigator layer adds it to the technique's metadata. (Borrowed from draft #118, which built the same spec in parallel.)
- **Bundled rules.** Every bundled rule that alerts on its own names a technique, except the Wazuh passthrough, whose alerts carry Wazuh's own ids; a test keeps it so, and another checks that every `attack.*` tag in the pack resolves in the pinned matrix.

**Decisions.**

- Sigma tags stay as written; old ids (T1562, T1070.002) are mapped at coverage time rather than rewritten, so rules shared with the Sigma community keep their tags.
- "Covered" needs events, not only an enabled rule: a rule over a silent source is the blind spot that matters most.
- Seven days decide liveness (fixed in this version); the alert window is 1 to 90 days, like `/alerts/volume`.
- A custom rule whose SQL names no `source_type` counts as live while any source sends events.

**Not included.** Replays run by the CI tests (they have no data folder) do not record coverage; data components and detection strategies (ATT&CK's newer detection model); Mobile and ICS matrices; per-platform filtering; showing rule tags as their own column in the rules table.

**Compatibility.** Additive. New fields on rules, alerts and case alerts (left out when empty), two read routes, a page, and the `soc-attack` crate. Old rule and case files load unchanged; managed Sigma rules are updated once at the next start to add their tags and sources.

## 繁體中文

**為什麼。** 每個商用 SIEM（Splunk ES 安全內容、Sentinel 的 MITRE 頁面、Elastic 覆蓋率檢視、Google SecOps 精選偵測）都能回答「我們看得到哪些攻擊技術，又對哪些是盲的？」。rust-soc 的 Sigma 規則本來就有 `attack.*` 標籤，但 `AlertRule` 把它們丟掉了，所以告警、案件與介面都不知道技術，也沒人能看出某條規則雖然存在，但監看的日誌來源根本沒有事件。

**內容。**

- **固定版本的矩陣。** `content/attack/enterprise-attack.json` 收錄 ATT&CK Enterprise（目前 v20.1）：依矩陣順序排列的戰術、每個仍有效的技術與子技術及其戰術、MITRE 已撤銷的技術與取代者（`revoked`），以及舊版才有的戰術（`tactic_aliases`：v20 把 Defense Evasion 拆成 Stealth 與 Defense Impairment）。`scripts/attack/gen_matrix.py` 由 MITRE 的 STIX 檔產生它並記錄來源檔的 SHA-256；檔案附有 MITRE 使用條款要求的出處聲明。新的 `soc-attack` crate 負責讀取矩陣、解析標籤與計算覆蓋率，不依賴其他 rust-soc crate。
- **規則中繼資料。** `AlertRule` 與 `ManagedRule` 新增 `attack`（技術編號如 `T1059.004`、戰術名稱如 `persistence`）、`tags`（自由文字；Sigma 規則原樣的標籤）與 `source_types`。`RuleInput` 接受 `attack` 與 `tags` 並加以檢查（`attack.t1059.004`、`t1059.004`、`T1059.004` 都會變成 `T1059.004`；`attack.g0007` 這類組織與軟體編號不算）。全部為 `#[serde(default)]` 且空值不輸出，所以 0.6 寫的 `alert_rules.json` 可直接讀取。Sigma 規則的 `source_types` 由日誌來源經對應表得出；關聯規則取自身與基礎規則的聯集；自訂規則取 SQL 中 `source_type = '…'` 與 `source_type IN (…)` 的字面值，沒有則代表「任何來源」。標籤變更會在下次同步時視為規則變更。
- **告警上。** 每則告警複製規則的 `attack`（彙整通知取其所有告警的聯集）。案件為每則告警保存（`CaseAlert.attack`），電子郵件、Slack 與 Telegram 文字顯示 `ATT&CK:` 一行。Webhook 內容新增 `attack` 欄位（空值不輸出）。
- **覆蓋率。** `GET /api/v1/coverage?days=30`（檢視者可讀）回傳每個技術與子技術的規則、規則的日誌來源與最新事件、時間窗內的告警與確認為真數（取自告警歷史，與 `/alerts/volume` 相同算法），以及等級：**已覆蓋**（已啟用、且日誌來源近 7 天有事件的規則）、**盲點**（有規則，但都已停用或來源無事件）、**無規則**。技術的 `rollup` 取其本身與子技術的最佳等級。戰術附有計數與只標戰術的規則。標記已撤銷編號的規則會算到取代者（以 `tagged_as` 說明）。沒有技術的規則與矩陣不認得的標記會列出。來源是否運作中由一個經檢查的查詢決定：在 8 天的 `time` 範圍內 `SELECT source_type, max(received_time) … GROUP BY source_type`。
- **Navigator。** `GET /api/v1/coverage/navigator` 下載 ATT&CK Navigator 圖層（格式 4.5，分數 2/1/0，註解列出規則名稱）。`soc_attack::navigator::check_layer` 依格式的屬性表檢查圖層（MITRE 未發布 JSON schema）；測試對隨附矩陣執行它。
- **介面。** 新的「覆蓋率」頁：戰術為欄、技術為格，依 rollup 等級著色並顯示規則數；可篩選有規則的技術與盲點、搜尋、選擇告警天數，並下載 Navigator 圖層。點選技術會顯示其規則（運作中、已停用或來源無事件，含來源與最新事件）、告警（連到告警頁）、確認為真數與子技術。規則、告警與案件頁顯示 ATT&CK 標籤，點擊即開啟該技術。
- **已由重播測試。** `soc-server harness caldera` 依步驟使用的每個技術，把執行的步驟數與被告警偵測的步驟數（`Scorecard::techniques`）記錄在資料目錄的 `coverage_replays.json`；之後的執行會取代它測試過的技術。覆蓋率在這些技術加上 `replay`，頁面在重播偵測到該技術（或其子技術）時於格子標示 `R`，Navigator 圖層也加入技術的中繼資料。（參考同時實作此規格的草稿 #118。）
- **隨附規則。** 每條會自行告警的隨附規則都標有技術，Wazuh 轉送規則除外（其告警帶有 Wazuh 自己的編號）；有測試維持這點，另一個測試檢查規則包中每個 `attack.*` 標籤都能在固定版本的矩陣中解析。

**決定。**

- Sigma 標籤保持原樣；舊編號（T1562、T1070.002）在計算覆蓋率時對應，不改寫檔案，與 Sigma 社群共享的規則保有原標籤。
- 「已覆蓋」需要有事件，而不只是規則已啟用：監看無事件來源的規則才是最需要知道的盲點。
- 以 7 天判斷來源是否運作中（本版固定）；告警時間窗為 1 到 90 天，與 `/alerts/volume` 相同。
- SQL 未指定 `source_type` 的自訂規則，只要任何來源有事件就算運作中。

**不包含。** CI 測試中的重播（沒有資料目錄）不記錄覆蓋率；資料元件與偵測策略（ATT&CK 較新的偵測模型）；Mobile 與 ICS 矩陣；依平台篩選；在規則表格中另設標籤欄。

**相容性。** 純新增。規則、告警與案件告警新增欄位（空值不輸出）、兩條讀取路由、一個頁面與 `soc-attack` crate。舊的規則與案件檔可直接讀取；受管 Sigma 規則會在下次啟動時更新一次，加入標籤與來源。
