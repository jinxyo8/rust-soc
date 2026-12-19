# ADR 0038: First-seen rules (new terms) / 首次出現規則（new terms）

Status: accepted, 2026-12-19 (build spec 3, "first-seen behaviour rules")

## English

**Why.** Many intrusions are made of ordinary actions done by the wrong identity or on the wrong host: an IAM change by a role that never touched IAM, a first sudo by a user on a host, an SSH login from an address a user never used. A rule that matches the action alerts every day on the people who do it legitimately; a threshold misses the single action that matters. Elastic's "new terms" rule and Google SecOps' first-seen detections answer this by alerting only the first time a value (or a combination) appears within a history window. rust-soc had no memory of what each rule had seen.

**What.**

- **Rule kind.** `AlertRule.new_terms` (also `RuleInput` and `ManagedRule`): `fields`, the result columns that make the key (one to five, such as `actor_user_name` and `api_operation`), and `history_days` (default 30, at most `[query] max_range_days` minus one). Of the rows a run's query returns, only those whose key was not seen in the history window count; the rest of the rule (threshold, one alert per entity, throttle, test mode, digests) works as before. A row whose key fields are all empty is left out. Correlations cannot be first-seen rules, and the rule's SQL must use `$window_start` and `$window_end`, so each event is seen once.
- **Sigma.** Sigma has no such modifier, so rules say it in a rust-soc extension outside the Sigma namespace: `x-rust-soc: { new_terms: { fields: [userIdentity.arn], history_days: 30 } }`, applied after the detection matches. The fields are Sigma field names, translated through the same mappings as the detection (a column, or the original record for JSON log types) and selected as extra columns named `term_<field>` (`term_useridentity_arn`). The rule's SQL reaches back `history_days + 1` days (so the warm-up can read it) and each run still reads only a week before its window. Other tools ignore `x-` keys, so the files stay valid Sigma.
- **The store.** `TermStore` in soc-detect keeps, per rule, a hash of each key (SHA-256 of the field names and values, first 8 bytes) with when it was first and last seen, in memory and in an append-only journal `first_seen.jsonl` in the data folder. A key seen again is written again only once an hour. At start, and when the journal has grown to twice what it holds, it is rewritten without keys older than their rule's history; a rule keeps at most 200,000 keys (the least recently seen go first). Keys are remembered only after the run that saw them is saved, so a run repeated after a failure finds them new again. Changing a rule's fields, or deleting the rule, forgets its keys. The spec suggested redb or a GreptimeDB table; a journal needs no new dependency and is enough for the key counts a single node sees. It sits behind the `TermStore` type, so it can be replaced.
- **Warm-up.** Before a first-seen rule's first window, it reads the `history_days` before that window, a day at a time (an hour, then five minutes, where a day holds more rows than one query returns), and remembers every key, so day one does not alert on everything that already existed. The warm-up runs inside that first run, so no alert can come before it ends; the spec's "test mode until the fill ends" is met without switching modes. A warm-up that fails leaves the window where it was and is tried again on the next run. The state shows `terms_from`, where the warm-up ended; the Rules page shows "Warming up" until then, and the key count after.
- **Severity.** When the inventory (ADR 0033) marks the alert's host or user as high or critical importance, a first-seen alert is raised one severity level.
- **Starter rules** (all `experimental`): AWS, first IAM change by a principal (`userIdentity.arn`) and first access key in an account (`recipientAccountId`); Google Cloud, first service account key in a project (`resource.labels.project_id`); Linux, first sudo by a user on a host (`device_hostname`, `user`; the syslog parser now names the user of sudo lines), first program run from /tmp, /var/tmp or /dev/shm on a host (`ComputerName`, `Image`) and first SSH login from a source address for a user (`user`, `src_endpoint_ip`). First console sign-in from a new ASN was left out: rust-soc has no ASN enrichment yet.
- **Retrohunts** (ADR 0037) of a first-seen rule do their own warm-up on their own clock, with a memory of their own.

**Not included.** ASN enrichment. A first-seen rule on a correlation. Showing which keys a rule knows (only how many). The spec's "done when" (a week on the lab server with the noise read from the Rules page) needs a deployment, which stays with jhin.

## 中文

**為什麼。** 許多入侵是由錯誤的身分或在錯誤的主機上做的普通動作組成：從沒碰過 IAM 的角色修改了 IAM、使用者第一次在某台主機上使用 sudo、使用者從沒用過的位址以 SSH 登入。比對動作本身的規則每天都會對合法執行的人告警；門檻則會漏掉那唯一重要的一次。Elastic 的「new terms」規則與 Google SecOps 的首次出現偵測，都只在某個值（或值的組合）在歷史期間內第一次出現時告警。rust-soc 過去沒有記住規則見過什麼的能力。

**做了什麼。**

- **規則種類。** `AlertRule.new_terms`（`RuleInput` 與 `ManagedRule` 亦同）：`fields` 為組成鍵的結果欄位（一到五個，例如 `actor_user_name` 與 `api_operation`），`history_days` 預設 30，最多為 `[query] max_range_days` 減一。每次執行的查詢結果中，只有鍵在歷史期間內未出現過的列才算數；規則的其餘部分（門檻、每個實體一則告警、抑制、測試模式、彙整通知）照舊。鍵欄位全為空的列不計。關聯規則不能是首次出現規則，且規則 SQL 必須使用 `$window_start` 與 `$window_end`，讓每個事件只被看到一次。
- **Sigma。** Sigma 沒有這種修飾詞，因此規則以 Sigma 命名空間之外的 rust-soc 擴充來表達：`x-rust-soc: { new_terms: { fields: [userIdentity.arn], history_days: 30 } }`，在偵測條件比對之後套用。欄位為 Sigma 欄位名稱，透過與偵測相同的對應轉換（欄位，或 JSON 日誌類型的原始記錄），並以 `term_<欄位>`（如 `term_useridentity_arn`）作為額外欄位選出。規則 SQL 往回涵蓋 `history_days + 1` 天（讓學習期能讀取），而每次執行仍只讀取其時間窗前一週。其他工具會忽略 `x-` 開頭的鍵，因此檔案仍是有效的 Sigma。
- **儲存。** soc-detect 的 `TermStore` 為每條規則保存每個鍵的雜湊（欄位名稱與值的 SHA-256 前 8 位元組）及首次、最後出現時間，存於記憶體與資料夾中只追加的 `first_seen.jsonl`。再次出現的鍵每小時最多寫入一次。啟動時，以及日誌長到所存內容的兩倍時，會重寫並丟棄超過規則歷史天數的鍵；每條規則最多保留 200,000 個鍵（最久未見的先丟）。只有在看到鍵的那次執行儲存成功後才記住鍵，因此失敗後重跑的執行會再次把它們視為新鍵。修改規則的欄位或刪除規則會忘記其鍵。規格建議使用 redb 或 GreptimeDB 資料表；日誌檔不需要新的相依套件，且足以應付單一節點的鍵數量，並隱藏在 `TermStore` 型別後，日後可替換。
- **學習期。** 首次出現規則的第一個時間窗之前，會讀取該時間窗之前 `history_days` 天的資料（每次一天；一天的列數超過單次查詢上限時改為每小時，再不行則每五分鐘），記住所有鍵，因此第一天不會對既有的一切告警。學習期在第一次執行內完成，因此學習結束前不可能產生告警；規格中「填充結束前以測試模式執行」不需切換模式即已達成。學習失敗時時間窗不動，下次執行再試。狀態中的 `terms_from` 表示學習期結束的時間點；在此之前規則頁面顯示「學習中」，之後顯示鍵的數量。
- **嚴重級別。** 清冊（ADR 0033）將告警的主機或使用者標為高或關鍵重要性時，首次出現告警的嚴重級別提高一級。
- **入門規則**（皆為 `experimental`）：AWS，主體第一次修改 IAM（`userIdentity.arn`）與帳號內第一次建立存取金鑰（`recipientAccountId`）；Google Cloud，專案內第一次建立服務帳號金鑰（`resource.labels.project_id`）；Linux，使用者第一次在主機上使用 sudo（`device_hostname`、`user`；syslog 解析器現在會取出 sudo 記錄的使用者）、主機第一次執行 /tmp、/var/tmp 或 /dev/shm 中的程式（`ComputerName`、`Image`），以及使用者第一次從某個來源位址以 SSH 登入（`user`、`src_endpoint_ip`）。「使用者第一次從新的 ASN 登入主控台」未納入：rust-soc 尚無 ASN 擴充資訊。
- 首次出現規則的**回溯搜尋**（ADR 0037）會以自己的時鐘進行自己的學習期，並使用獨立的記憶。

**未包含。** ASN 擴充資訊。關聯規則的首次出現版本。顯示規則記得哪些鍵（目前只顯示數量）。規格的「完成條件」（在實驗室伺服器上執行一週並從規則頁面讀取雜訊）需要部署，仍由 jhin 處理。
