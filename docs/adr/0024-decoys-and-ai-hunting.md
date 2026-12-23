# ADR 0024: Decoys and AI threat hunting / 誘餌與 AI 威脅狩獵

Status: accepted, 2026-12-03

## English

**Why.** Rules catch what someone thought to write a rule for. Two cheap ways to see the rest: decoys, which no legitimate user touches, so any touch is high signal with almost no false positives; and hunts, where the investigation agent looks for an activity described in plain words before anyone writes a rule for it.

**Decoys.** `[decoys]` lists values with a kind: `text` (a credential, token, path, table or URL, matched anywhere in `raw_data`, `message` or the URL), `ip` (source or destination address), `user` (the event's user) and `host` (the event's host, or anywhere in `raw_data` or the URL, which covers DNS queries). Each becomes a managed alert rule (origin `decoy:<name>`, id derived from the name, critical, every 60 s, 300 s throttle by default) that runs over every source. It is plain SQL in the same scheduler as Sigma rules, so the first alert never depends on a model. Matching ignores case, like Sigma. A text value needs at least 8 characters, since a short one matches ordinary logs. A bad decoy stops the server instead of being skipped: a decoy that silently never fires looks exactly like a quiet network.

*Rejected:* a separate matcher on the ingest path (faster, but a second detection engine to keep correct, and it would bypass the scheduler's windows, throttling and catch-up); Sigma keyword rules (they need a log source, and a decoy must match every source).

*Known limits.* Decoy values are visible to every account that can read alert rules, and alerts may be sent to the AI provider, so decoys must be worthless elsewhere. A scanner or backup tool that reads where a decoy is planted sets it off; plant them where only an intruder looks. An `ip` decoy only sees events whose parser fills the endpoint columns.

**Hunting.** `[[hunting.hunts]]` gives a name, a hypothesis, `every_hours` (0 means only on request), `lookback_hours` (at most the query time limit) and a severity of `low` or `medium`. A new investigator role, the threat hunter, gets the hypothesis as its task outside the data markers, because it comes from the SOC's own staff, not from logs; everything it reads from the store stays fenced data, as in every investigation. The hunter's report is a lead, never a decision:

- rust-soc (not the model) files a lead only when the hunter finished with a true positive and at least one finding is verified (each cited id was shown to it and is in the store);
- the lead is an alert (`rule_id` `hunt:<name>`) whose rows are the cited events' stored facts, with columns named like event columns, so triage, grouping and cases treat it like any alert; values that hold text written to instruct an AI are withheld, and no model text goes into the alert; the report is a note, marked as model output so a later investigation leaves it out of its brief;
- a lead is at most medium and has no channels: it pages only if automatic triage, with its own citation and relation checks, escalates it;
- events already in an earlier lead of the same hunt are left out, and a lead with none left is not filed.

Scheduled hunts run one per minute check, the one that waited longest first, under `per_hour` (default 2) and never in the last free investigation slot; the last run of each hunt is kept in `hunts.json`, so a restart does not rerun every hunt. Analysts run a hunt with `POST /api/v1/hunts/{name}/run`, counted against their own limit.

*Risks.* An attacker who knows a hunt exists can write log lines that steer the hunter. The worst outcomes are a missed lead (no worse than no hunt) or noise: a lead needs verified citations of stored events, is capped at medium and at 20 events, and still has to pass triage before anything pages. Hunts send log data to the provider and cost requests, so they are off until configured.

**Also in this step.** The program-start building block (`linux_process_start`) counts only EXECVE records, so file watches with an `exe=` field no longer feed `linux_command_burst`. A new auditd watch rule (`linux_ssh_key_file_written`) sees `authorized_keys` opened for writing under key `rust-soc-persist`, which catches a shell builtin `echo >> authorized_keys` that starts no program. The command rule for `authorized_keys` now needs a write (redirection, `tee`, `cp`, `mv`, `sed -i`, ...), so `2>/dev/null` or `scp` no longer match, and the webhook rule names the real OAST domains instead of any word ending in `oast.`. One failed delivery pass of an escalation notice counts one attempt however many channels failed.

**Review (Codex, 4 High, 26 Medium, 5 Low).** Fixed on this PR:
- *Decoys:* each run looks back as far as the query limit (`max_range_days`), so a smaller limit no longer fails startup; every decoy is checked (channels, SQL) before the sync changes anything; decoys cannot be switched off through the API, and one switched off earlier is switched back on at startup; no throttle by default, since held-back alerts are not written to the history; IPv6 decoys match short and long spellings and dedupe by address; `user` also matches the audit record's target account (`acct`); `host` matches whole names only; `text` also matches the JSON-escaped form; values may not contain `$` (the scheduler fills `$window_start`).
- *Hunting:* no lead when the hunter read text written to instruct an AI (the run is marked for review); only cited events inside the hunt's time range count, and the replay SQL bounds both ends; one lead is filed at a time, so two runs cannot file one event twice; `per_hour = 0` means on request only; `steps` is 1 to 20 and every investigation is capped at 20 queries; a hunter's benign verdict stands; an unfinished run is retried after an hour; the state file is written through a new 0600 temporary file, synced, and a damaged one is logged, with retired hunts dropped.
- *Ingest and rules:* an HTTP body that starts with `[` but is not one JSON array is read as lines (UFW lines were dead-lettered); auditd events carry every PATH name in `names`, and the key-file rule matches any of them, exact basename, successful calls only, without chmod/chown/xattr; the authorized_keys command rule needs the file as the write's destination; the VPC scan groups by account and source; mappings can require a record field (`where`), which keeps Zeek services apart by `_path`; pgaudit reads only a `LOG` message that starts with `AUDIT: `, needs numeric ids, and does not read zone names as UTC; a failed closure check retries a notice instead of dropping it.

*Left, with reasons.* Multi-line pgaudit statements need multi-line framing in the agent (documented). Records forwarded one by one through syslog cannot be joined into one audit event (documented: use the agent). A lead's dedupe memory is the last 200 leads of the hunt. A notice can still be sent twice if the process stops between the send and the save; the notice id (`<alert>:escalated`) is stable, so receivers can drop repeats. Netfilter flags, finer OCSF activities for database writes, and keeping a lead's report if the note write fails are smaller follow-ups.

*Update (2026-12-22):* a decoy cannot be put in test mode either (test mode notifies no one and opens no case), and one that an earlier version put there goes back to live at the next start.

## 繁體中文

**為什麼。** 規則只能抓到有人想到要寫規則的東西。看見其餘部分有兩種低成本方法：誘餌，正常使用者不會碰，所以任何觸碰都是高訊號、幾乎沒有誤報；以及狩獵，由調查代理在有人寫出規則之前，就依白話描述的活動去搜尋。

**誘餌。** `[decoys]` 列出帶種類的值：`text`（憑證、權杖、路徑、資料表或 URL，在 `raw_data`、`message` 或 URL 中任何位置比對）、`ip`（來源或目的位址）、`user`（事件的使用者）和 `host`（事件的主機，或 `raw_data`、URL 中任何位置，涵蓋 DNS 查詢）。每個誘餌成為一條受管理的告警規則（origin 為 `decoy:<名稱>`，ID 由名稱產生，預設 critical、每 60 秒、節流 300 秒），對所有來源執行。它是與 Sigma 規則共用排程器的單純 SQL，因此首次告警從不依賴模型。比對與 Sigma 一樣不分大小寫。文字值至少要 8 個字元，太短會比對到一般日誌。有問題的誘餌會讓伺服器停止啟動，而不是被略過：靜靜地永遠不觸發的誘餌，看起來就跟平靜的網路一模一樣。

*未採用：* 在匯入路徑上另做比對器（較快，但要多維護一套偵測引擎，而且會繞過排程器的視窗、節流與補跑）；Sigma 關鍵字規則（需要日誌來源，而誘餌必須比對所有來源）。

*已知限制。* 能讀取告警規則的帳號都看得到誘餌值，告警也可能送給 AI 服務商，因此誘餌在別處必須毫無價值。會讀取誘餌放置處的掃描或備份工具會觸發它；請放在只有入侵者才會看的地方。`ip` 誘餌只看得到解析器有填端點欄位的事件。

**狩獵。** `[[hunting.hunts]]` 提供名稱、假設、`every_hours`（0 表示只在要求時執行）、`lookback_hours`（不超過查詢時間上限）和嚴重度 `low` 或 `medium`。新的調查角色「威脅狩獵者」把假設當成任務，放在資料標記之外，因為它來自 SOC 自己的人員而非日誌；它從儲存中讀到的一切仍是被隔離的資料，與所有調查相同。狩獵者的報告只是線索，絕非決定：

- 只有在狩獵者以真實威脅結束、且至少一項發現已核驗（每個引用的 ID 都曾出示給它且存在於儲存中）時，rust-soc（而非模型）才建立線索；
- 線索是一條告警（`rule_id` 為 `hunt:<名稱>`），資料列是所引用事件的儲存內容，欄位名稱與事件欄位相同，因此研判、分組與案件都把它當一般告警處理；含有試圖向 AI 下指令文字的值會被隱藏，告警中不放任何模型文字；報告作為備註，並標記為模型輸出，之後的調查會把它排除在簡報之外；
- 線索最高為 medium 且沒有通知頻道：只有自動研判以自己的引用與關聯檢查決定升級時才會發出通知；
- 同一狩獵先前線索中已有的事件會被略過，沒有剩餘事件的線索不會建立。

排程的狩獵每分鐘檢查一次、每次執行一個（等最久的優先），受 `per_hour`（預設 2）限制，且絕不占用最後一個空閒的調查名額；每個狩獵最後一次執行記錄在 `hunts.json`，重啟不會讓所有狩獵重跑。分析師可用 `POST /api/v1/hunts/{name}/run` 執行狩獵，計入自己的額度。

*風險。* 知道有狩獵存在的攻擊者可以寫入日誌來誘導狩獵者。最壞的結果是漏掉線索（不比沒有狩獵更糟）或產生雜訊：線索需要對已儲存事件的已核驗引用，最高為 medium、最多 20 個事件，而且仍須通過研判才會發出通知。狩獵會把日誌資料送給服務商並產生請求費用，因此在設定前預設關閉。

**本步驟的其他變更。** 程式啟動基礎規則（`linux_process_start`）只計算 EXECVE 記錄，因此帶 `exe=` 欄位的檔案監看不再餵給 `linux_command_burst`。新的 auditd 監看規則（`linux_ssh_key_file_written`）看到以 `rust-soc-persist` 標籤、以寫入方式開啟的 `authorized_keys`，能抓到不啟動任何程式的 shell 內建指令 `echo >> authorized_keys`。`authorized_keys` 的指令規則現在需要寫入動作（重新導向、`tee`、`cp`、`mv`、`sed -i` 等），因此 `2>/dev/null` 或 `scp` 不再誤中；webhook 規則改列出真正的 OAST 網域，而不是任何以 `oast.` 結尾的字。升級通知的一輪傳送失敗，不論幾個頻道失敗，都只算一次嘗試。

**審查（Codex：4 高、26 中、5 低）。** 本 PR 已修正：
- *誘餌：* 每次執行依查詢上限（`max_range_days`）回溯，較小的上限不再導致無法啟動；同步前先檢查每個誘餌（頻道、SQL），不會改到一半；誘餌無法透過 API 停用，先前被停用的會在啟動時重新啟用；預設不節流，因為被節流的告警不會寫入歷史；IPv6 誘餌比對長短寫法並以位址去重；`user` 也比對稽核記錄的目標帳號（`acct`）；`host` 只比對完整名稱；`text` 也比對 JSON 跳脫形式；值不可含 `$`（排程器會填入 `$window_start`）。
- *狩獵：* 狩獵者讀到試圖向 AI 下指令的文字時不建立線索（該次執行標記為需審閱）；只計入狩獵時間範圍內的引用事件，重跑 SQL 限定兩端；同一時間只建立一條線索，兩次執行不會重複建立同一事件；`per_hour = 0` 表示只在要求時執行；`steps` 為 1 至 20，每次調查最多 20 個查詢；狩獵者的「正常」結論保留；未完成的執行一小時後重試；狀態檔經由新建的 0600 暫存檔寫入並同步，損壞時會記錄，已移除的狩獵會被清掉。
- *匯入與規則：* 以 `[` 開頭但不是 JSON 陣列的 HTTP 內容改按行讀取（原本 UFW 記錄會進死信）；auditd 事件以 `names` 帶出所有 PATH 名稱，金鑰檔規則比對其中任一個、只比對確切檔名、只看成功的呼叫，並排除 chmod/chown/xattr；authorized_keys 指令規則要求該檔是寫入的目的地；VPC 掃描依帳號與來源分組；對應可要求記錄欄位（`where`），讓 Zeek 服務以 `_path` 區分；pgaudit 只讀取以 `AUDIT: ` 開頭的 `LOG` 訊息、要求數字 ID，且不把時區名稱當成 UTC；結案檢查失敗時通知會重試而不是被放棄。

*保留項目與原因。* 跨行的 pgaudit 語句需要代理支援多行框架（已記錄於文件）。經 syslog 逐筆轉送的記錄無法合成一個稽核事件（已記錄：請用代理）。線索去重只記得該狩獵最近 200 條線索。若程序在送出與儲存之間停止，通知仍可能送兩次；通知 ID（`<告警>:escalated`）是固定的，接收端可以去重。Netfilter 旗標、資料庫寫入的更細 OCSF 活動，以及備註寫入失敗時保留線索報告，屬於較小的後續工作。

*更新（2026-12-22）：* 誘餌也不能改為測試模式（測試模式不會通知任何人，也不會建立案件）；先前版本改為測試模式的誘餌，會在下次啟動時恢復為正式模式。
