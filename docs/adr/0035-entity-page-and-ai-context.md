# ADR 0035: Entity page and AI context / 實體頁面與 AI 情境

Status: accepted, 2026-12-19 (v0.7, part 5 of "entity context")

## English

**Why.** Parts 1 to 4 gave every alert an entity (ADR 0031), an inventory record (ADR 0033) and threat-intel hits (ADR 0034), but each fact sits on its own page. An analyst who opens an alert about `host:web01` asks the same questions every time: what is this machine and how much does it matter, is anything it talks to known bad, what else fired about it this week, is there a case already, and what does it normally do. Splunk ES (asset and identity investigator), Elastic (entity analytics) and Sentinel (entity pages) all answer them on one page. The AI investigators asked the same questions with queries, one tool call each, and sometimes did not ask at all.

**What.**

- **API.** `GET /api/v1/entities/{kind}/{value}` (viewer; kinds `host`, `user`, `ip`, `session`; hosts, users and addresses compare without case) returns:
  - `inventory`: the asset or identity record that matches (short host names and the most specific address range, as alerts use it);
  - `intel`: the feeds that list an address (ADR 0034);
  - `alerts_24h`, `alerts_7d` and the 20 newest `alerts` whose `entity` is this one, read from the newest 5,000 alerts in the history (`alerts_limited` is true, and the page says "at least", when those do not reach back 7 days);
  - `open_cases` and up to 20 `cases` that name it, open ones first, with their priority;
  - `activity`, from the events of the last 7 days: counts for 24 hours and 7 days, first and last seen, and the five users, hosts, addresses and log sources most often seen with it (`GROUP BY` queries on `device_hostname`, `actor_user_name`, `src_endpoint_ip`/`dst_endpoint_ip`). A failed query gives `activity_error` and the rest of the page still shows. Sessions have no activity block: no column holds them across sources.
- **Web page.** `#entity/host:web01` shows the same facts, a "Search in Discover" button, "Seen with" links to the related entities' pages, and tables of the alerts and cases that open them. The entity chip on alerts and cases (host, user, address) now opens this page; sessions and other subjects still open Discover.
- **AI context.** Alert and case investigations and automatic triage get an "Entity facts" section in their brief: importance and role, threat-intel listings, other alerts in the last 7 days (count and rule names) and open cases (priority and title), for up to five entities (the alert's or the case's entities; sessions skipped), leaving out the alert or case being investigated (a case is not listed as an open case of its own entities). The history and the cases are read once per brief. Owners are left out: they can name people, and the model does not need them to judge an alert. The section is marked as coming from logs, so the injection defences (ADR 0018) treat names in it as data. The facts are read from memory and the history, so they add no query to an investigation.

**Not included.** Geo and ASN from an operator's MMDB file (DB-IP Lite needs attribution; a later small PR). Matching intel in pipes and Sigma (`| intel`, an `intel` modifier) and TAXII collection polling. A timeline chart of the entity's events. Risk scores per entity (parked with the RBA work). Entities that are not host, user, address or session (processes, files, URLs).

**Compatibility.** Additive: a new route and page, a longer AI brief (a few hundred characters at most). `AutoTriage::with_entities` for library users.

## 繁體中文

**為什麼。** 第 1 到 4 部分讓每則告警都有實體（ADR 0031）、清冊記錄（ADR 0033）與威脅情資命中（ADR 0034），但這些事實分散在不同頁面。分析師打開關於 `host:web01` 的告警時，每次都問同樣的問題：這台機器是什麼、有多重要、它連線的對象是否已知惡意、這週還有哪些告警與它有關、是否已有案件、它平常做什麼。Splunk ES（資產與身份調查器）、Elastic（實體分析）與 Sentinel（實體頁面）都在一個頁面回答這些問題。AI 調查員則用查詢逐一詢問，每個問題一次工具呼叫，有時甚至沒問。

**內容。**

- **API。** `GET /api/v1/entities/{kind}/{value}`（檢視者；種類 `host`、`user`、`ip`、`session`；主機、使用者與位址比較時不分大小寫）回傳：
  - `inventory`：符合的資產或身份記錄（主機短名稱與最精確的位址範圍，與告警的比對方式相同）；
  - `intel`：列出該位址的情資來源（ADR 0034）；
  - `alerts_24h`、`alerts_7d` 與 `entity` 為此實體的最新 20 則 `alerts`，從歷史中最新的 5,000 則告警讀取（這些告警未涵蓋完整 7 天時 `alerts_limited` 為 true，頁面標示「至少」）；
  - `open_cases` 與最多 20 個提到它的 `cases`，未結案件在前，含優先級；
  - `activity`，來自最近 7 天的事件：24 小時與 7 天的筆數、首次與最後出現時間，以及最常一同出現的五個使用者、主機、位址與日誌來源（對 `device_hostname`、`actor_user_name`、`src_endpoint_ip`/`dst_endpoint_ip` 的 `GROUP BY` 查詢）。查詢失敗時回傳 `activity_error`，頁面其餘部分照常顯示。工作階段沒有活動區塊：沒有跨來源記錄它的欄位。
- **網頁。** `#entity/host:web01` 顯示同樣的事實、「在日誌瀏覽中搜尋」按鈕、連到相關實體頁面的「一同出現」，以及可點開的告警與案件表格。告警與案件上的實體標籤（主機、使用者、位址）現在開啟此頁；工作階段與其他對象仍開啟日誌瀏覽。
- **AI 情境。** 告警與案件調查以及自動研判的簡報新增「實體事實」一節：重要性與角色、威脅情資列名、最近 7 天的其他告警（數量與規則名稱）與未結案件（優先級與標題），最多五個實體（告警或案件的實體；略過工作階段），並排除正在調查的告警或案件本身（案件不會列為其自身實體的未結案件）。每份簡報只讀取一次歷史與案件。不包含負責人：負責人可能指名個人，而模型判斷告警不需要這項資訊。此節標示為來自日誌，因此提示注入防護（ADR 0018）把其中的名稱當作資料。這些事實從記憶體與歷史讀取，不會讓調查多出查詢。

**不包含。** 從管理者提供的 MMDB 檔案取得地理位置與 ASN（DB-IP Lite 需要標示出處；之後的小型 PR）。在管道搜尋與 Sigma 中比對情資（`| intel`、`intel` 修飾詞）與 TAXII 集合輪詢。實體事件的時間軸圖表。每個實體的風險分數（隨 RBA 工作暫緩）。主機、使用者、位址與工作階段以外的實體（程序、檔案、URL）。

**相容性。** 純新增：新路由與頁面，AI 簡報稍長（最多數百個字元）。程式庫使用者可用 `AutoTriage::with_entities`。
