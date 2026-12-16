# ADR 0032: Lists, lookups and CIDR ranges / 清單、查找表與 CIDR 範圍

Status: accepted, 2026-12-16 (v0.7, part 2 of "entity context")

## English

**Why.** Leaving a known range out of rules (an office NAT, a vulnerability scanner) meant copying its addresses into every rule. Sigma's `cidr` was refused (ADR 0007: "refuse what we cannot do exactly"), so a rule could not say "outside our networks" at all, and nothing could add a site or owner to an address. Parts 3 to 5 of v0.7 (assets, threat intel, the entity page) need the same two things: named lists that change without editing rules, and exact range matching on both stores.

**What.**

- **CIDR in one place.** `soc_schema::cidr::condition(field, range)` is the only CIDR-to-SQL code; Sigma, pipes and Discover call it, so they agree. IPv4 is plain SQL: a strict dotted-quad regex (no leading zeros or spaces, as Rust and GreptimeDB parse addresses) and `LIKE` patterns on whole octets (a `/22` is four `a.b.c.%` patterns; `/25` to `/31` compare whole addresses). It needs no store function, so text that is not an address can never fail a query. IPv6 calls `ipv6_in_range(field, 'net/len')` inside `CASE WHEN <ipv6 regex> THEN ... ELSE FALSE END`: GreptimeDB fails the whole query on text that is not an IPv6 address (checked in its v1.3.1 source), and every text the regex accepts parses as one (tested). The local store gets `ipv4_in_range` and `ipv6_in_range` as functions that return NULL instead of failing. Host bits are cleared (`10.1.2.3/8` is `10.0.0.0/8`); a bare address is one host. Not matched: IPv4-mapped IPv6 text (`::ffff:10.0.0.1`) under an IPv4 range, and embedded-IPv4 or zone-id forms under an IPv6 range.
- **Sigma `cidr`.** `src_ip|cidr: [10.0.0.0/8, '2001:db8::/32']` works on both stores (a parity test runs on the local store and, in CI, on GreptimeDB). Combining it with `re`, `contains`, `startswith` or `endswith` is refused.
- **Lists.** A list is a small table: named columns and rows of text, at most 100,000 rows and 32 columns. The first column is its values. Lists come from `[[lists]]` in the config (a file: CSV with a header, a JSON array of values or objects, or one value per line; or inline `values`), read-only on the web and read again within a minute of a file change; or from Settings and `PUT /api/v1/lists/{name}` (admin, audited as `list.create`, `list.replace`, `list.delete`), kept in `lists.json` in the data folder. A config list that cannot be read keeps its last good rows and shows on the health page. `soc-server lists` prints them; `soc-server lists check <file>` reads a file the way the server would.
- **Sigma `expand`.** `%name%` in a value stands for each value of the list (`src_ip|expand|cidr: '%office_nets%'`, `'arn:aws:iam::%accounts%:root'`). List values are Sigma values, so `*` and `?` are wildcards there too. An unknown list or more than 1,000 expanded values makes the rule fail to load, named on the health page. An empty list matches nothing. Exceptions (ADR 0027) can use `expand` too, so one exception can leave an office range out of several rules.
- **Changes reload rules.** Every list change bumps a version; the server waits two seconds for more, then translates the Sigma rules again and syncs them, as at start. A list that a rule or exception names cannot be deleted (409, naming the rules); the check reads the rule files for `%name%`.
- **Pipes and Discover.** `| lookup <list> <column> [as <field>] [output <column> [as <name>], ...]` adds the list's other columns (or the named ones) where `column` equals the field, case-insensitively; the first row of a repeated key wins; no match is NULL. It compiles to one `CASE` per output column, so it runs on both stores; lists used this way hold at most 5,000 rows. An address field compared with a range (`src_ip=10.0.0.0/8`, `dest_ip!=...`, a Discover filter or KQL `src_endpoint_ip:10.0.0.0/8`) matches the range; a quoted value is text. `cidrmatch('10.0.0.0/8', field)` does the same in `where` and `eval`.

**Not included.** A lookup keyed by ranges (address to site by CIDR), lookups in Sigma rules, and `inputlookup`: the asset inventory (part 3) needs range keys and will add them. Threat-intel feeds (part 4) get their own store and in-memory matching, not lists. A CLI that writes lists: config files are the automated route, and a second writer would race the server.

**Compatibility.** Rules that used `cidr` were refused before and now load. A search such as `src_ip=10.0.0.0/8` used to compare text and now matches the range; quote it for the old meaning. `ADR 0007`'s refusal of `cidr` is replaced by this ADR.

## 繁體中文

**為什麼。** 要把已知範圍（辦公室 NAT、弱點掃描器）排除在規則之外，只能把位址複製到每條規則裡。Sigma 的 `cidr` 一直被拒絕（ADR 0007：「做不到精確就拒絕」），所以規則根本無法表達「不在我們的網段內」，也沒有辦法為位址補上站點或負責人。v0.7 的第 3 到 5 部分（資產、威脅情報、實體頁面）都需要同樣兩件事：不必改規則就能變更的具名清單，以及在兩種儲存上都精確的範圍比對。

**內容。**

- **CIDR 只寫一次。** `soc_schema::cidr::condition(field, range)` 是唯一把 CIDR 轉成 SQL 的程式；Sigma、管道搜尋與 Discover 都呼叫它，因此結果一致。IPv4 使用純 SQL：嚴格的點分十進位正規式（不允許前導零或空白，與 Rust 和 GreptimeDB 解析位址的方式相同），再加上以整個八位元組為單位的 `LIKE`（`/22` 是四個 `a.b.c.%`；`/25` 到 `/31` 直接比對完整位址）。不需要任何儲存端函式，所以不是位址的文字永遠不會讓查詢失敗。IPv6 呼叫 `ipv6_in_range(field, 'net/len')`，並包在 `CASE WHEN <ipv6 正規式> THEN ... ELSE FALSE END` 裡：GreptimeDB 遇到不是 IPv6 位址的文字會讓整個查詢失敗（已查看 v1.3.1 原始碼），而正規式接受的文字都能解析為位址（有測試）。本機儲存新增 `ipv4_in_range` 與 `ipv6_in_range`，遇到無效輸入回傳 NULL 而不是失敗。主機位元會清除（`10.1.2.3/8` 即 `10.0.0.0/8`）；單一位址代表一台主機。不比對：IPv4 範圍下的 IPv4 對應 IPv6 文字（`::ffff:10.0.0.1`），以及 IPv6 範圍下內嵌 IPv4 或帶區域 ID 的寫法。
- **Sigma `cidr`。** `src_ip|cidr: [10.0.0.0/8, '2001:db8::/32']` 在兩種儲存上都可用（一致性測試在本機儲存執行，CI 中也在 GreptimeDB 執行）。與 `re`、`contains`、`startswith`、`endswith` 併用會被拒絕。
- **清單。** 清單是一張小表：具名欄位與文字列，最多 100,000 列、32 欄。第一欄是它的值。清單來源有二：設定檔的 `[[lists]]`（檔案：含標題列的 CSV、值或物件組成的 JSON 陣列、每行一個值；或直接寫 `values`），在網頁上唯讀，檔案變更後一分鐘內重新讀取；或設定頁與 `PUT /api/v1/lists/{name}`（管理員，稽核記錄為 `list.create`、`list.replace`、`list.delete`），存於資料目錄的 `lists.json`。讀取失敗的設定檔清單保留上一次成功的內容，並顯示在健康頁面。`soc-server lists` 列出清單；`soc-server lists check <檔案>` 以伺服器相同的方式讀取檔案。
- **Sigma `expand`。** 值中的 `%name%` 代表清單中的每一個值（`src_ip|expand|cidr: '%office_nets%'`、`'arn:aws:iam::%accounts%:root'`）。清單值也是 Sigma 值，`*` 與 `?` 同樣是萬用字元。清單不存在或展開後超過 1,000 個值時，規則無法載入，並在健康頁面列出。空清單不比對任何事件。例外（ADR 0027）也能使用 `expand`，因此一條例外就能把辦公室範圍排除在多條規則之外。
- **變更會重新載入規則。** 每次清單變更都會更新版本；伺服器等待兩秒合併後續變更，然後像啟動時一樣重新翻譯並同步 Sigma 規則。被規則或例外引用的清單不能刪除（409，並列出規則）；檢查方式是在規則檔中尋找 `%name%`。
- **管道搜尋與 Discover。** `| lookup <清單> <欄位> [as <事件欄位>] [output <欄位> [as <名稱>], ...]` 在清單欄位等於事件欄位（不分大小寫）時，加上清單的其他欄位（或指定的欄位）；重複的鍵以第一列為準；沒有對應時為 NULL。它編譯成每個輸出欄位一個 `CASE`，因此兩種儲存都能執行；用於 lookup 的清單最多 5,000 列。位址欄位與範圍比較時（`src_ip=10.0.0.0/8`、`dest_ip!=...`、Discover 篩選或 KQL `src_endpoint_ip:10.0.0.0/8`）會比對範圍；加引號的值則當作文字。`where` 與 `eval` 中的 `cidrmatch('10.0.0.0/8', field)` 效果相同。

**不包含。** 以範圍為鍵的查找（依 CIDR 對應站點）、Sigma 規則中的 lookup、`inputlookup`：資產清冊（第 3 部分）需要範圍鍵，屆時再加入。威脅情報來源（第 4 部分）有自己的儲存與記憶體內比對，不使用清單。寫入清單的命令列工具：自動化請用設定檔，第二個寫入者會與伺服器互相覆蓋。

**相容性。** 以前被拒絕的 `cidr` 規則現在可以載入。像 `src_ip=10.0.0.0/8` 這樣的搜尋以前是文字比較，現在會比對範圍；要保留舊意思請加引號。本 ADR 取代 ADR 0007 對 `cidr` 的拒絕。
