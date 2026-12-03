# ADR 0023: Network and database logs / 網路與資料庫記錄

Status: accepted, 2026-12-03

## English

**Why.** The CyberStrike replay showed attacks that leave their clearest trace outside hosts and web servers: lookups of ntfy.sh, uploads between internal machines, database statements such as `COPY ... PROGRAM`. Firewalls and flow logs show scans no host log does.

**What.** Five built-in parsers: `aws_vpcflow`, `zeek`, `netfilter`, `pgaudit` and `mysql_audit`, and two OCSF classes (DNS Activity 4003, Datastore Activity 6005). As with auditd (ADR 0019) no columns are added: source and destination use the endpoint columns, `status`/`action` the existing ones, and everything else is a JSON object in `raw_data` read through `json: true` Sigma mappings. Both databases use the same names (`user`, `client`, `database`, `command`, `statement`, `class`), so one `category: database` rule covers PostgreSQL and MySQL.

**Zeek names.** Zeek writes `id.orig_h` as a flat key with a dot; Sigma's JSON paths treat a dot as nesting. The parser keeps the original keys and adds a nested `id` object, and the mappings point `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` at the endpoint columns, so rules use Zeek's names unchanged.

**Who ran the statement.** pgaudit lines carry no user unless `log_line_prefix` has one, so the docs recommend `%m [%p] user=%u,db=%d,client=%h `. Without it the event is still stored, just without user and client.

**Sigma limits.** `cidr` is not supported, so the internal-upload rule lists the RFC 1918 prefixes (`10.`, `192.168.`, `172.16.` to `172.31.`), which is exact for dotted IPv4. The scan rule over rejected VPC flows (`event_count`, 50 in a minute, grouped by `srcaddr`) waited for correlation support (ADR 0020) and is now bundled (`content/sigma/correlation/`); its base rule (`content/sigma/network/net_vpcflow_rejected.yml`) is referenced with `generate: false`, so it does not alert on every rejected flow.

**Not included.** Custom VPC flow formats, Zeek TSV logs, other Zeek logs (files, notice, ...), MySQL Enterprise's own JSON, and agent-side formats; lines are sent as they are.

## 繁體中文

**原因。** CyberStrike 重播顯示，有些攻擊最明顯的痕跡不在主機或網站伺服器：查詢 ntfy.sh、內網機器之間的上傳、`COPY ... PROGRAM` 之類的資料庫陳述式。防火牆和流量記錄能看到主機記錄看不到的掃描。

**內容。** 五個內建解析器：`aws_vpcflow`、`zeek`、`netfilter`、`pgaudit`、`mysql_audit`，以及兩個 OCSF 類別（DNS Activity 4003、Datastore Activity 6005）。與 auditd（ADR 0019）相同，不新增欄位：來源與目的使用端點欄位，`status`/`action` 使用既有欄位，其餘放在 `raw_data` 的 JSON 物件，由 `json: true` 的 Sigma 對應讀取。兩種資料庫使用相同名稱（`user`、`client`、`database`、`command`、`statement`、`class`），所以一條 `category: database` 規則同時涵蓋 PostgreSQL 與 MySQL。

**Zeek 的欄位名稱。** Zeek 把 `id.orig_h` 寫成含點的扁平鍵，而 Sigma 的 JSON 路徑把點視為巢狀。解析器保留原本的鍵並加入巢狀的 `id` 物件，對應檔再把 `id.orig_h`、`id.orig_p`、`id.resp_h`、`id.resp_p` 指向端點欄位，因此規則可直接使用 Zeek 的名稱。

**誰執行了陳述式。** 除非 `log_line_prefix` 有使用者，否則 pgaudit 記錄行沒有使用者，所以文件建議使用 `%m [%p] user=%u,db=%d,client=%h `。沒有時事件仍會儲存，只是沒有使用者與客戶端。

**Sigma 的限制。** 不支援 `cidr`，所以內網上傳規則列出 RFC 1918 前綴（`10.`、`192.168.`、`172.16.` 至 `172.31.`），對點分十進位 IPv4 是精確的。針對被拒絕 VPC 流量的掃描規則（`event_count`，一分鐘 50 筆，依 `srcaddr` 分組）原本等待關聯規則支援（ADR 0020），現在已內建（`content/sigma/correlation/`）；其基礎規則（`content/sigma/network/net_vpcflow_rejected.yml`）以 `generate: false` 引用，因此不會對每一筆被拒絕的流量告警。

**未包含。** 自訂的 VPC 流量格式、Zeek TSV 記錄、其他 Zeek 記錄（files、notice 等）、MySQL Enterprise 自己的 JSON，以及代理端的格式；記錄行原樣傳送。
