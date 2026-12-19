# ADR 0045: Suricata EVE and Windows event logs for Sigma / Suricata EVE 與 Windows 事件記錄的 Sigma 支援

Status: accepted, 2026-12-19 (build spec 10, "Suricata EVE and Windows intake")

## English

**Why.** Suricata is the core of Security Onion and the most common open-source IDS, and Windows rules are the largest share of public Sigma content. rust-soc read neither: Suricata had no parser, and Windows logs arriving through Winlogbeat were plain `ecs` events that no `product: windows` rule could match.

**What.**

- **Parser `suricata_eve`** (source type `suricata`). One EVE record a line. `alert` becomes a Detection Finding (OCSF 2004) whose severity is the signature's: Suricata 1 = high, 2 = medium, 3 = low, others informational; the alert's `action` (`allowed`, `blocked`) goes to `action`, the signature and flow to the message, and HTTP fields to their columns when present. `dns` (both the Suricata 7 `dns.rrname` layout and Suricata 8's `dns.queries[]`), `http`, `tls` and `flow` become DNS, HTTP and network events; `anomaly`, `fileinfo`, `ssh` and others become network events; `stats`, `netflow` and `engine` make none. The record stays in `raw_data` with Suricata's names, plus `_path` (the event type) and, for DNS, `query`.
- **Network categories.** Because Zeek and Suricata now both carry `_path` and `query`, Sigma's `category: dns` and `category: proxy` map to both, and `category: firewall` to Zeek, Suricata, VPC flow logs and netfilter. The bundled DNS exfiltration rule moved from `product: zeek` to `category: dns` and now covers Suricata.
- **Mappings `product: suricata`**, services `alert`, `dns`, `http`, `tls`, `flow`, and a bundled rule *Suricata High-Severity Alert* (severity 1, not blocked).
- **Windows.** The `ecs` parser gives documents with a `winlog` object the source type `ecs:windows` and adds, at the top level of `raw_data`: every `winlog.event_data` field under its own name, `EventID`, `Channel`, `Provider_Name`, `Computer`, Security 4688's process names under Sysmon's (`NewProcessName` as `Image`, `ParentProcessName` as `ParentImage`, `SubjectUserName` as `User`, with ECS `process.*` as fallback), and `_category` / `_category_group` from the channel and event id (Sysmon 1 and Security 4688 `process_creation`, Sysmon 3, 6, 7, 8, 10, 11, 12-14, 17-18, 19-21, 22, 23/26, PowerShell 4104 `ps_script` and 4103 `ps_module`). Names already in the document are kept. Mappings cover `product: windows` with services `security`, `system`, `sysmon`, `powershell`, `powershell-classic` (by `Channel`) and those categories (by `_category`; `registry_event` by group), so Sigma Windows rules read as written.
- **Rules.** Fourteen Windows rules in `content/sigma/windows/` (Security log cleared, admin group change, service and scheduled task created, RDP from a public address, encoded PowerShell, certutil download, shadow copy deletion, comsvcs LSASS dump, Office starting a shell, remote mshta, PowerShell download cradle, LSASS read access, Run key), written for rust-soc from the well-known detections rather than copied from SigmaHQ, with sample events in `content/sigma/samples/windows_ecs.jsonl` and `suricata_eve.jsonl` and exact hit counts in `expected.yml`.

**Upgrade note.** Windows documents that came in through `ecs` were `ecs` or `ecs:process`; they are now `ecs:windows`. Searches or custom rules filtering on the old source type need the new one; `product: ecs` Sigma rules still see them, and Linux `process_creation` rules no longer do.

**Not included.** SigmaHQ's own Windows rules: their license (DRL 1.1) asks for attribution in the rule and they use features rust-soc refuses (`windash`, `base64offset`, `fieldref`); the SigmaHQ importer of spec 11 is the way to bring them in and list what is refused. No Windows agent: logs come through Winlogbeat or Elastic Agent. Windows events from Wazuh (`wazuh_alerts`) are not mapped yet. Suricata `fileinfo` and `anomaly` have no Sigma services of their own.

## 中文

**為什麼。** Suricata 是 Security Onion 的核心，也是最常見的開源 IDS；Windows 規則則是公開 Sigma 內容中占比最大的一類。rust-soc 過去兩者都無法讀取：Suricata 沒有解析器，透過 Winlogbeat 送來的 Windows 記錄只是一般 `ecs` 事件，沒有任何 `product: windows` 規則能比對。

**做了什麼。**

- **解析器 `suricata_eve`**（來源類型 `suricata`）。每行一筆 EVE 記錄。`alert` 成為偵測發現（OCSF 2004），嚴重級別取自簽章：Suricata 1 = 高、2 = 中、3 = 低，其他為資訊；告警的 `action`（`allowed`、`blocked`）寫入 `action`，簽章與連線寫入訊息，若有 HTTP 欄位則寫入對應欄。`dns`（Suricata 7 的 `dns.rrname` 與 Suricata 8 的 `dns.queries[]` 兩種格式）、`http`、`tls`、`flow` 成為 DNS、HTTP 與網路事件；`anomaly`、`fileinfo`、`ssh` 等成為網路事件；`stats`、`netflow`、`engine` 不產生事件。記錄以 Suricata 原有名稱保存在 `raw_data`，另加 `_path`（事件類型），DNS 另加 `query`。
- **網路類別。** Zeek 與 Suricata 現在都有 `_path` 與 `query`，因此 Sigma 的 `category: dns` 與 `category: proxy` 同時對應兩者，`category: firewall` 對應 Zeek、Suricata、VPC flow logs 與 netfilter。內建的 DNS 外洩規則由 `product: zeek` 改為 `category: dns`，也涵蓋 Suricata。
- **對應 `product: suricata`**，服務 `alert`、`dns`、`http`、`tls`、`flow`，以及內建規則「Suricata High-Severity Alert」（嚴重級別 1 且未被阻擋）。
- **Windows。** `ecs` 解析器把含 `winlog` 物件的文件設為來源類型 `ecs:windows`，並在 `raw_data` 最上層加入：所有 `winlog.event_data` 欄位（使用原名）、`EventID`、`Channel`、`Provider_Name`、`Computer`；Security 4688 的程序欄位以 Sysmon 名稱提供（`NewProcessName` 為 `Image`、`ParentProcessName` 為 `ParentImage`、`SubjectUserName` 為 `User`，缺少時改用 ECS `process.*`）；以及依通道與事件 ID 算出的 `_category`／`_category_group`（Sysmon 1 與 Security 4688 為 `process_creation`，Sysmon 3、6、7、8、10、11、12-14、17-18、19-21、22、23/26，PowerShell 4104 為 `ps_script`、4103 為 `ps_module`）。文件中已有的名稱會保留。對應涵蓋 `product: windows` 的服務 `security`、`system`、`sysmon`、`powershell`、`powershell-classic`（依 `Channel`）與上述類別（依 `_category`；`registry_event` 依群組），因此 Sigma Windows 規則可照原樣讀取。
- **規則。** `content/sigma/windows/` 內附十四條 Windows 規則（Security 記錄被清除、管理員群組變更、建立服務與排程工作、來自公開位址的 RDP、編碼的 PowerShell、certutil 下載、刪除陰影複製、comsvcs 傾印 LSASS、Office 啟動 shell、遠端 mshta、PowerShell 下載程式、讀取 LSASS 記憶體、Run 機碼），依常見偵測為 rust-soc 撰寫，並非複製自 SigmaHQ；樣本事件在 `content/sigma/samples/windows_ecs.jsonl` 與 `suricata_eve.jsonl`，`expected.yml` 記錄精確命中數。

**升級說明。** 過去經由 `ecs` 進來的 Windows 文件來源類型為 `ecs` 或 `ecs:process`，現在改為 `ecs:windows`。依舊來源類型篩選的搜尋或自訂規則需改用新類型；`product: ecs` 的 Sigma 規則仍看得到它們，Linux 的 `process_creation` 規則則不再比對。

**未包含。** SigmaHQ 本身的 Windows 規則：其授權（DRL 1.1）要求在規則中標示作者，且使用 rust-soc 不支援的功能（`windash`、`base64offset`、`fieldref`）；規格 11 的 SigmaHQ 匯入工具才是引入它們並列出被拒原因的方式。沒有 Windows 代理程式：記錄經由 Winlogbeat 或 Elastic Agent 送入。來自 Wazuh（`wazuh_alerts`）的 Windows 事件尚未對應。Suricata 的 `fileinfo` 與 `anomaly` 沒有專屬的 Sigma 服務。
