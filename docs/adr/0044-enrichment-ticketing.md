# ADR 0044: Enrichment before approval, branching playbooks, Jira and PagerDuty / 核准前資訊補充、分支劇本、Jira 與 PagerDuty

Status: accepted, 2026-12-19 (build spec 9, "enrichment, ticketing and branching")

## English

**Why.** Playbooks so far ran a fixed list of steps after approval, and the analyst approving saw only the alert. The SOAR tools in the comparison (Splunk SOAR, XSOAR, Sentinel playbooks, Google SecOps) look up the alert's indicators first and let later steps depend on the answer, and they open tickets and page on-call in the tools teams already use. Without that, analysts copy IPs into AbuseIPDB by hand and paste alerts into Jira.

**What.**

- **`[enrich]` and the `enrich` step.** Providers: `abuseipdb` (IPs, confidence score), `virustotal` (IPs, domains, hashes; malicious verdicts as score), `rdap` (IPs and domains; registrant, network, country; no key, `https://rdap.org` by default) and `lists` (the internal lists and inventory: tags such as `asset:critical`, `identity:high`, `list:office_nets`; always available). `{ action = "enrich", providers = [...] }` (empty = all configured) looks up the IPs, users, hosts, hashes and domains in the alert, pulled out the same way as case observables (ADR 0043). An unknown or unconfigured provider is refused at start.
- **Read-only, so it runs before approval.** Enrichment is the only step that runs when a run is proposed (by a rule match or through `POST /responses`), so the person deciding sees the findings in the run (`enrichment`, `enriched_at`) and in the alert's Responses panel. The step adds a case comment with the findings worth reading and tags the case's observables (`abuseipdb:85`, `vt:3/94`, `asset:critical`); the Observables table shows the tags.
- **Safety and cost.** Private, loopback, link-local, documentation and carrier-NAT addresses are never sent to an outside provider. Answers are cached for `cache_hours` (24); errors are not cached. Each provider has a per-minute budget (`per_minute`); a lookup over budget is reported as "not looked up", never queued. Keys come from the secret store (`key_secret`) and never appear in a result, error or log. Provider URLs must be HTTPS. A failed lookup is noted on the run and never blocks it.
- **Branching.** Any step may carry `if = "..."`: comparisons joined by `and`, with left sides `enrich.<provider>.score` (highest score), `enrich.<provider>.found` (values with a finding), `severity` and `row_count`, operators `>= > <= < == !=`, and a number or severity name on the right. Conditions are checked at start. A missing value makes the comparison false, so a step is skipped rather than run on a guess; a skipped step shows as "skipped: <condition>", and the approved plan shows each step's condition.
- **Jira channel.** `type = "jira"` with `url`, `project`, `issue_type` ("Task"), `token_env` and optional `user_env` (Jira Cloud basic auth; without it a Data Center bearer token), `labels`. Uses `POST /rest/api/2/issue`; log text goes into one `{noformat}` block it cannot close, and the summary is one cleaned line.
- **PagerDuty channel.** `type = "pagerduty"` with `routing_key_env`: Events API v2 `trigger`, the alert id as `dedup_key` (a retried delivery opens no second incident), severity critical/high/medium/other to `critical`/`error`/`warning`/`info`.
- **Cloud key actions.** `content/actions/aws_disable_access_key.py` sets AWS IAM keys from the alert to Inactive (never deletes; temporary `ASIA` keys and the responder's own key are left alone) and `content/actions/gcp_disable_sa_key.py` disables GCP service-account keys (`keys.disable`). Both default to dry run and document the least-privilege policy: `iam:GetAccessKeyLastUsed` + `iam:UpdateAccessKey`, and a custom role with `iam.serviceAccountKeys.disable` + `iam.serviceAccountKeys.get`.

**Not included.** Live checks against real AbuseIPDB, VirusTotal, Jira, PagerDuty, AWS and GCP accounts (the tests use local mock servers; the scripts were run in dry-run mode). No `or` in conditions, no loops and no step outputs other than enrichment. Enrichment is not re-run when a case gains observables later. Jira issues are not updated or closed when the case changes; PagerDuty incidents are not resolved automatically.

## 中文

**為什麼。** 過去的劇本在核准後執行固定的步驟，核准者只看得到告警本身。比較中的 SOAR 工具（Splunk SOAR、XSOAR、Sentinel 劇本、Google SecOps）會先查詢告警中的指標，讓後續步驟依結果決定，並在團隊既有的工具中開工單、呼叫值班人員。少了這些，分析師只能手動把 IP 貼到 AbuseIPDB，再把告警貼進 Jira。

**做了什麼。**

- **`[enrich]` 與 `enrich` 步驟。** 提供者：`abuseipdb`（IP，信心分數）、`virustotal`（IP、網域、雜湊；惡意判定數作為分數）、`rdap`（IP 與網域；註冊者、網段、國家；不需金鑰，預設 `https://rdap.org`）以及 `lists`（內部清單與資產清冊：如 `asset:critical`、`identity:high`、`list:office_nets` 的標籤；永遠可用）。`{ action = "enrich", providers = [...] }`（空白表示所有已設定者）查詢告警中的 IP、使用者、主機、雜湊與網域，取出方式與案件的可觀察指標相同（ADR 0043）。未知或未設定的提供者在啟動時即被拒絕。
- **只讀取，因此在核准前執行。** 資訊補充是唯一在提議時（規則符合或透過 `POST /responses`）就執行的步驟，所以決定者能在執行記錄（`enrichment`、`enriched_at`）與告警的回應面板中看到結果。此步驟會在案件新增一則列出重要發現的評論，並為案件的可觀察指標加上標籤（`abuseipdb:85`、`vt:3/94`、`asset:critical`）；可觀察指標表格會顯示這些標籤。
- **安全與成本。** 私有、回環、鏈路本地、文件用與電信級 NAT 位址永遠不會送往外部提供者。結果快取 `cache_hours`（24）小時；錯誤不快取。每個提供者有每分鐘額度（`per_minute`）；超過額度的查詢標示為「未查詢」，不會排隊。金鑰來自密鑰庫（`key_secret`），不會出現在結果、錯誤或記錄中。提供者網址必須是 HTTPS。查詢失敗只記錄在執行中，不會阻擋執行。
- **分支。** 任何步驟都可加上 `if = "..."`：以 `and` 連接的比較，左側為 `enrich.<提供者>.score`（最高分數）、`enrich.<提供者>.found`（有發現的值數量）、`severity` 與 `row_count`，運算子 `>= > <= < == !=`，右側為數字或嚴重級別名稱。條件在啟動時檢查。缺少的值使比較為假，因此步驟會被略過而不是憑猜測執行；略過的步驟顯示為「skipped: <條件>」，核准的計畫也會列出每個步驟的條件。
- **Jira 通道。** `type = "jira"`，設定 `url`、`project`、`issue_type`（"Task"）、`token_env`，以及選填的 `user_env`（Jira Cloud 基本驗證；未設定則使用 Data Center bearer 令牌）與 `labels`。使用 `POST /rest/api/2/issue`；日誌文字放在一個無法被關閉的 `{noformat}` 區塊中，摘要為清理過的一行。
- **PagerDuty 通道。** `type = "pagerduty"`，設定 `routing_key_env`：Events API v2 `trigger`，以告警 ID 作為 `dedup_key`（重送不會開第二個事件），嚴重級別 critical/high/medium/其他 對應 `critical`/`error`/`warning`/`info`。
- **雲端金鑰動作。** `content/actions/aws_disable_access_key.py` 把告警中的 AWS IAM 金鑰設為 Inactive（不刪除；臨時 `ASIA` 金鑰與回應帳號自己的金鑰不動），`content/actions/gcp_disable_sa_key.py` 停用 GCP 服務帳號金鑰（`keys.disable`）。兩者預設為模擬執行，並記載最小權限政策：`iam:GetAccessKeyLastUsed` + `iam:UpdateAccessKey`，以及只含 `iam.serviceAccountKeys.disable` + `iam.serviceAccountKeys.get` 的自訂角色。

**未包含。** 對真實 AbuseIPDB、VirusTotal、Jira、PagerDuty、AWS 與 GCP 帳號的實測（測試使用本地模擬伺服器；腳本只以模擬模式執行）。條件不支援 `or`，沒有迴圈，除資訊補充外沒有步驟輸出。案件之後新增可觀察指標時不會重新補充資訊。案件變更時不會更新或關閉 Jira 工單；PagerDuty 事件也不會自動解決。
