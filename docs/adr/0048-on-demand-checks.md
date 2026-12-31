# ADR 0048: On-demand checks over read-only inventories / 對唯讀清單執行按需檢查

Status: accepted, 2026-12-30 (v0.10, stage 1). Not yet tried against a real cloud account or HIDS.

## English

**Why.** "Which running production Linux instances have no verified HIDS coverage, and who follows up?" cannot be answered from events: a host without an agent sends none. It needs two inventories, the cloud's and the HIDS's, compared at the same moment. One person must be able to ask it on their own computer, with no log pipeline, no agent and nothing that polls a company system in the background.

**What.**

- **A run is the only thing that reads.** An operator picks scopes (an AWS account and region, a Google Cloud project and zone, a HIDS group), sees what will be sent, and starts. Opening a page, a restart or a wake from sleep reads local state. The server has no schedule. A connection test is one small read that keeps nothing.
- **Connectors are small and fixed** (crate `soc-checks`, trait `Connector`). One makes one request at a time; the runner owns paging, retries and limits, so all get the same: 2 requests at once, 15 s each, 2 more tries for passing failures, 5 minutes a run, 200 pages, 50,000 records. A page token seen twice, a wrong total or a cut-off answer makes the scope *incomplete*. Refused credentials are not tried again. Redirects are never followed.
- **Normalized fields only.** A connector drops everything else before it returns; tags not approved are dropped too. Errors are our own sentences with a kind, never a provider's text, which can quote a request.
- **Complete or nothing.** A scope is stored when every page was read, and then as a whole. After a failure the last complete reading stays, with its age.
- **Absence needs proof.** "No agent" is concluded only when every HIDS inventory that covers the scope was read completely in the same run, within 10 minutes of the cloud's, at least one of its agents maps to an instance, and no more than 5 % of its agents carry no cloud identity. Otherwise the answer is *unknown*, with the reason. An agent matches by provider, account, location and instance id; host names and addresses are hints, never proof.
- **Findings live over time.** One finding per check, asset and subject (HIDS-001 missing, HIDS-002 offline, CLOUD-001 new instance, CLOUD-002 new public address). A pass resolves it, a later failure reopens it, and *unknown* changes nothing. The coverage percentage is withheld when any part of its evidence is missing or old, and while any eligible instance is not settled: "0%" next to a list nobody could match would read as "nothing is protected". Instances an agent points at without proof (*unresolved*) are counted apart from those whose agent list proves nothing (*unknown*). ADR 0049 adds findings about a whole scope.
- **Alerts and cases are the existing ones.** A finding raises an alert with the rule id `check:<id>`, whose rows are facts of the finding. It has no event ids, since none exist. It sends no message, and AI triage and playbooks skip it: a finding about our own coverage is not an attack. (Since v0.11 a playbook can name a check: ADR 0049.)
- **State** is one JSON file and one file per snapshot under `data_dir/checks`, written atomically, apart from the event store. The file has a schema number, and a version that does not know it does not open it.

**Connectors.** `aws_ec2` signs `DescribeInstances` itself, after `GetCallerIdentity` has shown that the keys are the account's. `gcp_compute` lists one zone with a fixed field mask and treats a partial-result warning as incomplete. `hids_mcp` calls one read-only tool of an `[[mcp.servers]]` entry and maps its answer by JSON pointers. Not taken: the AWS SDK (many more dependencies for two calls), AWS and Google MCP servers beside these connectors (two ways to the same data), and a built-in HIDS product API (each site has another, and its details belong outside this repository).

**On one computer.** `compose.local.yaml` runs one container on `127.0.0.1` with its own project and volume. `allow_docker_host` on an MCP server permits plain `http://host.docker.internal`, which under Docker Desktop stays inside the computer. It is off by default because elsewhere the same name can cross a network.

**Limits.** The HIDS is believed when it lists an agent as online with a fresh heartbeat; that the agent really watches the host is not tested. `covers` is the operator's statement. Google Cloud's operating system is known only from public image licenses, so own images can be *unknown*. Findings are read and written whole, which is fine for tens of thousands of assets and not for millions. One server process per data folder.

**What a HIDS connection error names (v0.12).** Between this server and the HIDS stand a token, an MCP server (the bridge) and a tool, and each has someone else to repair it. An error therefore carries a `cause` beside its kind. The kinds stay as they were, because an older version cannot read a new one in `state.json`; it skips a field it does not know. The connection test goes through token, bridge, tool and answer in this order and reports each as passed, failed or not tested. It asks for the tool list again instead of using the one remembered for ten minutes, which says nothing about now. Whether the HIDS itself or the way to it failed can be told only as far as the bridge says so: a tool that reports a failure is "the HIDS behind it", and a call without an answer names both. No message contains an address, a secret's name or the server's own words.

**Compatibility.** Off unless `[checks] enabled = true`. No change to events, rules or existing API routes; new routes `/connectors`, `/runs`, `/assets`, `/findings`, `/checks/overview`, and an unauthenticated `/health` that says only that the process answers. An older version ignores `data_dir/checks` and does not start with a `[checks]` section in its config.

## 繁體中文

**原因。** 「哪些執行中的正式環境 Linux 主機沒有經過驗證的 HIDS 覆蓋，由誰跟進？」無法從事件得到答案：沒有代理的主機不會送出任何事件。這需要在同一時間比較兩份清單：雲端的與 HIDS 的。而且必須能由一個人在自己的電腦上詢問，不需要日誌管線與代理，也沒有任何在背景輪詢公司系統的程式。

**內容。**

- **只有「執行」會讀取資料。** 操作者選擇範圍（AWS 帳號與區域、Google Cloud 專案與可用區、HIDS 群組），先看到將送出的內容，再開始執行。開啟頁面、重啟或從睡眠喚醒都只讀取本機狀態。伺服器沒有排程。測試連線只做一次小量讀取，不保留任何內容。
- **連接器小而固定**（crate `soc-checks`，trait `Connector`）。連接器一次只送一個請求；分頁、重試與限制由執行器負責，因此所有連接器都相同：同時 2 個請求、每個 15 秒、暫時性失敗再試 2 次、每次執行 5 分鐘、200 頁、50,000 筆。分頁權杖重複、總數不符或回應被截斷時，該範圍即為「不完整」。憑證被拒絕時不再重試，也絕不跟隨重新導向。
- **只保留正規化欄位。** 連接器在回傳前就捨棄其他內容；未核准的標籤同樣捨棄。錯誤訊息是我們自己的句子與類別，絕不含服務商的文字，因為那可能引用請求內容。
- **完整，否則不存。** 所有頁面都讀完才會整份儲存。失敗後仍保留上一次完整讀取及其時間。
- **「不存在」需要證明。** 只有當涵蓋該範圍的每份 HIDS 清單都在同一次執行中完整讀取、與雲端讀取相差不超過 10 分鐘、至少有一個代理能對應到主機，且沒有雲端身分的代理不超過 5 % 時，才會得出「無代理」。否則答案為「未知」並附上原因。代理依服務商、帳號、位置與執行個體 ID 對應；主機名稱與位址只是提示，不是證明。
- **發現會隨時間延續。** 每個檢查、資產與對象各有一項發現（HIDS-001 缺少代理、HIDS-002 代理離線、CLOUD-001 新主機、CLOUD-002 新公開位址）。通過即解決，之後再失敗會重新開啟，「未知」則不改變任何狀態。只要有部分證據缺少或過舊，或仍有適用主機沒有定論，就不顯示覆蓋百分比：在無法比對的清單旁顯示「0%」，會被讀成「完全沒有保護」。有代理指向但缺乏證明的主機（*unresolved*，身分未確認）與代理清單無法證明任何事的主機（*unknown*，無法證明）分開計數。ADR 0049 新增了針對整個範圍的發現。
- **沿用既有的告警與案件。** 發現會產生規則 ID 為 `check:<id>` 的告警，其資料列是該發現的事實。告警沒有事件 ID，因為並不存在任何事件。它不送出訊息，AI 研判與回應劇本也會略過：關於自身覆蓋的發現不是攻擊。（自 v0.11 起，回應劇本可以指名某項檢查：ADR 0049。）
- **狀態** 是 `data_dir/checks` 下的一個 JSON 檔與每份快照一個檔案，以原子方式寫入，與事件儲存分開。檔案帶有結構版本號，不認得該版本的程式不會開啟它。

**連接器。** `aws_ec2` 先以 `GetCallerIdentity` 確認金鑰屬於該帳號，再自行簽署 `DescribeInstances`。`gcp_compute` 以固定欄位逐一列出可用區，並將部分結果的警告視為不完整。`hids_mcp` 呼叫 `[[mcp.servers]]` 項目的一個唯讀工具，並以 JSON 指標對應回應。未採用：AWS SDK（為兩個呼叫引入大量相依套件）、在這些連接器之外再接 AWS 與 Google 的 MCP 伺服器（同一份資料有兩條路徑），以及內建的 HIDS 產品 API（各單位使用的產品不同，且細節應留在本儲存庫之外）。

**在單一電腦上。** `compose.local.yaml` 以專屬的專案與磁碟區，在 `127.0.0.1` 上執行一個容器。MCP 伺服器的 `allow_docker_host` 允許未加密的 `http://host.docker.internal`，在 Docker Desktop 上該流量不會離開電腦。預設關閉，因為在其他環境中同一名稱可能跨越網路。

**限制。** 只要 HIDS 表示代理在線且心跳新近，就採信其說法；並未測試代理是否真的在監看主機。`covers` 是操作者的聲明。Google Cloud 的作業系統只能從公開映像檔的授權得知，因此自製映像檔可能為「未知」。發現以整份檔案讀寫，適合數萬個資產，不適合數百萬個。每個資料資料夾只能有一個伺服器程序。

**HIDS 連線錯誤會指出什麼（v0.12）。** 本伺服器與 HIDS 之間有權杖、MCP 伺服器（橋接程式）與工具，三者各由不同的人修復。因此錯誤除了類別之外，還帶有 `cause`。類別維持不變，因為較舊版本無法讀取 `state.json` 中的新類別，但會略過不認得的欄位。連線測試依序檢查權杖、橋接程式、工具與回應，並分別回報通過、失敗或未測試。它會重新詢問工具清單，而不使用保留十分鐘的那一份，因為後者無法說明現在的狀況。究竟是 HIDS 本身或通往它的途中失敗，只能依橋接程式所說來判斷：工具回報失敗時視為「其後方的 HIDS」，呼叫沒有回應時則兩者都列出。訊息中不會有位址、金鑰名稱或伺服器的原文。

**相容性。** 除非設定 `[checks] enabled = true`，否則不啟用。事件、規則與既有 API 路由都沒有改變；新增路由 `/connectors`、`/runs`、`/assets`、`/findings`、`/checks/overview`，以及一個不需登入、只表示程序有回應的 `/health`。舊版會忽略 `data_dir/checks`，但設定檔含有 `[checks]` 時舊版無法啟動。
