# ADR 0049: Security automation extends the checks; no workflow engine / 資安自動化以擴充檢查達成，不建立工作流程引擎

Status: accepted, 2026-12-31 (v0.11). This records the direction and its first part; later parts are added here as they are built.

## English

**Why.** v0.11 is to automate more of the work that needs no central log store: read inventories, compare them, keep what is wrong as findings, and lead each to a decision. A workflow engine with its own graph format, scheduler and state was proposed for that. Every step such a workflow would run already exists: a run reads inventories completely or not at all (ADR 0048), checks give findings with evidence, findings become alerts and cases, and playbooks act behind an approval. An engine would be a second way to do all of it, with a second set of rules for retries, permissions and what "unknown" means.

**Decision.** Extend what exists. A workflow engine is worth its cost when one piece of work must stop for days in the middle and go on with what it had, as a change in an outside system would. Nothing in v0.11 does.

**What changes first.**

- **A check id is text.** It was a fixed list in the code, so a state file that named a check this version lacks could not be read. Ids are capital letters and digits joined by hyphens, `HIDS-001`. A finding's own id is made as before, so findings, alerts and cases of earlier runs stay the same ones.
- **A finding is about an instance or about a scope.** Some problems are not an instance's: when a HIDS gives no cloud ids, a finding on each of 400 instances would say one thing 400 times to someone who cannot fix it there. A finding about a scope has no `asset_id`. It lists the count and the first 20 instances per reason, and the instances themselves are found by their coverage state.
- **Three checks close the gap in the coverage numbers.** HIDS-003 (agents cannot be matched by cloud id), HIDS-004 (agents with conflicting identities) and HIDS-005 (state cannot be confirmed). Every eligible instance is now healthy, or in a finding of its own (HIDS-001, HIDS-002), or in one of its scope. They follow the same rules: an incomplete inventory changes nothing, a scope with no eligible instance is *not applicable*, and nobody can accept them away.
- **An ending says what it rests on.** *Resolved* is kept for a later comparable run that passed, or an analyst who accepted a change. A finding that passes only because the check changed is *retired* with `check_changed`. When the server starts and an open finding's check no longer exists, or its scope or the agent inventory it needs is no longer in the config, it is retired with `check_removed` or `scope_removed`; when an analyst switches its check off, with `check_off`. Before, the first was called fixed and the others stayed open for ever. Found again, they reopen as a new occurrence.

**Whose agent it is.** Only a cloud instance id proves that, and some HIDS products do not collect it. Two weaker kinds of evidence are kept apart from it instead of being mixed in.

- *Likely match*: one agent has the instance's network card and a private address of it, and neither side has them in common with anyone else. It has its own count, is not covered, and proves no other instance to be without an agent. An agent on an instance's card that reports another instance's id, as a copied machine does, makes that instance *unresolved* and no longer *missing*.
- *Confirmed*: an analyst says that this agent runs on that instance, and how they know. It stands in for the cloud id, so all rules for contradicting ids apply to it, and the overview tells how many of the verified ones rest on it. It is bound to what both sides looked like, ends after 90 days or when either changes, and does not come back by itself.

**What proves that an agent is missing.** Not finding one proves it only where the ids are known to work.

- *Each inventory proves its own ids.* One of its agents must map to an instance it is declared to cover, of the same provider. Otherwise all its agents may be mapped wrong. What another inventory shows says nothing about this one, so reading a further account in the same run changes no verdict here. With two inventories for one scope, each that lists agents has to show it.
- *A host of unknown kind is not left out silently.* When the inventory does not say whether an instance is running production Linux, it is in no percentage, so there is no percentage while there are such instances: the page gives their number instead. A finding about the scope does not close on the word that they do not count: if they would be affected, its check is *unknown*.
- *Coverage is of one comparison.* It counts as current only while its run is the newest reading of every inventory that had a say in it, and so do the findings about agents. Those are the cloud, every agent inventory the run read, and any other cloud scope that proved the ids or has an instance with the same id or network card. An agent inventory that is not declared to cover the account is searched all the same, so it had a say also where nothing was found in it.

**Checks as files.** A new check of a simple kind should need no release. A check can be a YAML file that says which instances it asks about and the one thing they must have: an owner, an environment tag, an approved location, or a tag. CLOUD-004, 005 and 007 are written this way and bundled; others come in signed content packs (ADR 0046), in the folder `checks/`.

- *Data, no program.* A file names no address, holds no expression, and sees only fields a run keeps anyway. Unknown keys refuse it, so a typo cannot quietly loosen a check.
- *What differs between companies stays in the config.* A check whose setting is missing waits for it and does not run; it would fail every instance otherwise. A tag it asks for must be in `approved_tags`: a pack cannot widen what is kept.
- *Test mode first.* Findings of a new check are kept and marked, and raise no alert and no count until an analyst switches it to live. An analyst who makes a case of one wants it followed up, so that does write its alert. The choice survives updates, as for pack rules (ADR 0037).
- *A changed check is noticed.* Evidence carries a fingerprint of what was asked, settings included. A finding that passes after the file or the approved list changed is retired with `check_changed`, also when the author forgot to raise the version. The built-in checks keep a fingerprint of the settings they go by: the environment, the grace time, the limits on unmapped agents and on the time between readings, how each agent inventory is read and what it covers, and for HIDS-002 and HIDS-005 the heartbeat limit. After a change of one, what they found and the coverage count as old until the next run.
- *A finding keeps its title and severity*, so it can be read after its file is gone.

**From a finding to a response.** The last link was missing: playbooks skipped every check. The approval they wait for, the plan they show and their audit records are used as they are (ADR 0012).

- *Only a playbook that names the check.* `when = { rule_ids = ["check:CLOUD-002"] }`. A playbook for "any high alert" was written with attacks in mind, so it still skips checks. The server logs a warning when a playbook names a check it does not have.
- *Proposed when the alert is written*, once for each occurrence of a finding, and also on a server whose alert rules are off. An offer that cannot be saved is made again after the next run. A finding whose alert is older than the playbook gets none by itself; an analyst can propose it.
- *Looked at again before it runs, and before each step.* An alert about an event stays true; a finding may be fixed by the time someone approves, or while the first step waits for a slow program. Proposing, approving and starting a step are refused unless the finding is open, and the newest reading of every inventory its check needs shows it, by the check and its settings as they are now. A newer reading of one side alone (only the cloud, only the HIDS) was not compared with the other, so it ends that too. The analyst then runs the check again, or rejects the response.
- *"Unknown" for a step that was cut off*, by a time limit, a signal or a restart. "Failed" invites a second try, and the first may have worked. Later steps do not run and nothing is retried.
- *The same for a message without a clear answer.* When the connection breaks or times out after a notification was sent, or the receiver answers 5xx, the step is *unknown* and is not sent again; only without a connection, or on "too many requests", is it tried again. PagerDuty is the exception, as it drops repeats of one alert. The ordinary notification of an alert is still retried: there, twice is better than never.
- *Doing it again takes a look first.* A playbook whose last run on an alert ended *unknown* is proposed again only by someone who says that they checked what it did.

**A report of each run.** What a run found has to be shown to people without a sign-in: the team that installs agents, an auditor. Each run writes one HTML page when it ends, `GET /runs/{id}/report`.

- *Written once.* Findings change with every later run, so a report made on request would say something else next week. The page is a file beside the state, and goes when its run does (`keep_runs`).
- *Known to be the same one.* The run and its audit record hold the page's SHA-256. A file that no longer matches is refused.
- *It says first what was not read*, and it never shows a share while an instance is not settled, as on the overview.
- *English and Chinese side by side.* Whoever gets it cannot switch the language. The words are those of the web page, from one list.
- *Nothing in it runs or loads.* No script, no link, no outside font; names from the inventories are escaped.

**Keys for one run.** A stored credential is there for whoever gets the data volume and the master key, also on the days nobody runs a check. `POST /runs` can carry credentials for its connectors instead.

- *In memory, until everything is read.* They are in no file, log, audit record or error text; a refusal names the field and does not quote it. The run and its audit record say which connectors used them.
- *They change who asks, not what is asked.* Address, account, regions and operations stay those of the config, and keys of another AWS account still read nothing.
- *What the cloud's programs say is not passed on.* A debug setting or a sign-in helper may print keys, and a schedule's output goes to a log. The script drops the error text of `aws`, `gcloud` and `security` and gives their exit code.
- *Only for the clouds.* Their command line tools make keys that end within hours. A HIDS server's token is a setting of the MCP client that all its users share.

**A schedule is the computer's, not the server's.** Whether a run by hand or a daily one fits is the operator's choice. A small script starts a run with an analyst's API key and waits for its end, and an example shows launchd starting it. The server still reads nothing by itself, and a scheduled run is an ordinary one with a name in the audit log. The script can also take one-run keys from a CLI that is signed in, so a daily run needs no stored cloud key.

**Not taken.** A PDF writer: a browser prints the page to PDF. An expression language for checks: each kind of requirement has its own reasons and its own way to be unknown, and a general one would leave both to the author. Loading unsigned files from a folder: a pack is one command more, and says who wrote it. Confirming all likely matches at once: that would turn "likely" into "verified" with one click and no look. Host names or addresses alone as a likely match: both are reused. One finding per instance for the problems of a scope (noise, and the wrong reader). A share of instances below which a scope finding stays silent: one unmatched production host is still one nobody can vouch for, and there is one finding either way. Playbooks that run without approval: nothing here has earned that yet. Closing a proposal by itself when its finding closes: whoever decides should see that it was asked. Closing findings of a scope that is only switched off: its config is still there, so its evidence is old, not gone.

**Compatibility.** `checks/state.json` has schema 4. An older file is read as it is; a version that knows only an older schema refuses the new one with a message instead of reading it wrong. In the API, `asset_id` of a finding can be `null`, and `how` of a closed occurrence has four more values. The first run after the update can open up to three more findings, and so alerts, per cloud scope. A response can have the status `unknown`; a version before 0.11 does not start on a `responses.json` that holds one.

## 繁體中文

**原因。** v0.11 要自動化更多不需要集中式日誌的工作：讀取清單、加以比對、把問題保存為發現，並讓每項發現都有結論。原提案是為此建立一個工作流程引擎，擁有自己的流程圖格式、排程器與狀態。然而這類流程要執行的每個步驟都已存在：一次執行會完整讀取清單，否則不採用（ADR 0048）；檢查會產生附證據的發現；發現會成為告警與案件；回應劇本則在核准後執行動作。引擎等於用第二種方式重做這一切，並且多出另一套關於重試、權限與「未知」定義的規則。

**決定。** 擴充現有功能。只有當一件工作必須在中途停下數天、再帶著原有內容繼續時（例如在外部系統進行變更），工作流程引擎才值得其成本。v0.11 沒有這種工作。

**首先改變的內容。**

- **檢查 ID 是文字。** 過去它是程式中的固定清單，因此只要狀態檔提到此版本沒有的檢查，就無法讀取。ID 由大寫字母與數字組成，以連字號相連，例如 `HIDS-001`。發現本身的 ID 產生方式不變，因此先前執行的發現、告警與案件都維持原樣。
- **發現可以針對一台主機，也可以針對一個範圍。** 有些問題不屬於單一主機：當 HIDS 沒有提供雲端 ID 時，若在 400 台主機上各建立一項發現，等於把同一件事說 400 次，而且對象無法在主機上修正它。針對範圍的發現沒有 `asset_id`。它依原因列出數量與前 20 台主機，完整的主機清單則可依覆蓋狀態查詢。
- **三項新檢查補上覆蓋數字的缺口。** HIDS-003（代理無法以雲端 ID 比對）、HIDS-004（代理的身分互相矛盾）與 HIDS-005（無法確認狀態）。現在每台適用主機不是健康，就是在自己的發現中（HIDS-001、HIDS-002），或在其範圍的發現中。它們遵守相同規則：清單不完整時不改變任何狀態；範圍內沒有適用主機時為「不適用」；任何人都無法以「接受」關閉。
- **結束時會說明依據。** 「已解決」只用於後續可比對的執行已通過，或分析師接受了變更。若只是因為檢查本身變更才通過，則以 `check_changed` 標為「已除役」。伺服器啟動時，若未解決發現的檢查已不存在，或其範圍、所需的代理清單已不在設定中，則以 `check_removed` 或 `scope_removed` 標為「已除役」；若分析師停用其檢查，則為 `check_off`。過去前者會被稱為已修復，後兩者則會永遠未解決。再次發現時，會以新的一次重新開啟。

**這是誰的代理。** 只有雲端執行個體 ID 能證明，而部分 HIDS 產品並不收集它。兩種較弱的依據會與它分開，不會混在一起。

- *可能相符*：恰有一個代理擁有該主機的網路卡與某個私有位址，且雙方都沒有與其他對象相同之處。它有自己的計數，不算已覆蓋，也不能證明其他主機沒有代理。若代理在某主機的網路卡上，卻回報另一台主機的 ID（例如複製的機器），該主機會是「身分未確認」，不再是「缺少代理」。
- *已確認*：分析師說明此代理執行於該主機，以及如何得知。它代替雲端 ID，因此所有關於 ID 矛盾的規則同樣適用；總覽會說明已驗證的主機中有多少以此為依據。它與雙方當時的樣貌綁定，90 天後或任一方變更時即失效，且不會自動恢復。

**什麼能證明缺少代理。** 只有在確知 ID 可用的地方，「找不到」才能作為證明。

- *每份清單都要證明自己的 ID。* 其中必須有一個代理能對應到它所宣告涵蓋、且屬於相同服務商的主機；否則它的所有代理都可能對應錯誤。其他清單的結果無法說明這一份，因此在同一次執行中多讀取一個帳號，不會改變此處的任何結論。若一個範圍有兩份清單，凡是列有代理的清單都必須各自證明。
- *類型不明的主機不會被悄悄略過。* 若清單未說明某台主機是否為執行中的正式環境 Linux，它就不列入任何百分比；因此只要有這類主機，就不顯示百分比，改為列出其數量。針對範圍的發現也不會因為「它們不算」而關閉：若它們會受影響，檢查結果即為「未知」。
- *覆蓋情形來自同一次比對。* 只有當對結果有影響的每份清單，其最新讀取結果都來自該次執行時，才視為目前的狀態；關於代理的發現也是如此。這些清單包括該雲端、該次執行讀取的每份代理清單，以及證明了 ID、或有主機具有相同 ID 或網路卡的其他雲端範圍。未宣告涵蓋該帳號的代理清單同樣會被搜尋，因此即使在其中一無所獲，它也對結果有影響。

**以檔案撰寫檢查。** 簡單類型的新檢查不應需要等待新版本。檢查可以是一個 YAML 檔案，說明它針對哪些主機，以及主機必須具備的一項條件：負責單位、環境標籤、核准的區域，或某個標籤。CLOUD-004、005 與 007 即以此方式撰寫並內附；其他檢查可透過已簽章的內容包（ADR 0046）提供，放在 `checks/` 資料夾中。

- *是資料，不是程式。* 檔案不含任何位址或運算式，只看得到執行時本來就會保留的欄位。含有未知鍵值的檔案會被拒絕，因此打錯字不會悄悄放寬檢查。
- *各公司不同的內容留在設定檔。* 缺少所需設定的檢查會等待而不執行，否則每台主機都會未通過。它所要求的標籤必須在 `approved_tags` 中：內容包無法擴大保留的內容。
- *先以測試模式執行。* 新檢查的發現會保留並加上標示，在分析師切換為正式之前不會產生告警，也不列入計數。若分析師為其中一項建立案件，表示需要跟進，因此會寫入該項的告警。此選擇在更新後仍會保留，與內容包規則相同（ADR 0037）。
- *檢查有變更時會被察覺。* 證據帶有所問內容（包含設定）的指紋。若發現是在檔案或核准清單變更後才通過，即使作者忘了增加版本，也會以 `check_changed` 標為「已除役」。內建檢查則保留其所依設定的指紋：環境、寬限時間、未對應代理的上限與讀取時間差的上限、每份代理清單的讀取方式與涵蓋範圍，HIDS-002 與 HIDS-005 另含心跳時限。其中任何一項變更後，先前的發現與覆蓋情形都視為過期，直到下次執行。
- *發現會保留標題與嚴重性*，因此檔案不在之後仍可閱讀。

**從發現到回應。** 過去缺少最後一環：回應劇本會略過所有檢查。劇本所等待的核准、所顯示的計畫與稽核紀錄都照原樣沿用（ADR 0012）。

- *只有指名該檢查的劇本。* 例如 `when = { rule_ids = ["check:CLOUD-002"] }`。針對「任何高嚴重性告警」的劇本是為攻擊而寫，因此仍會略過檢查。若劇本指名了伺服器沒有的檢查，伺服器會記錄警告。
- *在寫入告警時提議*，每項發現的每次出現只提議一次，即使伺服器的告警規則已關閉也一樣。無法儲存的提議會在下次執行後重新提出。若發現的告警早於劇本，則不會自動提議；分析師可自行提議。
- *執行前與每個步驟前都再確認一次。* 關於事件的告警永遠成立；發現則可能在有人核准前，或在第一個步驟等待緩慢的程式時就已修復。只有在發現仍未關閉，且其檢查所需的每份清單的最新讀取結果，依目前的檢查內容與設定仍顯示它時，才能提議、核准或開始一個步驟。若只有單方有較新的讀取結果（只有雲端，或只有 HIDS），由於尚未與另一方比對，也會停止。分析師可重新執行檢查，或拒絕該回應。
- *被中斷的步驟為「結果不明」*，無論原因是時間限制、訊號或重新啟動。「失敗」會讓人想再試一次，但第一次可能已經生效。之後的步驟不會執行，也不會自動重試。
- *沒有明確回覆的訊息也是如此。* 若通知送出後連線中斷或逾時，或接收端回應 5xx，該步驟為「結果不明」，不會再次送出；只有在無法連線，或收到「請求過多」時才會重試。PagerDuty 例外，因為它會略過同一告警的重複通知。告警本身的一般通知仍會重試：在那裡，收到兩次好過完全沒收到。
- *再做一次之前要先查看。* 若劇本上次在某告警的執行結果不明，只有表明已查看其結果的人才能再次提議。

**每次執行的報告。** 執行的結果必須能給沒有帳號的人看，例如安裝代理的團隊或稽核人員。每次執行結束時會寫入一頁 HTML：`GET /runs/{id}/report`。

- *只寫一次。* 發現會隨後續執行而改變，因此臨時產生的報告下週就會不同。此頁面是與狀態檔並存的檔案，並隨其執行紀錄一起移除（`keep_runs`）。
- *可確認是同一份。* 執行紀錄與稽核紀錄都保存該頁的 SHA-256；不相符的檔案會被拒絕。
- *先說明哪些內容沒有讀到*；只要還有主機沒有定論，就不會顯示百分比，與總覽相同。
- *英文與中文並列。* 收到的人無法切換語言。用語與網頁相同，來自同一份清單。
- *其中沒有任何會執行或載入的內容。* 沒有腳本、連結或外部字型；來自清單的名稱都經過跳脫處理。

**只用於一次執行的金鑰。** 只要取得資料磁碟區與主金鑰，就能使用已儲存的憑證，即使在沒有人執行檢查的日子也一樣。`POST /runs` 可改為附帶其連接器的憑證。

- *只在讀取完成前保留於記憶體中。* 它們不會出現在任何檔案、日誌、稽核紀錄或錯誤訊息中；拒絕時只指出欄位名稱，不引用內容。執行紀錄與稽核紀錄會記下哪些連接器使用了它們。
- *改變的是由誰詢問，而不是詢問什麼。* 位址、帳號、區域與操作仍以設定檔為準；若金鑰屬於其他 AWS 帳號，仍然讀不到任何內容。
- *不轉述雲端程式的訊息。* 除錯設定或登入輔助程式可能會印出金鑰，而排程的輸出會寫入日誌。腳本會捨棄 `aws`、`gcloud` 與 `security` 的錯誤訊息，只提供其結束代碼。
- *僅適用於雲端。* 雲端的命令列工具可產生數小時內到期的金鑰。HIDS 伺服器的權杖則是 MCP 用戶端的設定，由所有使用者共用。

**排程屬於電腦，而不屬於伺服器。** 要手動執行或每日執行，由操作者決定。一個小腳本會以 analyst 的 API 金鑰啟動執行並等待結束，另有範例示範如何由 launchd 啟動它。伺服器仍不會自行讀取任何內容；排程的執行與一般執行相同，稽核日誌中也有執行者名稱。腳本也能向已登入的 CLI 取得單次金鑰，因此每日執行不需要儲存雲端金鑰。

**未採用。** 產生 PDF 的功能：瀏覽器即可將頁面列印成 PDF。為檢查設計運算式語言：每種條件都有自己的原因，也有自己的「未知」情況，通用語言會把兩者都留給作者處理。從資料夾載入未簽章的檔案：製作內容包只多一個指令，而且能說明作者是誰。一次確認所有可能相符的主機：那等於一鍵把「可能」變成「已驗證」，卻沒有人看過。僅以主機名稱或位址作為可能相符的依據：兩者都會被重複使用。 為這些問題在每台主機上各建立一項發現（造成雜訊，且對象錯誤）。設定一個比例，低於該比例時不產生範圍發現：只要有一台正式環境主機無法比對，就仍有一台沒有人能保證，而且無論如何都只有一項發現。不經核准就執行的劇本：目前還沒有任何動作值得這樣的信任。發現關閉時自動關閉提議：做決定的人應該看得到曾經有過這項提議。關閉僅被停用之範圍的發現：其設定仍在，證據只是過舊，並非不存在。

**相容性。** `checks/state.json` 的結構版本為 4。舊檔案可直接讀取；只認得較舊版本的程式會以訊息拒絕新檔案，而不會錯誤讀取。在 API 中，發現的 `asset_id` 可能為 `null`，已結束紀錄的 `how` 多了四個值。更新後的第一次執行，每個雲端範圍最多可能多出三項發現，因此也會多出告警。回應的狀態可能為 `unknown`；若 `responses.json` 含有此狀態，0.11 之前的版本將無法啟動。
