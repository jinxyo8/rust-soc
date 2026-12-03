# ADR 0022: AI v1, two investigators, checked citations and escalation / AI v1：兩位調查者、核驗引用與升級

Status: accepted, 2026-12-03

## English

**Why.** Automatic triage (ADR 0018) gives every serious alert a first look, but its report is only a note: it cannot escalate, nothing checks what it claims, and the research on SOC agents found that "empty searches, so benign" is how real attacks get dismissed. The 2026-12-03 design review (`SOC-AI-Agents-Research.md`) proposed two logical agents, a raw event ID behind every accepted fact, zero model calls before the first alert, and escalation decided by code. This ADR is the first, deliberately small version of that.

**What.**

- **The first alert never waits for a model.** Detection, history and delivery (ADR 0003, and the fixes of roadmap step 1) run without AI. Everything below happens after, on alerts that already fired.
- **Every finding cites events.** The investigators end each finding with `[evt:<uid>]`. Rust (`soc_investigate::evidence`) checks each citation twice, at no model cost: the id was shown to the model (in a `uid` or `event_uids` column of the alert or of a result), and a query that Rust builds, not the model, finds it in the events table. The second check matters because the model writes its own SQL and could return `SELECT 'x' AS uid`. Findings are marked verified, failed or uncited in the report; only verified ones count as evidence.
- **A dismissal needs evidence.** A benign or false-positive verdict without one verified finding becomes unknown, with the model's verdict shown. This applies to analysts' investigations too.
- **Two investigators.** The main investigator looks at the whole alert. The identity and business investigator follows a user or session from login through MFA, session, authorization and the operation that completed, names the first broken link, and abstains (unknown) when the logs do not tell. It runs in automatic triage when the alert names a user or session or the main investigator asks a question (`identity_question`), and only when its result could still change the outcome: not when the main result is already escalated. It sees the main investigator's question, not its findings, so it is a separate second look. Both run in one slot and count as one automatic run (at most `investigate_steps` + `identity_steps` queries).
- **Combining, in Rust.** The main result stands unless the identity investigator finds a true positive: the second look can raise, never lower. Its "unknown" is an abstention. Two dismissals keep the lower confidence; two true positives the higher.
- **Escalation, in Rust.** When an investigator's own result is a true positive with at least medium confidence and at least one of its own verified findings, or when the logs held text written to instruct an AI, the alert goes into a case (its own, or a new one) at one level above its severity and at least high, with the evidence as a comment, and the `escalate_notify` channels get a message that carries the verified findings and their event ids, never text quoted from the logs. Escalation only raises: the alert keeps its status, nothing is closed, dismissed or lowered, and a case an analyst closed stays closed and is not paged about. The case is written before the notes, so a crash between them does not lose the escalation.
- **Settings.** `auto_identity` (on), `identity_steps` (4), `auto_escalate` (on), `escalate_notify` (none), in `[ai]` and on the Settings page. Unknown channel names are refused at startup and on save. `auto_investigate` stays off by default because it sends logs to a provider; the example config now suggests `medium`.

**Not included (later steps).** Checking that a cited event supports the specific claim (field and value), a token budget per case, a single re-check when the two investigators conflict, typed tasks planned by the main investigator, durable task state across restarts, and the second investigator on the analysts' button (it stays main-only for now).

## 繁體中文

**原因。** 自動研判（ADR 0018）讓每個重要告警都先被看過一次，但報告只是一則備註：它不能升級，沒有人核驗它說的話，而 SOC Agent 的研究發現，「查不到東西，所以正常」正是真實攻擊被放過的方式。2026-12-03 的設計審查（`SOC-AI-Agents-Research.md`）提出兩個邏輯 Agent、每個被採納的事實背後都要有原始事件 ID、首次告警前不呼叫模型，以及由程式決定升級。本 ADR 是其第一個、刻意縮小的版本。

**內容。**

- **首次告警從不等待模型。** 偵測、歷史紀錄與投遞（ADR 0003，以及路線圖第 1 步的修正）不經過 AI。以下所有動作都發生在告警觸發之後。
- **每項發現都引用事件。** 調查者在每項發現結尾加上 `[evt:<uid>]`。Rust（`soc_investigate::evidence`）不花模型成本，對每個引用核驗兩次：該 ID 曾出示給模型（出現在告警或查詢結果的 `uid` 或 `event_uids` 欄位），而且由 Rust 而非模型組成的查詢能在 events 表中找到它。第二道核驗很重要，因為模型自己寫 SQL，可能回傳 `SELECT 'x' AS uid`。報告中會把發現標為已核驗、核驗失敗或未引用；只有已核驗的才算證據。
- **駁回需要證據。** 沒有任何已核驗發現的「正常」或「誤報」結論會改為「無法判斷」，並顯示模型原本的結論。分析師手動發起的調查也一樣。
- **兩位調查者。** 主調查者查看整個告警。身份與業務調查者追蹤使用者或工作階段，從登入、MFA、工作階段、授權到完成的操作，指出第一個斷掉的環節，日誌無法判斷時則棄權（unknown）。在自動研判中，當告警涉及使用者或工作階段、或主調查者提出問題（`identity_question`）時它才會執行，而且只在其結果仍可能改變結論時執行：主調查結果已升級時不再執行。它只看到主調查者的問題，看不到其發現，因此是獨立的第二次檢查。兩者共用一個名額，算作一次自動調查（最多 `investigate_steps` + `identity_steps` 條查詢）。
- **由 Rust 合併結論。** 除非身份調查者找到真實威脅，否則以主調查結果為準：第二次檢查只能提高、不能降低結論。它的「無法判斷」視為棄權。兩者都駁回時取較低的置信度；兩者都認定為真實威脅時取較高的置信度。
- **由 Rust 決定升級。** 當某位調查者自己的結論是真實威脅、置信度至少為中、且至少有一項它自己的已核驗發現，或日誌中有試圖向 AI 下指令的文字時，告警會放入案件（原本的案件或新案件），嚴重度比告警高一級且至少為高，並以證據作為評論；`escalate_notify` 頻道會收到訊息，內容只有已核驗的發現及其事件 ID，絕不包含日誌中引用的文字。升級只會提高：告警維持原狀態，不會關閉、駁回或調低任何項目；分析師已關閉的案件保持關閉，也不會再發通知。案件會在備註之前寫入，因此兩者之間當機也不會遺失升級。
- **設定。** `[ai]` 與設定頁面中的 `auto_identity`（開）、`identity_steps`（4）、`auto_escalate`（開）、`escalate_notify`（無）。啟動時與儲存時都會拒絕不存在的頻道名稱。`auto_investigate` 預設仍為關閉，因為它會把日誌傳給服務商；範例設定檔現在建議 `medium`。

**未包含（後續步驟）。** 核驗被引用的事件是否支持該項具體主張（欄位與值）、每個案件的 token 預算、兩位調查者衝突時的單次補查、由主調查者規劃的類型化任務、重啟後仍保留的任務狀態，以及分析師按鈕上的第二位調查者（目前仍只有主調查者）。
