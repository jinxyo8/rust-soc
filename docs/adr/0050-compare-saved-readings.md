# ADR 0050: What changed between two saved readings / 兩次已儲存讀取之間的變化

Status: accepted, 2026-12-31 (v0.12). First part of the HIDS coverage hunt.

## English

**Why.** A finding says what is wrong now. It does not say that the agent was fine yesterday, or that six others stopped in the same ten minutes. The saved readings hold both, and nobody could see it without comparing files by hand.

**Decision.** A page, and `GET /checks/changes`, compare two saved readings of one cloud scope: which agents went offline, which hosts lost theirs, whose identity became unclear, which hosts are new or gone, which agents went silent together, and which hosts have several open findings.

- **It works from what runs saved.** It contacts nobody, writes nothing and changes no finding. A saved reading holds nothing the checks have not judged already, so it only names the findings that are open.
- **Both readings are judged by the settings of today**, each at its own time, and by the code that judges a run. Otherwise a changed limit would look like a changed fleet.
- **Only what both runs read in full is compared.** Every agent inventory that covers the scope must be in both. A newer reading that lacks one is named above the result, because silence about it would read as "nothing changed since".
- **"Together" means last heartbeats within ten minutes**, among agents that went offline since the earlier reading. The page says that this is no cause.
- **Gone is not removed.** Only the provider's word that an instance is terminated says so.

**What the hosts in one state have in common.** Six hosts without an agent are one problem if all of them came from last month's image. The page looks for a group by owner, network (the /24 of a private address), launch time and public address, alone or two together, of at least 5 hosts, at least 90% of them in one bad state that is 4 times as rare elsewhere. It names the largest group per state with the counts on both sides, over the later reading and not only what changed. "Not provable" is no such state, since it proves nothing.

**Not by luck.** A search through hundreds of groups finds a striking one sooner or later. A group therefore counts only if as many hits in a blind draw of its size are so unlikely that the whole search would name one by luck in at most 1 of 100 cases (hypergeometric tail, times the number of groups of 5 or more and of states tried). So 5 hosts are enough where little else is wrong, and too few where much is. On made-up fleets with 40% of the hosts in a bad state and nothing behind it, 13 of 600 had a "pattern" before this rule and none after it; the hidden pattern in each of more than 200 other fleets was still found. The calculation takes hosts as independent. Hosts that were launched as one group are not, so a pattern can still have a dull reason.

This needs no AI. An AI would only be allowed to state what this code can recalculate, and what can be recalculated can be searched for: at no cost, with the same answer each time, and with nothing leaving the server. In a trial on 8 made-up fleets (2026-12-31) a model found the same 5 of 5 patterns as this search, and in 1 of 9 tries on fleets without one it named a coincidence, where the search named none. The search finds what coincides, and never a cause.

**An address is not an identity.** An agent that gives no cloud id and shares a private address with an instance makes it *unresolved*. When the agent names another machine, the shared address is a coincidence, since private addresses repeat across accounts, and the instance has no agent. This is the rule of ADR 0049, kept on purpose.

**Off by default**, with `[checks] compare_readings`. Viewers may read it, as they may read the findings and assets it is made of.

**Limits.** It reaches back as far as `keep_snapshots` (10 readings of a scope). Each list names at most 500 hosts; the counts are of all. Findings are those open now, not those of either reading.

**Not done.** Saving comparisons: they can be made again from the same readings. Reading afresh, or asking other sources: that is a run's work. A score: nobody could say what it rests on.

**Compatibility.** The state file is unchanged. Version 0.11 does not know the setting, so remove it from the config before going back.

## 繁體中文

**原因。** 發現說明現在哪裡有問題，但不會說明該代理昨天還正常，也不會說明另外六個代理在同樣的十分鐘內停止。已儲存的讀取包含這兩項資訊，但過去只能手動比較檔案才看得到。

**決定。** 新增一個頁面與 `GET /checks/changes`，比較同一雲端範圍的兩次已儲存讀取：哪些代理離線、哪些主機失去代理、哪些身分變得不明、哪些主機是新的或已消失、哪些代理同時失去回應，以及哪些主機有多項未解決的發現。

- **只使用執行所儲存的內容。** 不連線任何對象、不寫入任何內容，也不變更任何發現。已儲存的讀取中沒有檢查尚未判斷過的內容，因此只會指出目前未解決的發現。
- **兩次讀取都依目前的設定判斷**，各以其當時的時間為準，並使用與執行相同的程式碼。否則變更一項門檻，看起來就會像是主機群有變化。
- **只比較兩次執行都完整讀取的內容。** 涵蓋該範圍的每份代理清單都必須同時存在於兩次讀取。若較新的讀取缺少其中一份，會在結果上方指出，因為不提及會被解讀為「之後沒有變化」。
- **「同時」指最後心跳相距在十分鐘內**，且僅限於自先前讀取後離線的代理。頁面會說明這並不是原因。
- **消失不等於已移除。** 只有服務商表示主機已終止時才算。

**同一狀態的主機有何共同點。** 六台主機沒有代理，若都來自上個月的映像檔，就是同一個問題。頁面會依負責單位、網路（私有位址的 /24）、建立時間與公開位址，單獨或兩項組合，找出至少 5 台主機的群組，其中至少 90% 處於同一不良狀態，且該狀態在其他主機中的比例最多為四分之一。每種狀態只列出最大的群組與兩邊的數量，並以較新的讀取為準，不限於有變化的主機。「無法證明」不屬於此類狀態，因為它沒有證明任何事。

**並非巧合。** 搜尋數百個群組，遲早會找到看似顯著的一組。因此，只有當同樣大小的隨機抽樣出現這麼多命中的機率低到整次搜尋因巧合而指出群組的情形至多為百分之一時，該群組才算數（超幾何分布的尾端機率，乘以所嘗試的 5 台以上群組數與狀態數）。所以在其他問題很少時，5 台主機就足夠；問題很多時則不夠。在 40% 主機狀態不良且背後沒有原因的虛構主機群中，加入此規則前 600 組有 13 組出現「規律」，加入後為 0；另外 200 多組中隱藏的規律仍全部找到。此計算假設主機彼此獨立；同一批建立的主機並非如此，因此規律仍可能只有平凡的原因。

這項工作不需要 AI。AI 只會獲准陳述此程式能重新計算的內容，而能重新計算的內容就能搜尋：不需費用、每次答案相同，也沒有任何資料離開伺服器。在 8 組虛構主機群的試驗中（2026-12-31），模型找到的 5 個規律與此搜尋相同；在沒有規律的主機群 9 次測試中，模型有 1 次指出巧合，而此搜尋沒有。搜尋只找出巧合之處，絕不說明原因。

**位址不是身分。** 若代理沒有提供雲端 ID，但與某主機共用私有位址，該主機為「身分未確認」。若代理指明的是另一台機器，由於私有位址會在不同帳號間重複，共用位址只是巧合，該主機即為沒有代理。這是 ADR 0049 的規則，刻意保留。

**預設關閉**，由 `[checks] compare_readings` 啟用。檢視者可以閱讀，如同可以閱讀其所依據的發現與資產。

**限制。** 可回溯的範圍取決於 `keep_snapshots`（每個範圍 10 次讀取）。每份清單最多列出 500 台主機，數量則涵蓋全部。發現是目前未解決的項目，而非任一次讀取當時的項目。

**未採用。** 儲存比較結果：可由相同的讀取重新產生。重新讀取或詢問其他來源：那是執行的工作。評分：沒有人能說明分數的依據。

**相容性。** 狀態檔沒有改變。0.11 版不認得此設定，退回前請先從設定檔移除。
