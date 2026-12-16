# ADR 0033: Asset and identity inventory / 資產與身份清冊

Status: accepted, 2026-12-16 (v0.7, part 3 of "entity context")

## English

**Why.** Since ADR 0031 every alert is about one host, user or address, but nothing says whether that host is the payment database or a lab box. An analyst with ten medium cases cannot tell which one to open first, and a database whose logs stopped looks the same as a quiet one. Commercial SIEMs keep an asset and identity table for this (Splunk ES "assets and identities"). Part 2 (ADR 0032) added lists; the inventory reuses them.

**What.**

- **Two reserved lists.** `assets` has `host` and/or `ip` (an address or a range), `importance` (`critical`, `high`, `medium`, `low`; empty is medium) and optional `owner`, `role` and `silent_after` (`30m`, `24h`, `7d`, at most 30 days; needs a host). `identities` has `user`, `importance` and optional `owner` and `role`. They are made like any list: a file in `[[lists]]` (re-read on change) or Settings, Lists (admin, audited), and they still work in `lookup` and `expand`. A list with one of these names is checked when saved or read: an unknown importance, a bad range or duration, or a row with neither host nor ip is refused with its row number.
- **Matching.** `soc_lists::inventory::Inventory` answers for an alert's entity (ADR 0031): a host by its full name or its short name (before the first dot) on either side, case-insensitive; an address by the most specific range that holds it (a `/32` row before its `/24`), which is the range-keyed lookup ADR 0032 left for this part; a user by name. Session and column entities match nothing. The inventory is read again only after a list changes.
- **Alerts carry context.** An alert that fires about an inventory entity gets `context` (`kind` asset or identity, the matched `name`, `importance`, `owner`, `role`), set once when it fires (`DetectOptions::context`). Email, chat and webhook messages show an "Inventory:" line; the Alerts page tags critical and important assets and shows the record in the detail. A later inventory change does not rewrite past alerts.
- **Case priority.** A case gets `priority` 1 (act first) to 4 and `importance` (the highest among its alerts' entities), both worked out from its stored fields whenever it is served, so they never go stale. The severity is not changed: it stays what the rules said.

  | severity \ importance | low | medium or unknown | high | critical |
  |---|---|---|---|---|
  | critical | 1 | 1 | 1 | 1 |
  | high | 3 | 2 | 2 | 1 |
  | medium | 4 | 3 | 3 | 2 |
  | low, info | 4 | 4 | 4 | 3 |

  The Cases page shows P1 to P4 next to the severity.
- **Silent assets.** Every five minutes the server reads each host's last event time (one `GROUP BY` over twice the longest `silent_after`, within the query range limit) and lists assets with `silent_after` that sent nothing for longer. Health names each ("critical asset db01 has sent no events since …"), lists them under `silent_assets` and turns `degraded`. Hosts match by full or short name, as above.

**Not included.** Importing assets from Qingteng or a CMDB: that comes with the company pilot's content pack, which can write the `assets` list file. Risk scores per entity (RBA) stay parked. The entity page (part 5) will show the inventory record next to the entity's alerts and cases.

**Compatibility.** New fields only: `Alert.context`, `CaseAlert.importance`, and `priority` and `importance` in served cases (stored cases gain them on their next write and ignore them when read). Without `assets` or `identities` lists nothing changes, except that every case shows a priority from its severity.

## 繁體中文

**為什麼。** 自 ADR 0031 起，每則告警都針對一台主機、一個使用者或一個位址，但沒有任何資訊說明那台主機是支付資料庫還是實驗機。分析師手上有十個中級案件時，無從判斷先開哪一個；日誌已停止的資料庫，看起來也和單純沒有活動的資料庫一樣。商用 SIEM 為此維護資產與身份表（Splunk ES 的 assets and identities）。第 2 部分（ADR 0032）加入了清單，資產清冊沿用它。

**內容。**

- **兩個保留名稱的清單。** `assets` 有 `host` 和/或 `ip`（位址或範圍）、`importance`（`critical`、`high`、`medium`、`low`；空白為 medium），以及選填的 `owner`、`role` 與 `silent_after`（`30m`、`24h`、`7d`，最多 30 天；需要 host）。`identities` 有 `user`、`importance`，以及選填的 `owner` 與 `role`。建立方式與一般清單相同：`[[lists]]` 中的檔案（變更後重新讀取）或設定頁「清單」（管理員，有稽核記錄），在 `lookup` 與 `expand` 中也照常可用。使用這兩個名稱的清單在儲存或讀取時會檢查：未知的重要性、錯誤的範圍或時間長度，或沒有 host 也沒有 ip 的列，都會連同列號被拒絕。
- **比對方式。** `soc_lists::inventory::Inventory` 回答告警實體（ADR 0031）在清冊中的資料：主機以完整名稱或短名稱（第一個點之前）比對，兩邊皆可，不分大小寫；位址以包含它的最精確範圍比對（`/32` 的列優先於其 `/24`），這正是 ADR 0032 留給本部分的範圍鍵查找；使用者以名稱比對。工作階段與欄位實體不比對。清冊只在清單變更後重新讀取。
- **告警帶有清冊資訊。** 針對清冊實體的告警在觸發時加上 `context`（`kind` 為 asset 或 identity、比對到的 `name`、`importance`、`owner`、`role`），只在觸發時設定一次（`DetectOptions::context`）。電子郵件、聊天與 webhook 訊息會顯示「Inventory:」一行；告警頁會標示關鍵與重要資產，並在詳細資料中顯示該筆紀錄。之後的清冊變更不會改寫過去的告警。
- **案件優先級。** 案件有 `priority` 1（最先處理）到 4，以及 `importance`（其告警實體中最高者），兩者都在提供案件時由已儲存的欄位計算，因此不會過期。嚴重級別不變，維持規則給的級別。

  | 嚴重級別 \ 重要性 | low | medium 或未知 | high | critical |
  |---|---|---|---|---|
  | critical | 1 | 1 | 1 | 1 |
  | high | 3 | 2 | 2 | 1 |
  | medium | 4 | 3 | 3 | 2 |
  | low、info | 4 | 4 | 4 | 3 |

  案件頁在嚴重級別旁顯示 P1 到 P4。
- **沉默的資產。** 伺服器每五分鐘讀取每台主機最後一筆事件的時間（一次 `GROUP BY`，範圍為最長 `silent_after` 的兩倍，並受查詢範圍上限限制），列出設定了 `silent_after` 且超過該時間沒有事件的資產。健康頁面逐一列出（「critical asset db01 has sent no events since …」），放在 `silent_assets` 之下，狀態變為 `degraded`。主機比對方式同上。

**不包含。** 從青藤或 CMDB 匯入資產：這隨公司試點的內容包提供，內容包可以寫出 `assets` 清單檔。每個實體的風險分數（RBA）仍暫緩。實體頁面（第 5 部分）會在實體的告警與案件旁顯示清冊紀錄。

**相容性。** 只新增欄位：`Alert.context`、`CaseAlert.importance`，以及提供案件時的 `priority` 與 `importance`（已儲存的案件在下次寫入時會帶上它們，讀取時忽略）。沒有 `assets` 或 `identities` 清單時一切不變，只是每個案件都會顯示依嚴重級別得出的優先級。
