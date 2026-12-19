# ADR 0046: Signed content packs and SigmaHQ import / 簽章內容包與 SigmaHQ 匯入

Status: accepted, 2026-12-19 (build spec 11, "content update channel and SigmaHQ import")

## English

**Why.** Rules, mappings and parsers ship inside the binary, so new detection content waits for a release, and nobody can tell whether a rule file copied onto a server is the one its author wrote. The platforms in the comparison ship content on their own channel (Splunk ES content updates, Elastic prebuilt rule packages, Sentinel content hub, Google SecOps curated detections). Public Sigma content, above all SigmaHQ, is the largest free source, but rust-soc could only test rules one file at a time and said nothing about which of thousands would work.

**What.**

- **Packs.** New crate `soc-content`. A pack is one file, `<name>-<version>.socpack`: gzip-compressed JSON with format 1, name, version, creation time, description and its text files by path, limited to `rules/` (Sigma), `parsers/` (VRL), `replays/`, `mappings.yml` and `README.md`. Paths must be plain relative paths (no `..`, no leading `/` or `.`, no backslash); names and versions are 1-64 letters, digits, `-`, `_`, `.`. A pack over 64 MiB, compressed or once decompressed, or with more than 20,000 files, is refused, so a gzip bomb stops at the limit.
- **Signatures.** Ed25519 (`ed25519-dalek`). `<pack>.sig` holds the signing public key, the pack's SHA-256 and the signature over its exact bytes. A server checks it against `[content] trusted_keys`; an unknown key, a changed byte or a malformed file is refused before the pack is read.
- **Commands.** `soc-server content keygen [--out <file>]` makes a key pair (secret written with mode 600, never overwriting); `content pack <dir> --name --version --key [--out]` builds and signs; `content update <file|https-url> [--apply]` verifies, prints each added (+), changed (~) and removed (-) file with rule titles, and with `--apply` installs; `content list` shows what is installed. Packs can be published as GitHub release assets: `update` fetches `<url>` and `<url>.sig`.
- **Install.** `<data_dir>/content/packs/<name>/` with `pack.json` (version, SHA-256, signing key, time, files). The new copy is written beside the old and swapped by rename, so a crash leaves one whole version. At start, with `[content] load_packs` (default true), the server loads every installed pack's rules (origin `sigma:pack/<name>/...`) and adds its `mappings.yml` sources after the bundled ones (on equal specificity the pack's wins). **Pack rules start in test mode** (ADR 0037): their alerts are kept but notify no one until an analyst switches them to live, and that choice survives later updates. Parsers and replays are installed for reference; a `[[parsers]]` entry can point at them.
- **SigmaHQ import.** `soc-server sigma import <dir> [--filter key=value]... [--out <dir>] [--json]` walks a folder (such as a SigmaHQ checkout's `rules/`), keeps rules matching every filter (`product`, `service`, `category`, `status`, `level`), translates them with the configured mappings, runs each over the bundled sample events in a throwaway local store and prints its sample hits, and lists every refused rule with the reason (the unsupported modifier, `no mapping for logsource ...`, a parse error), with counts per reason. `--out` copies the rules that translate into `<dir>/rules/` with their original text (and so their authors and license lines), ready for `content pack`.

**Not included.** No automatic update schedule: an admin runs `content update`. Rules load at the next start, not live. No key rotation or revocation list beyond editing `trusted_keys`. Parsers from packs are not registered by themselves. No minisign format. The import does not rewrite rules that fail; it says why.

## 中文

**為什麼。** 規則、對應與解析器都內建在執行檔中，新的偵測內容必須等待新版本；複製到伺服器上的規則檔是否為作者原本的版本，也無從確認。比較中的平台都以獨立管道發布內容（Splunk ES 內容更新、Elastic 預建規則套件、Sentinel 內容中心、Google SecOps 精選偵測）。公開的 Sigma 內容（尤其是 SigmaHQ）是最大的免費來源，但 rust-soc 過去只能逐一測試規則檔，無法得知數千條規則中哪些可用。

**做了什麼。**

- **內容包。** 新 crate `soc-content`。內容包是一個檔案 `<名稱>-<版本>.socpack`：gzip 壓縮的 JSON，含格式 1、名稱、版本、建立時間、說明，以及依路徑存放的文字檔，限於 `rules/`（Sigma）、`parsers/`（VRL）、`replays/`、`mappings.yml` 與 `README.md`。路徑必須是單純的相對路徑（不可有 `..`、不可以 `/` 或 `.` 開頭、不可有反斜線）；名稱與版本為 1 到 64 個字母、數字、`-`、`_`、`.`。超過 64 MiB（壓縮或解壓後）或超過 20,000 個檔案的內容包會被拒絕，因此 gzip 炸彈會在上限處停止。
- **簽章。** Ed25519（`ed25519-dalek`）。`<內容包>.sig` 含簽署用公鑰、內容包的 SHA-256 與對其完整位元組的簽章。伺服器依 `[content] trusted_keys` 驗證；未知的金鑰、任何位元組被修改或格式錯誤，都會在讀取內容包之前被拒絕。
- **指令。** `soc-server content keygen [--out <檔案>]` 產生金鑰對（私鑰以權限 600 寫入，不會覆蓋既有檔案）；`content pack <資料夾> --name --version --key [--out]` 建立並簽署；`content update <檔案|https 網址> [--apply]` 驗證後列出新增（+）、變更（~）、移除（-）的檔案與規則標題，加上 `--apply` 時安裝；`content list` 顯示已安裝的內容包。內容包可作為 GitHub release 附件發布：`update` 會下載 `<網址>` 與 `<網址>.sig`。
- **安裝。** 安裝於 `<data_dir>/content/packs/<名稱>/`，附 `pack.json`（版本、SHA-256、簽署金鑰、時間、檔案清單）。新版本先寫在舊版旁，再以重新命名交換，因此當機時只會留下其中一個完整版本。啟動時若 `[content] load_packs`（預設 true），伺服器會載入所有已安裝內容包的規則（來源 `sigma:pack/<名稱>/...`），並把其 `mappings.yml` 的來源加在內建對應之後（特定程度相同時以內容包為準）。**內容包規則以測試模式起始**（ADR 0037）：其告警會保留，但在分析師切換為正式前不通知任何人，而這個選擇在之後的更新中會保留。解析器與重播資料僅供參考安裝；`[[parsers]]` 可指向它們。
- **SigmaHQ 匯入。** `soc-server sigma import <資料夾> [--filter 鍵=值]... [--out <資料夾>] [--json]` 走訪資料夾（例如 SigmaHQ 的 `rules/`），保留符合所有篩選條件（`product`、`service`、`category`、`status`、`level`）的規則，以目前的對應轉換，在臨時本地儲存中對內建樣本事件執行並列出命中數，並列出每條被拒規則及原因（不支援的修飾詞、`no mapping for logsource ...`、解析錯誤），另依原因統計數量。`--out` 會把可轉換的規則以原文（保留作者與授權資訊）複製到 `<資料夾>/rules/`，可直接用於 `content pack`。

**未包含。** 沒有自動更新排程：由管理員執行 `content update`。規則在下次啟動時載入，而非即時。除了編輯 `trusted_keys` 外，沒有金鑰輪換或撤銷清單。內容包中的解析器不會自動註冊。不支援 minisign 格式。匯入不會改寫失敗的規則，只說明原因。
