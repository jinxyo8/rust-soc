# ADR 0041: OpenAPI document and rules as code / OpenAPI 文件與規則即程式碼

Status: accepted, 2026-12-19 (v0.9 "team-ready", spec 6)

## English

**Why.** Teams script their SIEM: a CI job that loads reviewed detection rules, a ticketing bot that reads alerts, a client in another language. Today they read the module docs in `soc-api` and guess the bodies. Splunk, Elastic, CrowdStrike and Chronicle publish their rule APIs and keep rules in files or Terraform. A published document lets a client be generated and makes every API change visible in review; NDJSON export and import let custom rules live in git like the Sigma rules already do.

**What.**

- **The document.** Every handler in `soc-api` carries `#[utoipa::path]` (utoipa 6, OpenAPI 3.1), and every route is added with `utoipa_axum::routes!`, which takes the method and path from that annotation: a route cannot be served without being in the document. A test also fails if a module adds a plain `.route(` (only `/`, `/mcp` and `/api/v1/openapi.json` itself are outside, and the last is documented by hand). 88 operations; operation ids are `<area>_<handler>` and unique, tags are the areas (alerts, cases, auth, ...). Security: bearer (personal API key, session token or the API token); the open routes (`/health`, `/ingest/{source}`, sign-in) say so. Rule bodies are typed (`RuleInput`, `AlertRule`, `RuleView`, `ExportedRule`, `ImportReport`, `Severity`, `ErrorBody`); other bodies are documented as JSON objects for now and gain types as the areas are touched. The alert queue, case list, history and volume list their query parameters.
- **Served and committed.** `GET /api/v1/openapi.json` (no sign-in) serves the document built at start. `docs/api/openapi.json` is the committed copy; the test `the_openapi_document_matches_the_committed_copy` fails when they differ, so CI catches an API change without the updated copy (`UPDATE_OPENAPI=1 cargo test -p soc-api openapi` writes it). The document passes `openapi-spec-validator`, and a client generated with `openapi-python-client` created a rule and read the alert queue against a local server.
- **Rules as code.** `GET /api/v1/alerts/rules/export` (viewer) gives the custom rules as NDJSON, one `ExportedRule` per line: the fields of `RuleInput` and the id. Rules from Sigma files, decoys and other managed sources are left out: they stay file-driven. `POST /api/v1/alerts/rules/import` (analyst; body NDJSON, at most 1,000 rules, blank lines skipped) checks every line with the same validation as create (SQL guard, channels, limits) and reports, per file line, `create` (no id, or an id not on this server: kept, so a rule moves between servers with its id), `update` (a custom rule with that id that differs), `unchanged`, or `error` (bad JSON, a managed rule's id, an id twice, a failed check). Nothing changes unless `?apply=true` and there are no errors; then the creates and updates are made and audited (`alert_rule.import`). Rules not in the file are not deleted. Export then import is a no-op.
- **CLI.** `soc-server rules export` and `soc-server rules import <file|-> [--apply]` call a running server's API (`--url`, default the `[api] listen` address) with `SOC_API_KEY`, so the same command works from a CI job against a remote server, and the server's checks are the only checks. `import` exits non-zero when any rule is refused.

**Not included.** Typed schemas for alerts, cases, dashboards and settings (planned, area by area). Deleting rules that are not in the file (a `--prune` would make a partial file dangerous). Exporting managed rules. A published client package.

## 繁體中文

**原因。** 團隊會用程式操作 SIEM：載入已審查偵測規則的 CI 工作、讀取告警的工單機器人、其他語言的用戶端。目前他們只能閱讀 `soc-api` 的模組說明並猜測內容格式。Splunk、Elastic、CrowdStrike 與 Chronicle 都公開規則 API，並把規則放在檔案或 Terraform 中。公開的文件能讓人產生用戶端，並讓每個 API 變更在審查中可見；NDJSON 匯出與匯入讓自訂規則像 Sigma 規則一樣放在 git 中。

**內容。**

- **文件。** `soc-api` 的每個處理函式都帶有 `#[utoipa::path]`（utoipa 6、OpenAPI 3.1），每條路由都以 `utoipa_axum::routes!` 加入，它從該註記取得方法與路徑：沒有記載在文件中的路由無法提供服務。若有模組加入一般的 `.route(`，測試也會失敗（只有 `/`、`/mcp` 與 `/api/v1/openapi.json` 本身在外，最後者以手動記載）。共 88 個操作；operation id 為 `<區域>_<處理函式>` 且不重複，標籤為各區域（alerts、cases、auth……）。安全性：bearer（個人 API 金鑰、工作階段權杖或 API 權杖）；開放路由（`/health`、`/ingest/{source}`、登入）會標明。規則相關內容有型別（`RuleInput`、`AlertRule`、`RuleView`、`ExportedRule`、`ImportReport`、`Severity`、`ErrorBody`）；其他內容目前以 JSON 物件記載，日後修改各區域時再補上型別。告警佇列、案件清單、歷史與告警量列出其查詢參數。
- **提供與提交。** `GET /api/v1/openapi.json`（不需登入）提供啟動時建立的文件。`docs/api/openapi.json` 是提交的副本；兩者不一致時，測試 `the_openapi_document_matches_the_committed_copy` 會失敗，因此 CI 能抓到未更新副本的 API 變更（以 `UPDATE_OPENAPI=1 cargo test -p soc-api openapi` 寫入）。文件通過 `openapi-spec-validator`，並以 `openapi-python-client` 產生的用戶端在本機伺服器上建立規則並讀取告警佇列。
- **規則即程式碼。** `GET /api/v1/alerts/rules/export`（檢視者）以 NDJSON 輸出自訂規則，每行一個 `ExportedRule`：`RuleInput` 的欄位加上 id。來自 Sigma 檔案、誘餌與其他受管來源的規則不輸出：它們仍由檔案管理。`POST /api/v1/alerts/rules/import`（分析師；內容為 NDJSON，最多 1,000 條，略過空白行）以與建立相同的驗證（SQL 防護、通道、限制）檢查每一行，並依檔案行號回報：`create`（沒有 id，或此伺服器沒有該 id：保留 id，讓規則帶著 id 在伺服器間移動）、`update`（該 id 的自訂規則有差異）、`unchanged`，或 `error`（JSON 錯誤、受管規則的 id、重複的 id、檢查失敗）。除非 `?apply=true` 且沒有錯誤，否則不會變更；套用時建立與更新規則並記入稽核（`alert_rule.import`）。檔案中沒有的規則不會被刪除。匯出後再匯入不會有任何變更。
- **命令列。** `soc-server rules export` 與 `soc-server rules import <檔案|-> [--apply]` 以 `SOC_API_KEY` 呼叫運行中伺服器的 API（`--url`，預設為 `[api] listen` 位址），因此同一指令可從 CI 對遠端伺服器執行，而且只有伺服器的檢查。有任何規則被拒時 `import` 以非零狀態結束。

**不包含。** 告警、案件、儀表板與設定的型別化結構描述（將逐區補上）。刪除檔案中沒有的規則（`--prune` 會讓不完整的檔案變得危險）。匯出受管規則。發布用戶端套件。
