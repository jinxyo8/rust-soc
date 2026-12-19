# ADR 0042: Archive of old events in object storage / 舊事件封存至物件儲存

Status: accepted, 2026-12-19 (build spec 7, "archive to object storage, searchable in place")

## English

**Why.** The store keeps events for `retention_days` (30 by default). Investigations, audits and retrohunts often need a year. Keeping a year in GreptimeDB or on the local disk costs far more than object storage, and every commercial SIEM in the comparison splits hot from archived data (Sentinel's archive and search jobs, Splunk's frozen buckets and Federated Search for S3, Google SecOps' 12-month default). rust-soc dropped a day for good once it left the store.

**What.**

- **New crate `soc-archive`.** `[archive]` sets `url` (`s3://bucket/prefix`, `gs://bucket/prefix` or `file:///path`; credentials from the environment, as for object-storage sources), `keep_days` (default 365, must be more than `retention_days`), `max_range_days` for one archive search (default 366) and `options` passed to object_store (such as `aws_region` or `aws_endpoint` for MinIO).
- **Layout.** `dt=<YYYY-MM-DD>/source_type=<name>/<uuid>.parquet` (Zstandard, the events schema, at most 50,000 rows per file) and `dt=<YYYY-MM-DD>/manifest.json` with each file's path, source type, rows, bytes and SHA-256. The manifest is written last and is the only list of a day's files that search reads, so a half-written day is never seen; files it does not name (an older copy, a failed pass) are deleted after it is written.
- **When.** An hourly task archives a day once it is within a day of leaving the store (day D when D ≤ today − (retention_days − 1)). It reads the day through the store's own SQL a page of 10,000 rows at a time in (time, uid) order, so it works on both backends; the rows go back into Arrow with the events schema, and a value that does not fit fails the day rather than dropping it. If the store holds more rows for an archived day than its manifest (late events), the day is written again. Days older than `keep_days` are deleted from the archive, manifest first. With the local backend, retention only removes a day once the archive holds it; an archive that keeps failing shows as a health problem and the disk keeps the days. GreptimeDB drops rows by its own TTL, so the task looks at the last week of due days there.
- **Search in place.** `POST /api/v1/query` and `/query/pipe` take `"archive": true`. The query is checked first (with the archive's longer range limit and four times the query timeout), which gives its time range; only the manifests of the days in that range are read, and DataFusion reads those Parquet files directly from object storage. With the local backend `events` is the union of the archived days before the oldest hot day and the hot days, so no row is counted twice. GreptimeDB's hot days cannot join a DataFusion query, so there an archive search reads the archive only and says so when the range reaches past the newest archived day. The answer carries `archive` (days and files read, where hot days start, a note). The search page shows an "Include archive / 包含封存" switch when `[archive]` is set, with a warning that it is slower and costs money per request.
- **Checks.** `GET /api/v1/archive` (viewer) shows days, rows, bytes, oldest, newest, the last pass and its error, and the location as scheme and bucket only. `POST /api/v1/archive/verify` (admin, audited) reads files back and lists any missing, resized or with a different SHA-256. Health shows a failing pass.

**Not included.** The spec's "done when" (a 90-day hot / 365-day archive split on the lab with an S3 bucket) needs a bucket and the lab server, which stay with jhin; the tests use a local folder through the same object_store code. GreptimeDB days older than the last week of due days when the archive is first turned on are not back-filled. Archive files are not compacted, and search lists files from manifests rather than partition pruning in DataFusion.

## 中文

**為什麼。** 事件儲存只保留 `retention_days` 天（預設 30）。調查、稽核與回溯獵捕常需要一年的資料。在 GreptimeDB 或本機磁碟保存一年，成本遠高於物件儲存；比較中的商業 SIEM 都將熱資料與封存資料分開（Sentinel 的封存與搜尋工作、Splunk 的 frozen bucket 與 S3 聯合搜尋、Google SecOps 預設 12 個月）。rust-soc 過去在資料離開儲存後就永久失去該日。

**做了什麼。**

- **新 crate `soc-archive`。** `[archive]` 設定 `url`（`s3://bucket/prefix`、`gs://bucket/prefix` 或 `file:///path`；憑證來自環境變數，與物件儲存來源相同）、`keep_days`（預設 365，必須大於 `retention_days`）、單次封存搜尋的 `max_range_days`（預設 366），以及傳給 object_store 的 `options`（例如 MinIO 用的 `aws_region`、`aws_endpoint`）。
- **配置。** `dt=<YYYY-MM-DD>/source_type=<名稱>/<uuid>.parquet`（Zstandard 壓縮、事件結構，每檔最多 50,000 列），以及 `dt=<YYYY-MM-DD>/manifest.json`，記錄每個檔案的路徑、來源類型、列數、位元組數與 SHA-256。manifest 最後寫入，且是搜尋讀取的唯一檔案清單，因此不會讀到寫到一半的日期；寫入後會刪除 manifest 未列出的檔案（舊副本或失敗的執行留下的檔案）。
- **時機。** 每小時的工作會在某日距離離開儲存不到一天時封存它（D ≤ 今天 −（retention_days − 1））。它透過儲存本身的 SQL 依（time, uid）順序每次讀取 10,000 列，因此兩種後端都適用；資料列會以事件結構轉回 Arrow，不符合欄位型別的值會讓該日失敗，而不是被丟棄。若儲存中某個已封存日期的列數多於 manifest（遲到的事件），會重寫該日。超過 `keep_days` 的日期會從封存中刪除（先刪 manifest）。本地後端只在封存已保存某日後才透過保留期限刪除它；封存持續失敗時會顯示為健康問題，磁碟上的資料會保留。GreptimeDB 以自身 TTL 刪除資料列，因此該工作會檢查最近一週到期的日期。
- **就地搜尋。** `POST /api/v1/query` 與 `/query/pipe` 接受 `"archive": true`。查詢先經檢查（使用封存較長的範圍上限及四倍的查詢逾時），取得時間範圍；只讀取範圍內日期的 manifest，DataFusion 直接從物件儲存讀取這些 Parquet 檔案。本地後端時，`events` 為最舊熱資料日之前的封存日期與熱資料的聯集，因此不會重複計算。GreptimeDB 的熱資料無法加入 DataFusion 查詢，因此封存搜尋只讀取封存，範圍超過最新封存日期時會提示。回應包含 `archive`（讀取的天數與檔案數、熱資料起始日、提示）。設定 `[archive]` 時，搜尋頁會顯示「Include archive / 包含封存」開關，並警告速度較慢且每次請求可能產生費用。
- **檢查。** `GET /api/v1/archive`（viewer）顯示天數、列數、位元組數、最舊與最新日期、上次執行及錯誤，位置只顯示 scheme 與 bucket。`POST /api/v1/archive/verify`（admin，會記錄稽核）讀回檔案，列出遺失、大小不符或 SHA-256 不同的檔案。健康頁會顯示失敗的封存執行。

**未包含。** 規格的完成條件（在實驗室以 S3 bucket 做到 90 天熱資料／365 天封存）需要 bucket 與實驗室伺服器，留給 jhin；測試透過相同的 object_store 程式碼使用本機資料夾。首次啟用封存時，GreptimeDB 中早於最近一週到期日的資料不會補封存。封存檔案不會合併，搜尋依 manifest 列出檔案，而非使用 DataFusion 的分區裁剪。
