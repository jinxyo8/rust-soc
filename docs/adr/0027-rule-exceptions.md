# ADR 0027: Rule exceptions in the config / 在設定中定義規則例外

Status: accepted, 2026-12-04

## English

**Why.** Before a real rollout, every bundled rule meets things it cannot
know about: build servers that run hundreds of different shell commands, a
monitoring account with custom checks, a backup job that searches for key
files, a weekly inventory scan. Until now a deployment could only switch a
whole rule off, or copy and edit the rule file and stop getting updates. The
Caldera Discovery replay (#88) shows the cost: one Jenkins build is the only
false positive, and the only fix was to lose `linux_daemon_shell_commands`
everywhere.

**What.** `[[detections.exceptions]]` in the config:

```toml
[[detections.exceptions]]
rules = ["linux_daemon_shell_commands"]   # id, name or file name
reason = "Jenkins agents on the build hosts run varied shell commands"
expires = "2027-03-31"                    # optional, inclusive (UTC)
when = { User = "jenkins", ComputerName = ["ci-01", "ci-02"] }
```

- `when` is a Sigma selection, with modifiers (`"CommandLine|contains"`),
  translated through each rule's own log source like the rule itself, and
  added as `AND NOT COALESCE((...), FALSE)`. An event the selection cannot
  be decided on (a field it reads is missing or null) is kept, as with
  Sigma's own `not`; only events the selection matches are left out.
  (Until the trustworthy-pilot fix, a plain `AND NOT (...)` dropped such
  events too.)
- An exception on a **single rule** applies wherever the rule is used,
  correlations built on it included. On a **correlation**, it leaves the
  events out of that correlation only (its base rules are copied for it), so
  other rules on the same base still see them.
- A **reason** is required. It is appended to the rule's description
  ("Exceptions (events left out)"), so an analyst reading the rule, and the
  AI investigators, see what was tuned out and why.
- Past **`expires`** the exception stops applying and is listed under
  `failed` in `/api/v1/health`, as are exceptions that name no loaded rule or
  whose selection cannot be translated. A temporary exclusion cannot quietly
  become permanent, and a typo cannot silently do nothing.
- `soc-server sigma test` prints the SQL with exceptions applied, and exits
  with an error when any exception has a problem, so it can gate a config
  change in CI.
- **Policy** (added after the rollout-plan review): under `[detections]`,
  `exception_max_days = 90` requires an `expires` date at most 90 days ahead,
  and `exception_require_owner = true` requires an `owner`. An exception that
  breaks the policy is not applied and is reported like an expired one. Each
  name in `rules` is checked on its own: a typo next to a valid name is
  reported, while the valid name still applies.
- Expiry is checked again while the server runs: once an hour it compares
  the exceptions that may apply today with the ones it loaded with, and
  loads the rules again when they differ.

**Decisions.**

- *Config, not the API.* Exceptions change what the SOC can see, so they
  belong with the other reviewed settings (in Git, through Ansible) rather
  than in a click that leaves no trail. The API keeps on/off only.
  *Rejected:* exception records editable on the web, until there is an audit
  log for rule changes.
- *Sigma selection syntax.* Rule authors already know it, and the same
  translator handles fields, modifiers and log sources; no second filter
  language.
- *No exceptions by event id or alert.* They would hide one past alert, not
  a pattern; cases handle that.

**Not done.** Exceptions by time of day (maintenance windows); counting how
many events each exception removed (needed to review them; the risk-ledger
work will record suppressed matches); a host or user scope required by the
policy (today `when` can hold one, but nothing demands it).

## 繁體中文

**原因。** 正式部署前，每條內建規則都會遇到它無法預知的情況：執行數百種不同 shell
指令的建置伺服器、有自訂檢查的監控帳號、搜尋金鑰檔的備份工作、每週的資產掃描。過去
部署端只能整條關閉規則，或複製並修改規則檔（之後就收不到更新）。Caldera 偵察重播
（#88）說明了代價：唯一的誤報是一次 Jenkins 建置，而唯一的解法是全面關閉
`linux_daemon_shell_commands`。

**內容。** 在設定檔中加入 `[[detections.exceptions]]`（範例見上）：

- `when` 是 Sigma 選擇式（可用修飾詞，如 `"CommandLine|contains"`），依每條規則自己的
  日誌來源轉換，並以 `AND NOT COALESCE((...), FALSE)` 加入。選擇式無法判定的事件
  （它讀取的欄位缺少或為 null）會保留，與 Sigma 本身的 `not` 一致；只有符合選擇式的
  事件會被排除。（在「可信試點」修正之前，單純的 `AND NOT (...)` 也會把這類事件一併丟掉。）
- 加在**單一規則**上的例外，在該規則被使用的所有地方都生效（包含以它為基礎的關聯規則）；
  加在**關聯規則**上的例外只影響該關聯規則，其他使用同一基礎規則的規則不受影響。
- 必須寫明**原因**，原因會附加到規則說明中，分析師與 AI 調查者都看得到排除了什麼、為什麼。
- 過了**到期日**的例外會失效，並列在 `/api/v1/health` 的 `failed` 中；找不到規則或選擇式
  無法轉換的例外也一樣。暫時的排除不會悄悄變成永久，打錯字也不會默默失效。
- `soc-server sigma test` 會印出套用例外後的 SQL，且任何例外有問題時以錯誤結束，可在 CI
  中把關設定變更。
- **政策**（導入計畫審查後加入）：在 `[detections]` 下，`exception_max_days = 90` 要求
  到期日不超過 90 天，`exception_require_owner = true` 要求填寫負責人 `owner`。違反政策的
  例外不會套用，並像過期例外一樣回報。`rules` 中的每個名稱都會個別檢查：與有效名稱並列的
  錯字會被回報，有效的名稱仍會套用。
- 伺服器運行期間也會重新檢查到期：每小時比較今天可套用的例外與載入時的是否相同，不同就
  重新載入規則。

**決策。** 例外放在設定檔而非 API（影響 SOC 能看到什麼，應與其他設定一起審查、納入版本控制）；
沿用 Sigma 選擇式語法；不支援以事件 ID 或告警為單位的例外（那是案件處理的範圍）。

**未完成。** 依時段的例外（維護時段）；統計每個例外排除了多少事件（審查所需，風險帳本
工作會記錄被抑制的命中）；由政策強制要求主機或使用者範圍（目前 `when` 可以寫，但沒有強制）。
