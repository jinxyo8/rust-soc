# ADR 0028: Slack and Telegram alert channels / Slack 與 Telegram 告警通道

Status: accepted, 2026-12-05

## English

**Why.** Alerts could go to a signed webhook or to email. Most teams watch Slack (or Mattermost) or Telegram, and a webhook receiver for each is work the operator should not have to do. The `Notifier` trait already takes any channel, so each new channel is one module in `soc-notify` and one `[[notify]]` type.

**Channels.**

- `slack`: POSTs `{"text": ...}` to an incoming-webhook URL. Mattermost, Rocket.Chat and other Slack-compatible receivers take the same body. `url_env` is required, not `url`: the URL is the credential.
- `telegram`: POSTs to `{api_base}/bot<token>/sendMessage`. `token_env` holds the token, `chat_id` is a number or `@name`, `thread_id` picks a topic, `silent` turns off the notification sound. `api_base` can point at a self-hosted Bot API server (https, or http to this machine).
- `email` already existed (SMTP); it is unchanged.

**Log text is untrusted.** The rows of an alert come from logs, so anyone who can write a log line can write into a chat message. Slack: `&`, `<` and `>` are escaped (so `<!channel>`, `<!here>` and `<url|label>` stay text), the table sits in a code block, and a fence inside the data is replaced so it cannot close the block. Telegram: no `parse_mode`, so Telegram applies no Markdown or HTML; link previews are off; a zero-width space after every `@` ends a `@username` mention, so a log line cannot make the bot ping a real user. Control characters are removed from all of it. The Slack table is cut to fit and the code block is always closed (no cut inside an `&amp;`). A message is cut at 3,500 (Slack) or 4,000 (Telegram, limit 4,096) characters.

**Secrets.** Errors and logs say only "timed out", "could not connect", "request failed" or the HTTP status, plus Slack's short error code or Telegram's `description` (both help find a wrong channel or chat id, neither holds the credential). Redirects are not followed, so a URL or token is never sent elsewhere. The bot token must look like `<digits>:<letters, digits, _ or ->` so it cannot change the request path.

**Short messages.** A chat message shows severity, rule name, counts and window, the description, the first five rows and the alert id; the SQL and the other rows are in the web UI. Alert rules and the AI escalation use the same channels by name, so nothing else changes.

**Not done.** Buttons to acknowledge from chat (needs an inbound endpoint and signature checks), Slack bot tokens and threads, Telegram message editing, and rate limiting beyond the existing retry policy.

## 繁體中文

**原因。** 告警原本只能送到帶簽名的 Webhook 或電子郵件。多數團隊使用 Slack（或 Mattermost）或 Telegram，不該要求維運人員為每一個自己寫接收程式。`Notifier` trait 本來就接受任何通道，因此每新增一種通道只需在 `soc-notify` 加一個模組與一種 `[[notify]]` 類型。

**通道。**

- `slack`：向 Incoming Webhook 網址 POST `{"text": ...}`。Mattermost、Rocket.Chat 與其他相容 Slack 的接收端接受相同內容。必須用 `url_env` 而不是 `url`：網址本身就是憑證。
- `telegram`：POST 到 `{api_base}/bot<令牌>/sendMessage`。`token_env` 存放令牌，`chat_id` 為數字或 `@名稱`，`thread_id` 指定主題，`silent` 關閉通知聲。`api_base` 可指向自架的 Bot API 伺服器（https，或僅限本機的 http）。
- `email` 原本就有（SMTP），未變更。

**日誌文字不可信。** 告警的資料列來自日誌，能寫入一行日誌的人就能寫入聊天訊息。Slack：`&`、`<`、`>` 會跳脫（`<!channel>`、`<!here>`、`<網址|標籤>` 維持文字），表格放在程式碼區塊內，資料中的程式碼圍欄會被替換而無法提前結束區塊。Telegram：不使用 `parse_mode`，因此 Telegram 不套用 Markdown 或 HTML；連結預覽關閉；每個 `@` 後面加一個零寬空格以中止 `@username` 提及，日誌中的一行無法讓機器人提及真實使用者。所有文字都會移除控制字元。Slack 的表格會縮短以符合長度，程式碼區塊一定會關閉（不會切在 `&amp;` 中間）。訊息長度上限為 3,500（Slack）或 4,000（Telegram，官方上限 4,096）個字元。

**密鑰。** 錯誤與日誌只寫「逾時」「無法連線」「請求失敗」或 HTTP 狀態，另加 Slack 的簡短錯誤碼或 Telegram 的 `description`（有助於找出錯誤的頻道或聊天室 ID，兩者都不含憑證）。不跟隨重新導向，因此網址或令牌不會被送到其他地方。機器人令牌必須符合 `<數字>:<字母、數字、_ 或 ->`，以免改變請求路徑。

**簡短訊息。** 聊天訊息顯示嚴重度、規則名稱、筆數與時間範圍、說明、前五列與告警 ID；SQL 與其餘資料列留在網頁介面。告警規則與 AI 升級依名稱使用同樣的通道，其他部分不變。

**尚未完成。** 從聊天室確認告警的按鈕（需要對外接收端點與簽名檢查）、Slack 機器人令牌與討論串、Telegram 訊息編輯，以及現有重試策略以外的頻率限制。
