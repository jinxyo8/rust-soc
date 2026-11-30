# ADR 0017: Settings an admin changes on the web / 管理员在网页上修改的设置

Status: accepted, 2026-11-30

## English

**What.** Admins get a Settings page in the web UI. It sets the AI provider (address, model, API key, masking, the investigation agent and its limits) and lists, adds, replaces and deletes stored secrets. The rest of the config stays in the file.

**Why start with AI.** It is what people change after the first start: they pick a provider, paste a key, try another model. Doing that on a server meant copying the config out of the container, editing it, mounting it and restarting. Sources, parsers and detections are more often kept in files under version control, and they come later if people ask.

**Where settings live.** `settings.json` in the data directory, written atomically and readable only by the server's user. It holds the AI settings, who saved them and when. Once saved, they replace `[ai]` from the config file until an admin chooses "Use the config file", which deletes them. The page always says which one is in use. Keeping the file's `[ai]` untouched means a broken web change can be undone without editing files.

**Applied at once.** The provider, ask mode and investigation agent are built from the settings in use and swapped as one unit. A request takes the current one when it starts, so a change never cuts off a request in flight. The investigation agent's per-user and concurrency counters start again after a change. A key changed through the secrets API is applied the same way. Other secrets are still read at startup.

**The key.**
- It goes to the encrypted secret store under the config's `api_key_env` name (default `SOC_AI_API_KEY`). The web cannot change that name: otherwise an admin could point it at another secret, such as the SMTP password, and send it to a provider.
- The key is write-only. The API reports `set`, `missing` or `withheld`, never the value.
- **A stored key is only sent to the address it was entered for.** An admin cannot read secrets, and without this rule they could still get one by pointing the address at their own server. The server records the origin (`scheme://host:port`) that the key was entered with. It sends the key only to that origin, or to the origin in the config file's `[ai]`, which the operator set together with the key. After the address moves to another host, the page says the key is withheld until it is entered again.

**Checks.** The address must be `http://` or `https://`, with no user name in it. The model is 1 to 200 characters. Limits are bounded: timeout 1 to 600 s, 1 to 20 queries per investigation, 1 to 16 at once, 1 to 1,000 per user per hour. The key is one line of at most 4,096 characters. Every change, reset and test goes to the audit log with the fields changed and whether the key changed, never the key. The test sends one fixed message ("Reply with the single word OK.") and no event data.

**Not included.** Editing sources, parsers, detections, notification channels or users on the web. A history of settings, with undo. Pointing the address at internal hosts is not blocked; only admins can set it, and the audit log records each change.

## 中文

**内容。** 管理员在网页界面中有一个设置页面。它可以设置 AI 服务商（地址、模型、API 密钥、脱敏、调查代理及其限制），并列出、添加、替换和删除存储的密钥。其余配置仍在配置文件中。

**为什么先做 AI。** 首次启动之后，人们最常修改的就是它：选择服务商、粘贴密钥、换一个模型试试。在服务器上做这些，原来需要把配置从容器中复制出来、修改、挂载，然后重启。数据源、解析器和检测规则更常作为文件放在版本控制中，如果有需要，以后再加入。

**设置保存在哪里。** 数据目录中的 `settings.json`，原子写入，只有服务端用户可以读取。它保存 AI 设置，以及保存者和保存时间。保存后，它会替代配置文件中的 `[ai]`，直到管理员选择"改用配置文件"将其删除。页面始终会说明当前使用的是哪一个。保持配置文件中的 `[ai]` 不变，意味着网页上改坏了也不用编辑文件就能恢复。

**立即生效。** 服务商、提问模式和调查代理根据当前使用的设置构建，并作为一个整体替换。每个请求在开始时取用当前的版本，因此修改不会中断正在进行的请求。修改后，调查代理按用户和并发的计数会重新开始。通过密钥 API 修改的密钥也以同样方式生效。其他密钥仍在启动时读取。

**密钥。**
- 密钥以配置中 `api_key_env` 的名称（默认 `SOC_AI_API_KEY`）存入加密密钥存储。网页上不能修改这个名称：否则管理员可以把它指向另一个密钥（例如 SMTP 密码），再发送给服务商。
- 密钥只能写入。API 只报告 `set`、`missing` 或 `withheld`，从不返回值。
- **存储的密钥只会发送到输入它时的地址。** 管理员无法读取密钥；如果没有这条规则，他们仍可以把地址指向自己的服务器来获取密钥。服务端会记录输入密钥时的来源（`scheme://host:port`），只把密钥发送到这个来源，或者配置文件 `[ai]` 中的来源（运维人员是和密钥一起设置它的）。地址改到其他主机后，页面会提示密钥被暂扣，直到重新输入。

**检查。** 地址必须是 `http://` 或 `https://`，且不能包含用户名。模型为 1 到 200 个字符。各项限制都有范围：超时 1 到 600 秒，每次调查 1 到 20 条查询，同时 1 到 16 个，每用户每小时 1 到 1000 个。密钥为一行，最多 4096 个字符。每次修改、恢复和测试都会写入审计日志，包括修改了哪些字段以及密钥是否修改，但从不包含密钥本身。测试只发送一条固定消息（"Reply with the single word OK."），不含任何事件数据。

**不包含。** 在网页上编辑数据源、解析器、检测规则、通知渠道或用户。设置的历史记录和撤销。没有禁止把地址指向内部主机；只有管理员可以设置它，并且每次修改都记录在审计日志中。
