# ADR 0004: Local accounts with TOTP MFA / 本地账号与 TOTP 多因素登录

Status: accepted, 2026-11-27

## English

**What.** `soc-auth` adds users with roles (viewer, analyst, admin), Argon2id password hashes, TOTP multi-factor sign-in (RFC 6238) with ten one-time recovery codes, and server-side sessions. The API (`soc-api`) checks a session, a role per route group, and records the acting user in the audit log. The first admin is created with `soc-server create-admin`.

**Sign-in.** Password first; with MFA set up, a five-minute challenge must be answered with a TOTP code or a recovery code. With `require_mfa` (default on) and no MFA yet, the session may only set MFA up. Unknown users and wrong passwords get the same error and take the same time. Five failures (passwords or codes) lock the account for 15 minutes. A TOTP code is accepted for one step either side and never twice.

**Sessions.** Random 256-bit tokens; only their SHA-256 hashes are stored. They end after 8 idle hours or 24 hours, on sign-out, password change (other sessions), disabling, MFA reset or deletion. Browsers get an HttpOnly, SameSite=Strict cookie (`Secure` when `cookie_secure` is on); cookie requests that change something must also send `X-SOC-Request: 1`, which other sites cannot add, as a second CSRF guard. API clients send the token as a bearer token.

**Compatibility.** `SOC_API_TOKEN` stays as a service credential with the admin role. Before any user exists and with no token, the API is open as before; the server logs a warning.

**Storage.** One JSON file (`users.json`, mode 0600), replaced atomically. TOTP secrets are stored as-is there until the encrypted secret store lands. `create-admin` edits the file directly, so it runs while the server is stopped.

**Later.** SSO (SAML, OIDC) and LDAP (Plus add-ons) authenticate into the same `Principal` and roles. Per-user API keys and per-index permissions build on the same model.

## 中文

**内容。** `soc-auth` 提供带角色（viewer、analyst、admin）的用户、Argon2id 密码哈希、TOTP 多因素登录（RFC 6238）及 10 个一次性恢复码，以及服务端会话。API（`soc-api`）校验会话、按路由组检查角色，并在审计日志中记录操作用户。第一个管理员通过 `soc-server create-admin` 创建。

**登录。** 先验证密码；已设置 MFA 时，需在 5 分钟内用 TOTP 验证码或恢复码完成验证。开启 `require_mfa`（默认开启）且尚未设置 MFA 时，会话只能用于设置 MFA。未知用户和错误密码返回相同错误、耗时相同。连续 5 次失败（密码或验证码）锁定账号 15 分钟。TOTP 验证码允许前后各一个时间步的偏差，且不能重复使用。

**会话。** 256 位随机令牌，只存储其 SHA-256 哈希。空闲 8 小时或总计 24 小时后失效；退出登录、修改密码（其他会话）、禁用、重置 MFA 或删除用户时也会失效。浏览器使用 HttpOnly、SameSite=Strict 的 Cookie（开启 `cookie_secure` 时带 `Secure`）；用 Cookie 发起的修改类请求还必须带 `X-SOC-Request: 1` 头，其他网站无法添加该头，作为第二道 CSRF 防护。API 客户端以 Bearer 令牌方式发送。

**兼容性。** `SOC_API_TOKEN` 继续作为具有管理员角色的服务凭据。在没有任何用户且未设置令牌时，API 与以前一样保持开放，服务端会记录警告。

**存储。** 一个 JSON 文件（`users.json`，权限 0600），原子替换。在加密密钥存储完成前，TOTP 密钥以原文存于该文件。`create-admin` 直接修改该文件，因此须在服务停止时运行。

**后续。** SSO（SAML、OIDC）和 LDAP（Plus 附加组件）认证后映射到相同的 `Principal` 和角色。按用户的 API 密钥和按索引的权限基于同一模型。
