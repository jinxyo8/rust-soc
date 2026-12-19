# ADR 0039: Single sign-on (OpenID Connect) and personal API keys / 單一登入（OpenID Connect）與個人 API 金鑰

Status: accepted, 2026-12-19 (v0.9 "team-ready", spec 4)

## English

**Why.** Local accounts (ADR 0004) work for one or two people. A team wants to sign in with the company's identity provider, leave when HR disables them there, and get their role from a group instead of an admin's memory. Scripts, Grafana and other tools today share the one admin API token, so every call looks like "api-token", with admin rights, and revoking it breaks everything at once. Splunk, Elastic, Graylog and Wazuh all offer SSO and per-user tokens; it is the first thing a team asks about.

**What.**

- **Sign-in with OpenID Connect.** `[auth.oidc]` names the provider's `issuer`, `client_id`, an optional `client_secret_env` (stored secret or environment variable; leave out for a public client) and the `redirect_url` registered with the provider (`https://<server>/api/v1/auth/oidc/callback`). The login page shows a button. The flow is the authorization-code flow with PKCE (S256), a `state` kept in memory for ten minutes (at most 1,000 at once, each usable once) and a `nonce` checked in the ID token. The ID token's signature, issuer, audience, expiry and nonce are checked by the `openidconnect` crate; the provider's discovery document and keys are read on first use, kept for an hour, and read again when a token fails to verify (key rotation). The HTTP client follows no redirects, waits 15 seconds and reads at most 1 MiB. Any provider with discovery works: Microsoft Entra ID, Okta, Keycloak, Authentik, Google.
- **Roles from the provider.** `role_claim` (default `groups`) is read from the verified ID token, as a string or a list. A value in `admin_groups` makes an admin, then `analyst_groups` an analyst; everyone else gets `default_role` (`viewer`, or `none` to refuse them). The role is set again on every sign-in, so a group change takes effect at the next sign-in; editing an SSO user's role in Settings lasts only until then. `require_mfa_claim = true` refuses tokens whose `amr` does not contain `mfa`. Google Workspace puts no groups in ID tokens: use `role_claim = "email"` (list addresses) or `"hd"` (the domain).
- **SSO users.** Created on first sign-in, linked by (issuer, subject), never by name, so renaming at the provider keeps the account. The name is the verified email, else `preferred_username`, else the subject. An SSO sign-in cannot take over a local user with the same name (it is refused and audited). SSO users have no password: password sign-in, password change and admin password reset refuse them. TOTP is not asked for (the provider does MFA; use `require_mfa_claim` to insist). A user whose groups give no role is disabled and told why; an admin's disable is not undone by signing in again. Sign-ins and refusals are audited as `auth.login` with `sso: true` and the groups.
- **`[auth] allow_local_login = false`** turns off password sign-in for everyone once SSO works (the login page then shows only the button). Keep a way back: turning it on again needs the config file.
- **Personal API keys.** `POST /api/v1/auth/keys` `{name, role?, days?}` makes a key for the signed-in user: `socak_` and 64 hex characters, shown once; only its SHA-256 is stored (`users.json`). Its role defaults to the user's and cannot be higher; every request acts with the lower of the key's role and the user's current role. Keys last 1 to 365 days (default 90), at most 20 per user. `GET /api/v1/auth/keys` lists your keys (admins: `?all=true` for everyone's; never the key or hash) with last use; `DELETE /api/v1/auth/keys/{id}` revokes (admins can revoke anyone's). A key is sent as `Authorization: Bearer`, never as the cookie. A disabled or deleted owner's keys stop working at once. A key cannot make keys, change the password or set up MFA. The audit log names the user; creating and revoking are audited. The UI has a "Keys" button next to "PW".
- **Production profile.** An `http://` issuer is listed as an exposure problem, like an open API.

**Not included.** SAML (most providers speak OIDC too). SCIM provisioning: a user deleted at the provider can no longer sign in, but their API keys keep working until they expire unless an admin disables the user here. Front-channel or back-channel logout. Group-to-role mapping per data source or rule (team-level permissions). Refresh tokens: sessions follow the server's own idle and maximum times.

**Security notes.** The `rsa` crate (pulled in by `openidconnect`) has the Marvin timing advisory for decryption; here it only verifies signatures, which the advisory does not cover. The callback answers with a small page that moves on to `/`, so the browser's next request is same-site and carries the `SameSite=Strict` session cookie.

## 繁體中文

**原因。** 本機帳號（ADR 0004）適合一兩個人使用。團隊需要以公司的身分提供者登入、在人資停用帳號時同步失去權限，並由群組而非管理員的記憶決定角色。目前腳本、Grafana 與其他工具共用唯一的管理員 API 權杖，因此每次呼叫都顯示為「api-token」並擁有管理員權限，撤銷它會讓所有東西同時中斷。Splunk、Elastic、Graylog 與 Wazuh 都提供 SSO 與每位使用者各自的權杖，這是團隊最先會問的事。

**內容。**

- **以 OpenID Connect 登入。** `[auth.oidc]` 設定提供者的 `issuer`、`client_id`、選用的 `client_secret_env`（儲存的密鑰或環境變數；公開用戶端可省略），以及在提供者註冊的 `redirect_url`（`https://<伺服器>/api/v1/auth/oidc/callback`）。登入頁會顯示按鈕。流程為含 PKCE（S256）的授權碼流程：`state` 存於記憶體十分鐘（同時最多 1,000 個，每個只能用一次），並在 ID 權杖中檢查 `nonce`。ID 權杖的簽章、簽發者、受眾、到期時間與 nonce 由 `openidconnect` crate 檢查；提供者的探索文件與金鑰在第一次使用時讀取、保留一小時，權杖驗證失敗時重新讀取（金鑰輪替）。HTTP 用戶端不跟隨重新導向，逾時 15 秒，最多讀取 1 MiB。任何支援探索的提供者皆可使用：Microsoft Entra ID、Okta、Keycloak、Authentik、Google。
- **角色來自提供者。** 從已驗證的 ID 權杖讀取 `role_claim`（預設 `groups`），值可為字串或清單。值在 `admin_groups` 中即為管理員，其次 `analyst_groups` 為分析師；其他人取得 `default_role`（`viewer`，或設為 `none` 拒絕登入）。每次登入都會重新設定角色，因此群組變更在下次登入時生效；在設定頁修改 SSO 使用者的角色只維持到下次登入。`require_mfa_claim = true` 會拒絕 `amr` 不含 `mfa` 的權杖。Google Workspace 的 ID 權杖不含群組：請改用 `role_claim = "email"`（列出信箱）或 `"hd"`（網域）。
- **SSO 使用者。** 首次登入時建立，以（issuer、subject）連結，而非名稱，因此在提供者端改名仍會對到同一帳號。名稱取已驗證的 email，否則取 `preferred_username`，否則取 subject。SSO 登入不能接管同名的本機使用者（會被拒絕並記錄稽核）。SSO 使用者沒有密碼：密碼登入、修改密碼與管理員重設密碼都會拒絕他們。不要求 TOTP（由提供者負責 MFA；要強制請用 `require_mfa_claim`）。群組未對應任何角色的使用者會被停用並告知原因；管理員停用的帳號不會因再次登入而恢復。登入與拒絕都以 `auth.login`（`sso: true`，含群組）記入稽核。
- **`[auth] allow_local_login = false`** 在 SSO 可用後關閉所有人的密碼登入（登入頁只顯示按鈕）。請保留退路：重新開啟需要修改設定檔。
- **個人 API 金鑰。** `POST /api/v1/auth/keys` `{name, role?, days?}` 為登入中的使用者建立金鑰：`socak_` 加 64 個十六進位字元，只顯示一次；只儲存其 SHA-256（`users.json`）。角色預設為使用者的角色且不能更高；每次請求以金鑰角色與使用者目前角色中較低者執行。金鑰有效 1 到 365 天（預設 90），每位使用者最多 20 把。`GET /api/v1/auth/keys` 列出自己的金鑰與最後使用時間（管理員可用 `?all=true` 列出所有人的；永不回傳金鑰或雜湊）；`DELETE /api/v1/auth/keys/{id}` 撤銷（管理員可撤銷任何人的）。金鑰以 `Authorization: Bearer` 傳送，不能當作 cookie。擁有者被停用或刪除時其金鑰立即失效。金鑰不能建立金鑰、修改密碼或設定 MFA。稽核記錄顯示使用者名稱；建立與撤銷皆有稽核。介面在「PW」旁新增「Keys」按鈕。
- **正式環境設定檔。** `http://` 的 issuer 會列為暴露問題，與開放的 API 相同。

**不包含。** SAML（多數提供者也支援 OIDC）。SCIM 佈建：在提供者端刪除的使用者無法再登入，但其 API 金鑰在到期前仍可使用，除非管理員在此停用該使用者。前端或後端通道登出。依資料來源或規則的群組權限（團隊層級權限）。更新權杖：工作階段遵循伺服器自己的閒置與最長時間。

**安全說明。** `openidconnect` 引入的 `rsa` crate 有針對解密的 Marvin 時序公告；此處只用於驗證簽章，不在該公告範圍內。回呼會回應一個轉往 `/` 的小頁面，讓瀏覽器的下一個請求屬於同站，帶上 `SameSite=Strict` 的工作階段 cookie。
