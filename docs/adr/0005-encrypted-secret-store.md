# ADR 0005: Encrypted secret store / 加密密钥存储

Status: accepted, 2026-11-27. Supersedes the note in ADR 0004 that TOTP secrets are stored unencrypted.

## English

**What.** `soc-secrets` holds the `Secrets` trait that every module uses to look up credentials by name, a master key, and an encrypted store (`secrets.json`). The server reads all credentials through it: source secrets (M365 client secret, HTTP source tokens), notification secrets (SMTP password, webhook signing keys and token-bearing URLs), the AI key, the GreptimeDB password and the API token. `soc-auth` encrypts users' TOTP secrets with the same key.

**Encryption.** XChaCha20-Poly1305 with a random 192-bit nonce per value. The secret's name (or `totp:<user id>`) is the associated data, so a value cannot be moved to another name or user. Any change to a stored value is detected. Values are stored as `enc:v1:<hex nonce‖ciphertext>`.

**Master key.** 256 bits from `SOC_MASTER_KEY` (hex or base64), else a key file (default `master.key` in the data directory, created on first start with mode 0600). The store records a key id (a hash of the key, not secret); starting with a different key fails with both ids in the message instead of reading garbage. Operators should keep the key outside the data directory or volume and back it up separately.

**Lookup order.** Stored secret first, then the environment variable of the same name, so existing environment-based setups keep working and can move into the store one secret at a time.

**Management.** `soc-server secret set|list|delete` (values from stdin or `SOC_SECRET_VALUE`, never argv) with the server stopped, or the admin API `/api/v1/secrets`, which lists names and dates only and audits changes by name. Most modules read secrets at startup; restart after a change.

**Migration.** TOTP secrets written in plain text by an earlier version are encrypted the first time the server starts with a key. Without the key, encrypted TOTP secrets cannot be used and MFA sign-in fails closed.

**Later.** Master key rotation (re-encrypt everything under a new key), and external key providers (cloud KMS, Vault) behind the same `Secrets` trait.

## 中文

**内容。** `soc-secrets` 提供各模块按名称查找凭据的 `Secrets` trait、主密钥，以及加密存储（`secrets.json`）。服务端所有凭据都通过它读取：数据源密钥（M365 客户端密钥、HTTP 数据源令牌）、通知密钥（SMTP 密码、Webhook 签名密钥及包含令牌的 URL）、AI 密钥、GreptimeDB 密码和 API 令牌。`soc-auth` 用同一主密钥加密用户的 TOTP 密钥。

**加密。** XChaCha20-Poly1305，每个值使用随机 192 位 nonce。密钥名称（或 `totp:<用户 id>`）作为关联数据，因此加密值不能被挪用到其他名称或用户。对存储值的任何篡改都会被发现。存储格式为 `enc:v1:<十六进制 nonce‖密文>`。

**主密钥。** 256 位，来自 `SOC_MASTER_KEY`（十六进制或 base64），否则来自密钥文件（默认是数据目录中的 `master.key`，首次启动时以 0600 权限创建）。存储中记录密钥 id（密钥的哈希，不是秘密）；用不同密钥启动会报错并给出两个 id，而不是读出乱码。运维人员应将主密钥保存在数据目录或数据卷之外，并单独备份。

**查找顺序。** 先查加密存储，再查同名环境变量，因此基于环境变量的现有配置仍然可用，并可逐个迁移到存储中。

**管理。** 在服务停止时使用 `soc-server secret set|list|delete`（值来自标准输入或 `SOC_SECRET_VALUE`，不会出现在命令行参数中），或使用管理 API `/api/v1/secrets`，该 API 只列出名称和时间，并按名称审计变更。大多数模块在启动时读取密钥，修改后需重启。

**迁移。** 早期版本以明文保存的 TOTP 密钥，会在服务首次带主密钥启动时被加密。没有主密钥时，已加密的 TOTP 密钥无法使用，多因素登录会拒绝通过（失败即关闭）。

**后续。** 主密钥轮换（用新密钥重新加密所有内容），以及在同一 `Secrets` trait 之后接入外部密钥服务（云 KMS、Vault）。
