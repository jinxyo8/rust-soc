# On-demand checks on one computer / 單機按需檢查

This page has an English half and a 繁體中文 half with the same content.
本頁分為英文與繁體中文兩部分，內容相同。

## English

rust-soc can run on a Mac (or any Docker host) as a small local tool that answers one question when you ask it: *which running production Linux instances have no verified HIDS coverage, and who follows up?* It needs no log source, no agent, no external database and no AI. Design: [ADR 0048](adr/0048-on-demand-checks.md).

What the local profile does and does not do:

- One container, one data volume, published on `127.0.0.1` only.
- Signing in is required (production profile).
- No log sources, AI, intel feeds, scheduled hunts, notifications or MCP server. No Vector token exists.
- **Only "Run now" and "Test connection" contact a provider.** Opening a page, refreshing, restarting the server and waking the computer read local state.

### First start

Run everything from the repository folder. You need Docker Desktop (or another Docker with Compose v2.24 or later) and about 10 GB of free disk for the first build, which compiles everything and can take half an hour. Later builds reuse it.

1. **Master key.** It encrypts stored credentials and MFA secrets. Create it once and keep it outside the repository and the data volume. On macOS the login keychain is a good place:

   ```sh
   security add-generic-password -a "$USER" -s rust-soc-pilot-master-key -w "$(openssl rand -hex 32)"
   ```

2. **Load the key** into the shell. Every `docker compose` command below needs it:

   ```sh
   export SOC_MASTER_KEY="$(security find-generic-password -s rust-soc-pilot-master-key -w)"
   ```

3. **Check the setup, build, create the first admin, start.** The admin is created while the service is stopped; the password is asked for and not shown.

   ```sh
   docker compose -p rust-soc-pilot -f compose.local.yaml config --quiet
   docker compose -p rust-soc-pilot -f compose.local.yaml build soc
   docker compose -p rust-soc-pilot -f compose.local.yaml run --rm soc create-admin admin
   docker compose -p rust-soc-pilot -f compose.local.yaml up -d
   curl -fsS http://127.0.0.1:8080/health     # {"status":"ok"}
   docker compose -p rust-soc-pilot -f compose.local.yaml ps
   ```

4. Open <http://127.0.0.1:8080>, sign in, set up MFA, and open **Checks**. The shipped config reads made-up inventories from `config/fixtures`, so the first run works offline. The page marks them as synthetic.

If port 8080 is taken, set `SOC_LOCAL_PORT=8090` for all commands. `127.0.0.1` stays fixed.

### Later starts and stops

```sh
export SOC_MASTER_KEY="$(security find-generic-password -s rust-soc-pilot-master-key -w)"
docker compose -p rust-soc-pilot -f compose.local.yaml up -d
docker compose -p rust-soc-pilot -f compose.local.yaml down      # keeps the data
```

Never add `-v` to `down`: it deletes the volume with the users, findings, cases and evidence. Do not run `create-admin` again; add users on the Settings page.

A run that the computer's sleep or a stop interrupted ends as failed and is not resumed. Start a new one.

### What to keep out of reach

- Do not mount the Docker socket, your home folder, `~/.ssh`, `~/.aws` or `~/.config/gcloud` into the container. Sign in to clouds on the Mac and give rust-soc only the short-lived or read-only credential one connector needs.
- Keep files with account ids, addresses or private adapters out of the repository. `/private`, `/backups` and `config/*.private.toml` are ignored by git and by the image build; `SOC_LOCAL_CONFIG=/path/outside/pilot.toml` mounts a config from elsewhere.
- `scripts/local/check_build_context.sh` checks that planted credential files stay out of the image build.

## 繁體中文

rust-soc 可以在 Mac（或任何 Docker 主機）上當成小型的本機工具使用，只在你詢問時回答一個問題：*哪些執行中的正式環境 Linux 主機沒有經過驗證的 HIDS 覆蓋，由誰跟進？* 不需要日誌來源、採集代理、外部資料庫或 AI。設計見 [ADR 0048](adr/0048-on-demand-checks.md)。

本機設定檔會做與不會做的事：

- 一個容器、一個資料磁碟區，只在 `127.0.0.1` 上公開。
- 必須登入（production 設定檔）。
- 沒有日誌來源、AI、情報來源、排程狩獵、通知或 MCP 伺服器，也沒有 Vector 權杖。
- **只有「立即執行」與「測試連線」會連線服務商。** 開啟頁面、重新整理、重啟服務與電腦喚醒都只讀取本機狀態。

### 首次啟動

所有指令都在儲存庫資料夾中執行。需要 Docker Desktop（或其他含 Compose v2.24 以上的 Docker），首次建置約需 10 GB 可用空間；首次建置會編譯全部程式碼，可能需要半小時，之後的建置會重複使用結果。

1. **主金鑰。** 用來加密已儲存的憑證與 MFA 密鑰。只需建立一次，並存放在儲存庫與資料磁碟區之外。在 macOS 上可放在登入鑰匙圈：

   ```sh
   security add-generic-password -a "$USER" -s rust-soc-pilot-master-key -w "$(openssl rand -hex 32)"
   ```

2. **將金鑰載入 shell。** 以下每個 `docker compose` 指令都需要它：

   ```sh
   export SOC_MASTER_KEY="$(security find-generic-password -s rust-soc-pilot-master-key -w)"
   ```

3. **檢查設定、建置、建立第一個管理員、啟動。** 管理員要在服務停止時建立；程式會詢問密碼，且不會顯示。

   ```sh
   docker compose -p rust-soc-pilot -f compose.local.yaml config --quiet
   docker compose -p rust-soc-pilot -f compose.local.yaml build soc
   docker compose -p rust-soc-pilot -f compose.local.yaml run --rm soc create-admin admin
   docker compose -p rust-soc-pilot -f compose.local.yaml up -d
   curl -fsS http://127.0.0.1:8080/health     # {"status":"ok"}
   docker compose -p rust-soc-pilot -f compose.local.yaml ps
   ```

4. 開啟 <http://127.0.0.1:8080>，登入並設定 MFA，然後開啟 **檢查**。隨附的設定會讀取 `config/fixtures` 中的虛構清單，因此首次執行可離線完成；頁面會標示這是虛構資料。

若 8080 連接埠已被使用，請為所有指令設定 `SOC_LOCAL_PORT=8090`；`127.0.0.1` 固定不變。

### 之後的啟動與停止

```sh
export SOC_MASTER_KEY="$(security find-generic-password -s rust-soc-pilot-master-key -w)"
docker compose -p rust-soc-pilot -f compose.local.yaml up -d
docker compose -p rust-soc-pilot -f compose.local.yaml down      # 保留資料
```

絕不要在 `down` 後加上 `-v`：這會刪除含有使用者、發現、案件與證據的磁碟區。不要再次執行 `create-admin`；請在設定頁新增使用者。

因電腦睡眠或服務停止而中斷的執行會以失敗結束，不會自動繼續。請重新執行一次。

### 不應放入容器的內容

- 不要把 Docker socket、家目錄、`~/.ssh`、`~/.aws` 或 `~/.config/gcloud` 掛載到容器中。雲端登入留在 Mac 上，只提供某個連接器所需的短效或唯讀憑證。
- 含有帳號 ID、位址或私有轉接程式的檔案不要放進儲存庫。`/private`、`/backups` 與 `config/*.private.toml` 會被 git 與映像檔建置忽略；`SOC_LOCAL_CONFIG=/path/outside/pilot.toml` 可掛載其他位置的設定檔。
- `scripts/local/check_build_context.sh` 會檢查放入的虛構憑證檔不會進入映像檔建置。
