# On-demand checks on one computer / 單機按需檢查

This page has an English half and a 繁體中文 half with the same content.
本頁分為英文與繁體中文兩部分，內容相同。

## English

rust-soc can run on a Mac (or any Docker host) as a small local tool that answers one question when you ask it: *which running production Linux instances have no verified HIDS coverage, and who follows up?* It needs no log source, no agent, no external database and no AI. Design: [ADR 0048](adr/0048-on-demand-checks.md).

What the local profile does and does not do:

- One container, one data volume, published on `127.0.0.1` only.
- Signing in is required (production profile).
- No log sources, AI, intel feeds, scheduled hunts, notifications or MCP server. No Vector token exists.
- **Only a run somebody starts and "Test connection" contact a provider.** The server has no clock of its own for runs; a [schedule](#on-a-schedule) is the Mac's. Opening a page, refreshing, restarting the server and waking the computer read local state.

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

   **System health** then shows the version and the commit the image was built from. The build reads the commit from this checkout. In a linked git worktree or a copy without `.git` it cannot, and the page says "unknown" unless you build with `SOC_BUILD_COMMIT="$(git rev-parse HEAD)"` set. Changes you have not committed are not noticed.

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

### Real inventories

1. Copy `config/soc.local.toml` to a file outside the repository, for example `~/rust-soc-private/pilot.toml`. Replace its two `fixture-…` entries with the ones you need from [`config/checks-connectors.example.toml`](../config/checks-connectors.example.toml).
2. Use a new project name, and so a new data volume: made-up and real findings should not share one.

   ```sh
   export SOC_LOCAL_CONFIG="$HOME/rust-soc-private/pilot.toml"
   docker compose -p rust-soc-live -f compose.local.yaml run --rm soc create-admin admin
   docker compose -p rust-soc-live -f compose.local.yaml up -d
   ```

3. As the admin, store each credential under **Settings, Secrets**, with the name the config gives it. It is encrypted, never shown again, and used from the next request on, without a restart.
4. Open **Checks, Integrations** and press **Test connection** for each scope: one small read that keeps nothing. For a HIDS it shows how far it got, step by step: the token is there, the MCP server accepts the connection, the tool may be used, the HIDS gives its agents. A step it did not reach says "Not tested".
5. Press **Run now**. The dialog lists what will be read, with which operations, before anything is sent.

The config takes the *name* of a secret. A value pasted there is refused at start and not printed.

| Source | What it sends | The least access it needs |
|---|---|---|
| `aws_ec2` | `sts:GetCallerIdentity`, `ec2:DescribeInstances` in each listed region | an IAM policy with `ec2:DescribeInstances` (`Resource: "*"`; AWS has no narrower one) |
| `gcp_compute` | `instances.list` in each listed zone, with a fixed field list | a custom role with `compute.instances.list` on the project |
| `hids_mcp` | one read-only tool of one MCP server, with fixed arguments | a read-only HIDS account, limited to the group |

These are the only operations in the code. There is no setting for another one, and redirects are never followed.

**Short-lived credentials.** Sign in on the Mac and make a credential that ends by itself. Paste it into the run dialog under **Keys for this run only**: it stays in memory until the run ends and is never saved, and the run and the audit log name only the connector it was for. Or store it under Settings, Secrets, to use it for several runs. When it has expired, the run says so and does not retry; put in a new one and run again. AWS and Google Cloud connectors take keys for one run; the token of a HIDS server is always a stored one.

```sh
# AWS: temporary keys of a read-only role (access key, secret key, session token)
aws sts assume-role --role-arn arn:aws:iam::111122223333:role/soc-inventory --role-session-name soc-checks
# Google Cloud: a one-hour token of a read-only service account
gcloud auth print-access-token --impersonate-service-account=soc-inventory@example-project.iam.gserviceaccount.com
```

**HIDS.** rust-soc knows no HIDS product. It calls one tool of an MCP server you choose and maps the answer with JSON pointers. The tool must declare `readOnlyHint: true`. An adapter of your own needs one tool that lists agents with an id, and as far as the HIDS has them: the cloud's instance id, state, last heartbeat, next page token and total.

- *An adapter on the Mac:* `http://host.docker.internal:<port>/mcp` with `allow_docker_host = true`. Let it listen on `127.0.0.1` only and ask for a token; Docker Desktop forwards that name to the Mac. `127.0.0.1` inside the container is the container itself.
- *An adapter elsewhere:* `https://` only.
- *A program (`command`):* it runs inside the container, so it must be in the image. The shipped image has none.
- `docker compose -p rust-soc-live -f compose.local.yaml run --rm soc mcp tools hids` shows the tools and why one is refused.

**`covers` is a statement you make**: "the agents of these accounts are in this inventory". A missing agent is only reported for instances under it. State it only when it is true.

**VPN, proxy, own certificate authority.** The container uses the Mac's network, VPN included. For a proxy or an internal CA, add a second compose file outside the repository and pass it with another `-f`:

```yaml
services:
  soc:
    environment:
      HTTPS_PROXY: http://proxy.example:3128
      SSL_CERT_FILE: /etc/soc/ca.pem     # replaces the built-in list: put the public CAs in it too
    volumes:
      - /Users/me/rust-soc-private/ca.pem:/etc/soc/ca.pem:ro
```

### A check, from run to case

1. **Overview** says how far today's picture can be trusted: when each scope was last read in full, and the share of eligible instances with verified coverage. It gives no percentage when a part is missing or older than `max_evidence_age_secs`, when the cloud and the HIDS were last read in different runs, while any eligible instance is not settled, or while it is not known of some instance whether it needs an agent (no operating system, state or environment tag given). It then says "at least 3 of 5", or that coverage cannot be shown, and why. So "0%" always means that no eligible instance has an agent, never that nothing could be matched. **Identity unresolved** counts instances an agent points at without proof (only a name or address matches, or two agents claim it); **not provable** counts those with no known agent where the agent list does not prove there is none.
2. **Findings** lists what is wrong:

   | Check | Means | Ends when |
   |---|---|---|
   | HIDS-001 | a running Linux instance past its grace time has no agent | a later run finds a healthy or known agent, or the instance is gone |
   | HIDS-002 | its agent is offline or silent | the agent reports again |
   | HIDS-003 | instances of a scope that no agent can be matched to, because agents give no cloud instance id, or none that is in the inventory | the HIDS reports the ids |
   | HIDS-004 | instances of a scope whose agents contradict each other or the inventory | the claims agree again |
   | HIDS-005 | instances of a scope whose agent gives no usable heartbeat or state | every matched agent gives one |
   | CLOUD-001 | an instance that was not in the first full reading | you accept it |
   | CLOUD-002 | it has more public addresses than before | the addresses go, or you accept them |

   HIDS-003 to HIDS-005 are one finding for the whole scope, however many instances it has, with a count and the first names per reason. **Show instances** lists them all: that is the list for the HIDS's owner. They cannot be accepted away.

   "Unknown" is not "fine": it names the missing evidence. A finding never closes because a source could not be read. **Retired** means closed but not shown to be fixed: the instance is gone, the check changed or no longer exists, or the scope or its agent inventory was taken out of the config. A restart after such a config change closes them; one that is found again reopens with its history.
3. **Who follows up:** each finding shows the instance's owner, from the `assets` list or the `owner_tag`. It is also an alert, which can be assigned and put into a case. These alerts send no message and start no AI, and a playbook only when it names the check.

   For work that follows every time, such as opening a case for the team that installs agents, add a playbook to the config and restart:

   ```toml
   [[playbooks]]
   name = "missing-agent"
   when = { rule_ids = ["check:HIDS-001"] }
   steps = [{ action = "open_case", title = "Install the HIDS agent" }]
   ```

   Each new finding of that check then gets a proposal, listed at the top of the **Alerts** page. Nothing happens until an analyst approves it, and approving is refused when the finding is closed or the newest readings do not show it: they are older than `max_evidence_age_secs`, one of the inventories it rests on was read again alone, or the check or its settings changed (a new heartbeat limit, for example). It rests on every agent inventory of its run, also one that is not declared to cover the account, because all of them are searched for the agent. The same is asked again before each step, so a finding that was fixed meanwhile stops the rest. A proposal nobody decides on ends after 7 days. **Result unknown** means that a step was cut off, or a message got no clear answer, and it may have taken effect: look what happened first. Proposing it again asks you to confirm that you did. An `enrich` step is the exception to "nothing happens": its lookups run when the response is proposed, and send addresses and names from the finding, which are those of your own hosts, to the services in `[enrich]`. Leave that step out of such a playbook if they should not get them.
4. Ask the owner to fix it, then **run again**. The next complete reading closes the finding; the case keeps the evidence of both runs.
5. **Hand it on.** Under **Recent runs**, a run has **Download report**: one page in English and Chinese with what was read, the coverage and the open findings with owner and evidence, as they were when the run ended. It opens in any browser and prints to PDF. It holds the names and addresses of your hosts, so send it only to people who may see them. The page's SHA-256 is in the audit log (`checks.run.finished`), which shows later that a copy is unchanged.

Try it with one account, one region and one HIDS group first. Before trusting a "no agent" answer, compare ten of them by hand with the HIDS console.

### What changed since the last reading

Off by default. Set `compare_readings = true` under `[checks]` and restart; **Checks** then has a page **Changes**. It compares two saved readings of a cloud scope, by default the newest two in which every covering agent inventory was read in full, and lists:

- agents that went offline, hosts that lost their agent, identities that became unclear, and hosts that are new, gone or healthy again;
- agents that went silent within 10 minutes of each other;
- what the hosts in one bad state have in common, such as an owner, a network or a launch date (at least 5 hosts, and more where much else is wrong, so that luck does not count as a pattern);
- hosts with more than one open finding.

It reads this server only and changes nothing. When a newer reading cannot be compared, for example because the HIDS failed, the page says so: what changed since then is not known. Ten readings of each scope are kept (`keep_snapshots`). The design is in ADR 0050.

### On a schedule

A run by hand is the default, and enough for a first look. For a run every working day, let the Mac start it: `scripts/local/run_checks.py` starts one run, waits for its end and says how it went, and `scripts/local/com.example.rust-soc-checks.plist` is an example for launchd, the Mac's own scheduler.

1. **A key for the script.** Sign in, press **Keys** and make one with the role *analyst*. An analyst's key can start runs and cannot change settings or stored credentials. Put it into the login keychain; the command asks for it, so it is not in the shell's history:

   ```sh
   security add-generic-password -a "$USER" -s rust-soc-checks-key -w
   ```

2. **Try it by hand.** `scripts/local/run_checks.py --reports ~/rust-soc-private/reports` runs every scope of the connectors that are on and saves the report there, readable by you alone. It ends with 0 only when every scope was read in full and the report is saved: 1 means that some scope was not read in full, 2 that no run was started or its end is not known, 3 that only the report is missing. With another port, set `SOC_URL=http://127.0.0.1:8090`.
3. **Schedule it.** Copy the plist to `~/Library/LaunchAgents/`, replace `/Users/me`, and load it:

   ```sh
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.rust-soc-checks.plist
   launchctl kickstart gui/$(id -u)/com.example.rust-soc-checks    # once, now
   launchctl bootout gui/$(id -u)/com.example.rust-soc-checks      # stop the schedule
   ```

Good to know:

- You must be signed in to the Mac with Docker running. A time the Mac slept through is made up for once when it wakes; one while it was off is not.
- `/usr/bin/python3` comes with Apple's command line tools (`xcode-select --install`). Keep the repository and the reports out of Documents, Desktop and Downloads: macOS does not let such a job read them.
- **Cloud keys.** A schedule uses the stored ones, so they must outlive the day. With a CLI that is signed in, nothing needs to be stored: `--aws CONNECTOR=PROFILE` and `--gcloud CONNECTOR=SERVICE_ACCOUNT` take fresh keys from it for this run only. Use a profile and an account that can only read the inventory.
- Reports pile up in the folder: delete those you no longer need. How each run went is in `~/Library/Logs/rust-soc-checks.log` and on the Checks page. The log holds nothing that `aws`, `gcloud` or `security` print, because that can include keys; when it says that one of them failed, run that program by hand to see why.
- The key ends after the days you chose. The script then says that the server refused it; make a new one.

### When the HIDS gives no cloud instance id

Only the cloud's own instance id proves which agent runs on which instance, and some HIDS products do not collect it. Best is to give it to them: on AWS and Google Cloud a host can ask its metadata service for its id at install time and set it as a HIDS tag or label, which the adapter then returns as `instance_id`. That settles every host at once and lasts.

Until then there are two smaller helps:

- **Likely match.** With `macs` mapped in `[checks.connectors.fields]`, an agent that has both the network card (MAC) and a private address of exactly one instance is shown as *likely*. It is counted apart, never as covered, and it never makes another instance "missing". Google Cloud's inventory names no network cards, so this works for AWS only.
- **An analyst's word.** Open the instance under **Assets**, compare an agent listed there with the HIDS console or the host, and choose **This is its agent** with how you know. From the next run on it counts as verified, and the page says how many rest on such a word. It ends after `confirmation_days` (90), when the agent's hostname, the instance's name or what they had in common changes, or when the agent starts to report a cloud id. **Withdraw** ends it at once. Meant for a few hosts, not for a whole fleet.

### Checks from files

**All checks** lists every check and how it runs. Three come as files and start in **test mode**: their findings are kept and marked, and raise no alert. Look at what they find, then choose **Go live**; what is open then gets its alerts. **Switch off** stops one and closes its findings. **Create case** on a finding in test mode is your word that it matters, so that one gets its alert.

| Check | Means | Runs when `[checks]` has |
|---|---|---|
| CLOUD-004 | nobody is named for the instance, by the owner tag or the `assets` list | `owner_tag` |
| CLOUD-005 | it has no environment tag, so nobody can tell whether it is production | `environment` |
| CLOUD-007 | it is outside the approved regions and zones | `approved_locations`, e.g. `["us-east-1", "europe-west1"]` |

CLOUD-007 sees only the regions and zones a connector reads. It does not find instances in a region nobody listed.

Your own checks are the same kind of file. Put them into a `checks/` folder and make a signed content pack of it (`soc-server content pack`, then `content update --apply` and a restart):

```yaml
id: LAB-001              # capital letters and digits, joined by hyphens
version: 1               # raise it when the meaning changes
title: Instance without a cost center
severity: low            # low, medium or high
when:                    # optional; what is left out does not matter
  provider: [aws]
  state: [running]
  os: [linux]
require:                 # one of: owner, environment_tag, approved_location, or a tag
  tag:
    name: CostCenter     # must be in approved_tags, or the check waits for it
    one_of: [web, data]  # optional; without it any value will do
```

A file can only ask about what a run reads anyway. A file that cannot be used is listed at the end of the page with the reason, and the others still run.

### What is kept

Only the normalized fields named in the run dialog, never a provider's raw answer: 10 complete readings per scope, 200 runs, and findings without a case for 180 days after they end (`keep_snapshots`, `keep_runs`, `keep_resolved_days`). Tags outside `approved_tags` are dropped. Everything is in the data volume.

Size, measured on a 4-core Linux machine with made-up data: a run over 50,000 instances and 49,500 agents, the default limit of a scope, took about 6 seconds, 1.1 GB of memory at its peak and 50 MB of disk; 5,000 of each took under a second and 190 MB. A real run also waits for the provider.

### Backup, restore, upgrade, rollback

```sh
export SOC_PROJECT=rust-soc-live                     # default: rust-soc-pilot
scripts/local/backup.sh save                         # stops, copies to backups/, starts again
scripts/local/backup.sh check backups/<file>.tgz     # restores into a throwaway volume, compares, starts it, removes it
```

The backup holds users, findings and cases, so treat it like the volume itself. It does not hold the master key: without that key, stored credentials and MFA secrets cannot be read. Keep the two apart.

**Upgrade.** `save` and `check` first. Keep the old image (`docker tag rust-soc:local-pilot rust-soc:before-upgrade`), then build and `up -d`. Data is brought to the new format at the first start.

**Roll back.** An older version refuses check data written by a newer one, so go back with the image *and* the backup, into a new project:

```sh
docker compose -p rust-soc-live -f compose.local.yaml down
docker tag rust-soc:before-upgrade rust-soc:local-pilot
scripts/local/backup.sh restore backups/<file>.tgz rust-soc-live-restored
docker compose -p rust-soc-live-restored -f compose.local.yaml up -d
```

The old volume stays until you remove it yourself.

### When something is wrong

| You see | Do |
|---|---|
| The credentials are missing, wrong or expired | Give a new credential, for this run in the run dialog or under Settings, Secrets, and run again |
| The account may not read this | Compare the role with the table above; wait a few minutes after a change |
| The credentials belong to another AWS account | The keys are of another account than `account`; nothing was read |
| No connection to the provider | VPN, proxy, or the internal CA (see above) |
| HIDS: no token is set | Store it under Settings, Secrets, with the name in the server's `token_secret` (or `env_secrets`); nothing was contacted |
| HIDS: the program that prints the token failed | Run the `token_command` yourself, as the user and in the container the service runs in |
| HIDS: the program of the MCP server does not start | The path in `command`, and that this server's user may run it. In a container it must be in the image |
| HIDS: the MCP server cannot be reached, or did not answer in time | Start the bridge; then the VPN, the address in `url` and the internal CA |
| HIDS: the MCP server does not accept the token, or does not allow this | Give a new token; or give its account the right to list agents |
| HIDS: the server does not have the tool, or the tool is not marked read-only | `soc mcp tools <server>` lists its tools. Every name in the server's `tools` must be there and be read-only |
| HIDS: the tool says the HIDS behind it failed, or no answer came in time | The bridge works. Look at its log and at the HIDS |
| Read N of M records, cut off, same page twice | The source did not give the whole list; raise its page size or fix the adapter. The last complete reading stays |
| Many instances "Identity unresolved" or "Not provable", and no percentage | The HIDS gives no cloud instance ids, or not for more than `max_unmapped_percent` of agents. Host names and addresses are shown as hints only |
| "Sources apart" | The cloud and HIDS were read too far apart in time; select both in one run |
| The run ended as interrupted or out of time | The computer slept, or the service stopped; run again |
| The log warns "other machines can reach the API" | The server only sees its own address inside the container; `docker compose ps` shows that the port is published on `127.0.0.1` |
| The server does not start: master key | `SOC_MASTER_KEY` is not the one the data was written with |

### Acceptance

`scripts/local/accept_checks.py` walks the whole scenario over made-up inventories on a new, empty project; its header shows the command. It changes the fixture files, so give it and the server the same *copy* of `config/fixtures` (`SOC_LOCAL_FIXTURES`). After each change it waits until the container shows the same bytes (`--read`): a folder shared from a Mac can show an old or cut-off file for a moment. When you change a fixture by hand, wait a second before you press **Run now**; a file that was read half is refused, and the last complete reading stays.

```sh
cp -R config/fixtures /tmp/soc-fixtures
export SOC_LOCAL_FIXTURES=/tmp/soc-fixtures SOC_LOCAL_PORT=18080 SOC_ADMIN_PASSWORD="$(openssl rand -hex 16)"
export COMPOSE_PROJECT_NAME=rust-soc-accept COMPOSE_FILE=compose.local.yaml
docker compose run --rm soc create-admin admin
docker compose up -d
scripts/local/accept_checks.py --url http://127.0.0.1:18080 --fixtures /tmp/soc-fixtures \
  --restart "docker compose restart soc" --logs "docker compose logs --no-color soc" \
  --data "docker compose exec -T soc grep -rlF {} /var/lib/soc" \
  --read "docker compose exec -T soc cat /etc/soc/fixtures/{}"
docker compose down -v        # this throwaway project only
unset COMPOSE_PROJECT_NAME COMPOSE_FILE SOC_LOCAL_FIXTURES SOC_LOCAL_PORT SOC_ADMIN_PASSWORD
```

## 繁體中文

rust-soc 可以在 Mac（或任何 Docker 主機）上當成小型的本機工具使用，只在你詢問時回答一個問題：*哪些執行中的正式環境 Linux 主機沒有經過驗證的 HIDS 覆蓋，由誰跟進？* 不需要日誌來源、採集代理、外部資料庫或 AI。設計見 [ADR 0048](adr/0048-on-demand-checks.md)。

本機設定檔會做與不會做的事：

- 一個容器、一個資料磁碟區，只在 `127.0.0.1` 上公開。
- 必須登入（production 設定檔）。
- 沒有日誌來源、AI、情報來源、排程狩獵、通知或 MCP 伺服器，也沒有 Vector 權杖。
- **只有由人啟動的執行與「測試連線」會連線服務商。** 伺服器本身不會定時執行；[排程](#定時執行)由 Mac 負責。開啟頁面、重新整理、重啟服務與電腦喚醒都只讀取本機狀態。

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

   **系統健康狀態** 會顯示版本與建置映像所用的提交。建置時會從此份原始碼讀取提交；在 linked git worktree 或沒有 `.git` 的副本中無法讀取，除非建置時設定 `SOC_BUILD_COMMIT="$(git rev-parse HEAD)"`，否則頁面顯示「未知」。不會察覺尚未提交的變更。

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

### 真實清單

1. 將 `config/soc.local.toml` 複製到儲存庫以外的位置，例如 `~/rust-soc-private/pilot.toml`，並以 [`config/checks-connectors.example.toml`](../config/checks-connectors.example.toml) 中所需的項目取代兩個 `fixture-…` 項目。
2. 使用新的專案名稱，也就是新的資料磁碟區：虛構與真實的發現不應混在一起。

   ```sh
   export SOC_LOCAL_CONFIG="$HOME/rust-soc-private/pilot.toml"
   docker compose -p rust-soc-live -f compose.local.yaml run --rm soc create-admin admin
   docker compose -p rust-soc-live -f compose.local.yaml up -d
   ```

3. 以管理員身分在 **設定 → 金鑰** 儲存每個憑證，名稱與設定檔中所寫的相同。憑證會加密，之後不再顯示，並從下一次請求開始使用，不需重啟。
4. 開啟 **檢查 → 整合**，對每個範圍按下 **測試連線**：只做一次小量讀取，不保留任何內容。對於 HIDS，會逐步顯示進行到哪裡：已有權杖、MCP 伺服器接受連線、工具可以使用、HIDS 提供代理清單。沒有進行到的步驟會顯示「未測試」。
5. 按下 **立即執行**。送出任何請求之前，對話框會列出將讀取的範圍與使用的操作。

設定檔只接受密鑰的「名稱」。若誤貼密鑰的值，伺服器會拒絕啟動，且不會印出該值。

| 來源 | 送出的請求 | 所需的最小權限 |
|---|---|---|
| `aws_ec2` | 在每個列出的區域執行 `sts:GetCallerIdentity`、`ec2:DescribeInstances` | 含 `ec2:DescribeInstances` 的 IAM 政策（`Resource: "*"`，AWS 不支援更小的範圍） |
| `gcp_compute` | 在每個列出的可用區執行 `instances.list`，欄位清單固定 | 該專案上含 `compute.instances.list` 的自訂角色 |
| `hids_mcp` | 一個 MCP 伺服器的一個唯讀工具，參數固定 | 限定於該群組的唯讀 HIDS 帳號 |

程式中只有這些操作，沒有可加入其他操作的設定，也絕不跟隨重新導向。

**短效憑證。** 在 Mac 上登入，產生會自動到期的憑證，再貼到執行對話框的 **僅用於本次執行的金鑰**：它只在執行結束前保留於記憶體中，絕不儲存；執行紀錄與稽核日誌只會記下是哪個連接器使用。若要用於多次執行，也可以存放在「設定 → 金鑰」。到期後執行結果會直接說明，不會重試；請放入新的憑證再執行一次。AWS 與 Google Cloud 連接器可使用單次金鑰；HIDS 伺服器的權杖一律使用已儲存的。

```sh
# AWS：唯讀角色的臨時金鑰（access key、secret key、session token）
aws sts assume-role --role-arn arn:aws:iam::111122223333:role/soc-inventory --role-session-name soc-checks
# Google Cloud：唯讀服務帳號的一小時權杖
gcloud auth print-access-token --impersonate-service-account=soc-inventory@example-project.iam.gserviceaccount.com
```

**HIDS。** rust-soc 不內建任何 HIDS 產品。它呼叫您指定的 MCP 伺服器上的一個工具，並以 JSON 指標對應回應欄位。該工具必須宣告 `readOnlyHint: true`。自行撰寫轉接程式時，只需一個列出代理的工具，提供代理 ID，以及 HIDS 所擁有的下列資料：雲端執行個體 ID、狀態、最後心跳、下一頁權杖與總數。

- *轉接程式在 Mac 上：* 使用 `http://host.docker.internal:<連接埠>/mcp` 並設定 `allow_docker_host = true`。請讓它只監聽 `127.0.0.1` 並要求權杖；Docker Desktop 會把該名稱轉送到 Mac。容器內的 `127.0.0.1` 是容器自己。
- *轉接程式在其他主機：* 只能使用 `https://`。
- *程式（`command`）：* 在容器內執行，因此必須包含在映像檔中；隨附的映像檔沒有任何這類程式。
- `docker compose -p rust-soc-live -f compose.local.yaml run --rm soc mcp tools hids` 會顯示可用工具，以及工具被拒絕的原因。

**`covers` 是您作出的聲明**：「這些帳號的代理都在這份清單中」。只有在此範圍內的主機才會回報缺少代理，因此請只在屬實時填寫。

**VPN、代理伺服器與自有憑證機構。** 容器使用 Mac 的網路，包含 VPN。若需要代理伺服器或內部 CA，請在儲存庫以外新增第二個 compose 檔，並以另一個 `-f` 傳入：

```yaml
services:
  soc:
    environment:
      HTTPS_PROXY: http://proxy.example:3128
      SSL_CERT_FILE: /etc/soc/ca.pem     # 會取代內建清單：請一併放入公開 CA
    volumes:
      - /Users/me/rust-soc-private/ca.pem:/etc/soc/ca.pem:ro
```

### 從執行檢查到建立案件

1. **總覽** 說明目前的結果可信到什麼程度：每個範圍上次完整讀取的時間，以及適用主機中經驗證覆蓋的比例。只要有部分證據缺少或超過 `max_evidence_age_secs`、雲端與 HIDS 最近不是在同一次執行中讀取、仍有適用主機沒有定論，或無法得知某台主機是否需要代理（未提供作業系統、狀態或環境標籤），就不顯示百分比，改為顯示「5 台中至少 3 台」或說明無法顯示覆蓋率及其原因。因此「0%」一定代表沒有任何適用主機有代理，絕不代表無法比對。**身分未確認** 是有代理指向、但缺乏證明的主機（只有名稱或位址相符，或有兩個代理宣稱是它）；**無法證明** 是沒有已知代理、但代理清單也無法證明沒有的主機。
2. **發現** 列出問題：

   | 檢查 | 意義 | 何時結束 |
   |---|---|---|
   | HIDS-001 | 已過寬限期且執行中的 Linux 主機沒有代理 | 之後的執行找到其代理，或主機已不存在 |
   | HIDS-002 | 代理離線或沒有心跳 | 代理恢復回報 |
   | HIDS-003 | 範圍內有主機無法與任何代理比對，因為代理沒有提供雲端執行個體 ID，或提供的 ID 都不在清單中 | HIDS 回報這些 ID |
   | HIDS-004 | 範圍內有主機的代理互相矛盾，或與清單不符 | 代理的說法恢復一致 |
   | HIDS-005 | 範圍內有主機的代理沒有可用的心跳或狀態 | 每個已對應的代理都提供 |
   | CLOUD-001 | 首次完整讀取時不存在的主機 | 由您接受 |
   | CLOUD-002 | 公開位址比先前多 | 位址消失，或由您接受 |

   HIDS-003 至 HIDS-005 不論涉及多少主機，每個範圍都只有一項發現，並依原因列出數量與前幾台名稱。**顯示主機** 會列出全部主機，可直接交給 HIDS 的負責人。這三項無法以「接受」關閉。

   「未知」不代表「沒問題」：它會指出缺少哪項證據。來源無法讀取時，發現絕不會因此關閉。**已除役** 表示已結束，但沒有證據顯示已修復：主機已不存在、檢查已變更或已移除，或該範圍、其代理清單已從設定中移除。變更設定並重新啟動後會結束這些發現；若再次發現，會帶著歷史紀錄重新開啟。
3. **由誰跟進：** 每項發現都會顯示主機的負責人，來自 `assets` 清單或 `owner_tag` 標籤。它同時是一則告警，可指派並放入案件。這類告警不會送出訊息，也不會啟動 AI；只有指名該檢查的回應劇本才會提議執行。

   若每次都需要相同的後續工作，例如為負責安裝代理的團隊建立案件，可在設定檔加入劇本並重新啟動：

   ```toml
   [[playbooks]]
   name = "missing-agent"
   when = { rule_ids = ["check:HIDS-001"] }
   steps = [{ action = "open_case", title = "安裝 HIDS 代理" }]
   ```

   之後該檢查的每項新發現都會有一項提議，列在 **告警** 頁面上方。在分析師核准之前不會執行任何動作；若發現已關閉，或最新的讀取結果沒有顯示它（早於 `max_evidence_age_secs`、之後單獨重新讀取了它所依據的任一份清單，或檢查或其設定已變更，例如新的心跳時限），核准會被拒絕。每個步驟開始前都會再確認一次，因此若發現在途中已修復，其餘步驟就不會執行。無人決定的提議會在 7 天後結束。**結果不明** 表示某個步驟被中斷，或訊息沒有得到明確回覆，但可能已經生效：請先查看發生了什麼；再次提議時會請您確認已查看。`enrich` 步驟是「不會執行任何動作」的例外：它在提議時就會查詢，並將發現中的位址與名稱（也就是您自己主機的資料）送到 `[enrich]` 中的服務。若不應讓這些服務取得，請不要在這類劇本中加入此步驟。
4. 請負責人處理後 **再執行一次**。下一次完整讀取會關閉該發現，案件則保留兩次執行的證據。
5. **轉交結果。** 在 **最近的執行** 中開啟一次執行，即可看到 **下載報告**：一頁中英並列的內容，列出讀取的來源、覆蓋情形，以及執行結束當時未解決的發現（附負責單位與證據）。可用任何瀏覽器開啟，並列印成 PDF。報告含有主機的名稱與位址，請只交給可以看到這些資料的人。該頁的 SHA-256 記錄於稽核日誌（`checks.run.finished`），日後可用來確認副本未經更改。

請先以一個帳號、一個區域與一個 HIDS 群組試用。在採信「無代理」的結果之前，先人工與 HIDS 主控台比對其中十台。

### 自上次讀取後的變化

預設關閉。在 `[checks]` 下設定 `compare_readings = true` 並重新啟動後，**檢查** 會多出 **變化** 頁面。它比較同一雲端範圍的兩次已儲存讀取，預設為最近兩次「所有涵蓋它的代理清單都完整讀取」的讀取，並列出：

- 離線的代理、失去代理的主機、變得不明的身分，以及新增、消失或恢復正常的主機；
- 在 10 分鐘內先後失去回應的代理；
- 處於同一不良狀態的主機有何共同點，例如負責單位、網路或建立日期（至少 5 台主機；其他問題較多時需要更多台，以免把巧合當成規律）；
- 有多於一項未解決發現的主機。

它只讀取本伺服器，不會變更任何內容。若較新的讀取無法比較，例如 HIDS 讀取失敗，頁面會說明：之後的變化無法得知。每個範圍保留十次讀取（`keep_snapshots`）。設計見 ADR 0050。

### 定時執行

預設由人手動執行，初次使用時已經足夠。若要每個工作日執行，可由 Mac 啟動：`scripts/local/run_checks.py` 會啟動一次執行、等待結束並回報結果；`scripts/local/com.example.rust-soc-checks.plist` 則是 Mac 內建排程工具 launchd 的範例。

1. **給腳本使用的金鑰。** 登入後按下 **金鑰**，建立一把 *analyst* 角色的金鑰。analyst 的金鑰可以啟動執行，但不能變更設定或已儲存的憑證。將它存入登入鑰匙圈；指令會要求輸入，因此不會留在 shell 的歷史紀錄中：

   ```sh
   security add-generic-password -a "$USER" -s rust-soc-checks-key -w
   ```

2. **先手動試一次。** `scripts/local/run_checks.py --reports ~/rust-soc-private/reports` 會執行所有已啟用連接器的範圍，並將報告存入該資料夾，僅限您本人讀取。只有在所有範圍都完整讀取且報告已儲存時，結束代碼才是 0；1 表示有範圍未完整讀取，2 表示未能啟動執行或不知道其結果，3 表示只缺報告。若使用其他連接埠，請設定 `SOC_URL=http://127.0.0.1:8090`。
3. **加入排程。** 將 plist 複製到 `~/Library/LaunchAgents/`，替換 `/Users/me`，然後載入：

   ```sh
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.rust-soc-checks.plist
   launchctl kickstart gui/$(id -u)/com.example.rust-soc-checks    # 立即執行一次
   launchctl bootout gui/$(id -u)/com.example.rust-soc-checks      # 停止排程
   ```

注意事項：

- 您必須已登入 Mac，且 Docker 正在執行。睡眠期間錯過的時間，會在喚醒後補執行一次；關機期間錯過的則不會。
- `/usr/bin/python3` 隨 Apple 的命令列工具提供（`xcode-select --install`）。請勿將儲存庫與報告放在「文件」、「桌面」或「下載項目」：macOS 不允許這類工作讀取它們。
- **雲端金鑰。** 排程使用已儲存的金鑰，因此其有效期必須足夠長。若 CLI 已登入，則不需儲存任何金鑰：`--aws 連接器=設定檔名稱` 與 `--gcloud 連接器=服務帳號` 會向 CLI 取得僅用於本次執行的新金鑰。請使用只能讀取清單的設定檔與帳號。
- 報告會累積在資料夾中，請刪除不再需要的檔案。每次執行的結果記錄於 `~/Library/Logs/rust-soc-checks.log`，也顯示在「檢查」頁面。日誌不含 `aws`、`gcloud` 或 `security` 輸出的任何內容，因為其中可能有金鑰；若日誌說明其中之一失敗，請手動執行該程式以查看原因。
- 金鑰會在您選擇的天數後到期。屆時腳本會說明伺服器拒絕了它，請建立新的金鑰。

### HIDS 沒有提供雲端執行個體 ID 時

只有雲端本身的執行個體 ID 能證明哪個代理在哪台主機上，而部分 HIDS 產品並不收集它。最好的做法是把它提供給 HIDS：在 AWS 與 Google Cloud 上，主機可在安裝時向中繼資料服務查詢自己的 ID，並設為 HIDS 的標籤，再由轉接程式以 `instance_id` 回傳。這能一次解決所有主機，而且長期有效。

在此之前，有兩項較小的輔助：

- **可能相符。** 在 `[checks.connectors.fields]` 對應 `macs` 後，若某代理的網路卡（MAC）與私有位址都只與一台主機相符，就會顯示為「可能相符」。它會另外計數，絕不算作已覆蓋，也絕不會使其他主機變成「缺少代理」。Google Cloud 的清單不提供網路卡位址，因此只適用於 AWS。
- **分析師的確認。** 在 **資產** 中開啟該主機，將列出的代理與 HIDS 主控台或主機本身比對，再選擇 **這是它的代理** 並說明如何得知。自下一次執行起它會算作已驗證，頁面也會說明有多少台以此為依據。經過 `confirmation_days`（90 天）、代理的主機名稱、主機名稱或兩者的共同之處有變更，或代理開始回報雲端 ID 時，確認即失效；**撤回** 則會立即結束。此功能適合少數主機，不適合整個環境。

### 來自檔案的檢查

**所有檢查** 列出每項檢查及其執行方式。其中三項以檔案提供，並以 **測試模式** 起始：發現會保留並加上標示，但不會產生告警。先看看它們找到什麼，再選擇 **轉為正式**；此時尚未解決的發現會產生告警。**停用** 會停止該檢查並結束其發現。若對測試模式中的發現選擇 **建立案件**，表示您認為它重要，因此該項會產生告警。

| 檢查 | 意義 | `[checks]` 需要設定 |
|---|---|---|
| CLOUD-004 | 負責單位標籤與 `assets` 清單都沒有指明主機由誰負責 | `owner_tag` |
| CLOUD-005 | 沒有環境標籤，因此無法得知是否為正式環境 | `environment` |
| CLOUD-007 | 位於核准的區域與可用區之外 | `approved_locations`，例如 `["us-east-1", "europe-west1"]` |

CLOUD-007 只看得到連接器所讀取的區域與可用區，無法發現位於未列出區域的主機。

您也可以用相同格式撰寫自己的檢查。將檔案放入 `checks/` 資料夾，製作成已簽章的內容包（`soc-server content pack`，再執行 `content update --apply` 並重新啟動）：

```yaml
id: LAB-001              # 大寫字母與數字，以連字號相連
version: 1               # 意義變更時請增加
title: Instance without a cost center
severity: low            # low、medium 或 high
when:                    # 選填；未列出的條件不影響
  provider: [aws]
  state: [running]
  os: [linux]
require:                 # 擇一：owner、environment_tag、approved_location，或一個標籤
  tag:
    name: CostCenter     # 必須在 approved_tags 中，否則檢查會等待此設定
    one_of: [web, data]  # 選填；未填時任何值皆可
```

檔案只能針對執行時本來就會讀取的內容。無法使用的檔案會列在頁面最下方並說明原因，其他檢查仍會執行。

### 保留的內容

只保留執行對話框中列出的正規化欄位，絕不保留服務商的原始回應：每個範圍 10 次完整讀取、200 次執行紀錄，沒有案件的發現在結束後保留 180 天（`keep_snapshots`、`keep_runs`、`keep_resolved_days`）。不在 `approved_tags` 中的標籤一律捨棄。所有內容都在資料磁碟區中。

容量（在 4 核心 Linux 機器上以虛構資料量測）：一次涵蓋 50,000 台主機與 49,500 個代理的執行（單一範圍的預設上限）約需 6 秒，記憶體峰值 1.1 GB，磁碟約 50 MB；各 5,000 筆時不到 1 秒、190 MB。真實執行還需等待服務商回應。

### 備份、還原、升級與退回

```sh
export SOC_PROJECT=rust-soc-live                     # 預設：rust-soc-pilot
scripts/local/backup.sh save                         # 停止、複製到 backups/、再啟動
scripts/local/backup.sh check backups/<檔名>.tgz     # 還原到暫用磁碟區、比對、啟動，然後移除
```

備份含有使用者、發現與案件，請比照磁碟區本身保護。備份不含主金鑰：沒有該金鑰就無法讀取已儲存的憑證與 MFA 密鑰。請將兩者分開保存。

**升級。** 先執行 `save` 與 `check`。保留舊映像檔（`docker tag rust-soc:local-pilot rust-soc:before-upgrade`），再建置並 `up -d`。資料會在首次啟動時轉為新格式。

**退回。** 舊版會拒絕讀取由新版寫入的檢查資料，因此必須同時退回映像檔「與」備份，並還原到新的專案：

```sh
docker compose -p rust-soc-live -f compose.local.yaml down
docker tag rust-soc:before-upgrade rust-soc:local-pilot
scripts/local/backup.sh restore backups/<檔名>.tgz rust-soc-live-restored
docker compose -p rust-soc-live-restored -f compose.local.yaml up -d
```

舊的磁碟區會保留，直到您自行移除。

### 疑難排解

| 看到的訊息 | 處理方式 |
|---|---|
| 憑證缺少、錯誤或已過期 | 提供新憑證（在執行對話框供本次使用，或放入「設定 → 金鑰」），再執行一次 |
| 帳號無權讀取 | 將角色與上表比對；變更後請等待數分鐘 |
| 憑證屬於另一個 AWS 帳號 | 金鑰的帳號與 `account` 不同；沒有讀取任何內容 |
| 無法連線服務商 | 檢查 VPN、代理伺服器或內部 CA（見上文） |
| HIDS：尚未設定權杖 | 在「設定 → 金鑰」中，以伺服器 `token_secret`（或 `env_secrets`）所寫的名稱儲存；過程中沒有連線任何對象 |
| HIDS：產生權杖的程式失敗 | 以服務的使用者身分，在服務所在的容器內自行執行 `token_command` |
| HIDS：無法連線到 MCP 伺服器，或未及時回應 | 先啟動橋接程式，再檢查 VPN、`url` 中的位址與內部 CA |
| HIDS：MCP 伺服器不接受權杖，或不允許此操作 | 提供新的權杖；或讓該帳號有權列出代理 |
| HIDS：伺服器沒有該工具，或工具未標示為唯讀 | `soc mcp tools <伺服器>` 會列出其工具。伺服器 `tools` 中的每個名稱都必須存在且為唯讀 |
| HIDS：工具回報其後方的 HIDS 失敗，或未及時回應 | 橋接程式正常。請查看其日誌與 HIDS |
| 只讀到 M 筆中的 N 筆、被截斷、同一頁出現兩次 | 來源沒有提供完整清單；請加大每頁筆數或修正轉接程式。上一次完整讀取仍會保留 |
| 許多主機為「身分未確認」或「無法證明」，且沒有百分比 | HIDS 沒有提供雲端執行個體 ID，或超過 `max_unmapped_percent` 的代理沒有。主機名稱與位址只作為提示 |
| 來源讀取時間相差過大 | 雲端與 HIDS 的讀取時間相距太久；請在同一次執行中選取兩者 |
| 執行因中斷或逾時結束 | 電腦曾睡眠或服務曾停止；請重新執行 |
| 日誌警告 "other machines can reach the API" | 伺服器只看得到容器內的位址；`docker compose ps` 會顯示連接埠只在 `127.0.0.1` 上公開 |
| 伺服器無法啟動：主金鑰 | `SOC_MASTER_KEY` 不是寫入資料時的金鑰 |

### 驗收

`scripts/local/accept_checks.py` 會在全新空白的專案上，以虛構清單走完整個情境；檔案開頭有指令說明。它會改寫測試清單檔，因此請讓它與伺服器使用同一份 `config/fixtures` 的「副本」（`SOC_LOCAL_FIXTURES`）。每次變更後，腳本會等到容器顯示相同內容為止（`--read`）：從 Mac 共用的資料夾可能會短暫顯示舊的或被截斷的檔案。手動修改測試清單時，請稍候一秒再按 **立即執行**；只讀到一半的檔案會被拒絕，並保留上一次完整讀取。

```sh
cp -R config/fixtures /tmp/soc-fixtures
export SOC_LOCAL_FIXTURES=/tmp/soc-fixtures SOC_LOCAL_PORT=18080 SOC_ADMIN_PASSWORD="$(openssl rand -hex 16)"
export COMPOSE_PROJECT_NAME=rust-soc-accept COMPOSE_FILE=compose.local.yaml
docker compose run --rm soc create-admin admin
docker compose up -d
scripts/local/accept_checks.py --url http://127.0.0.1:18080 --fixtures /tmp/soc-fixtures \
  --restart "docker compose restart soc" --logs "docker compose logs --no-color soc" \
  --data "docker compose exec -T soc grep -rlF {} /var/lib/soc" \
  --read "docker compose exec -T soc cat /etc/soc/fixtures/{}"
docker compose down -v        # 僅限這個暫用專案
unset COMPOSE_PROJECT_NAME COMPOSE_FILE SOC_LOCAL_FIXTURES SOC_LOCAL_PORT SOC_ADMIN_PASSWORD
```
