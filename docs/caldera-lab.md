# Measuring detection with MITRE Caldera / 用 MITRE Caldera 衡量偵測能力

## English

MITRE Caldera (now also Apache Caldera) runs ATT&CK techniques on hosts
through its agents and records every command. rust-soc collects the hosts'
logs as usual. `soc-server harness caldera` then ties each command of the
operation to the alerts rust-soc raised and prints a scorecard: which steps
and techniques were detected, how long the alerts took, and which alerts
belong to no step.

**Use a lab.** Caldera's agents take commands from the Caldera server and
run them. Use hosts you own and can rebuild, on a network of their own,
never production. Remove the agents when the run is over.

### 1. Prepare the hosts

On one fresh VM, `deploy/caldera-lab/caldera-lab.sh install` does all of this, and sets up Caldera, its agent and (by default) rust-soc too; see `deploy/caldera-lab/README.md`.

- Install `soc-agent` on each target host and send its logs to rust-soc
  (README, "Collection agent"): an `auditd` input with
  `deploy/auditd/rust-soc.rules` loaded (every program start and writes to
  SSH keys, sudoers, cron and accounts), the auth log (`syslog`), and the
  web server's access log if the host serves one. Without the audit input,
  rust-soc sees no commands.
- Keep the clocks in step (NTP or chrony) on the hosts, the Caldera server
  and rust-soc. The scorecard allows 10 seconds of difference by default.
- Check that events arrive: in Discover, search the host name.

### 2. Run an operation

Deploy Caldera's agent on the target hosts and run an operation with an
adversary profile that has Linux abilities, following Caldera's own
documentation. Start small (a discovery profile), then add persistence,
privilege escalation and exfiltration abilities. Note the host names the
agents report: the scorecard matches them with the host names in the logs
(`web01` and `web01.lab.example` count as one).

### 3. Wait, then score

Detections run on a schedule (`[detections] interval_secs`) and wait for
late logs (`[alerts] settle_secs`, and each log source's `delay` for
correlation rules). Wait at least that long after the last step, about
10 minutes with the defaults, or late steps show as missed.

Download the operation's **event logs** as JSON from Caldera (the
operation's download options; the "report" download has another layout and
is not read). On the rust-soc host:

```sh
soc-server harness caldera ops-event-logs.json --config /etc/soc/soc.toml > scorecard.md
# options:
#   --alerts <file>        another alert history (default: <data_dir>/alert_history.jsonl and .1)
#   --skew <seconds>       clock difference allowed (default 10)
#   --tail <minutes>       how long after the last step alerts still count (default 30)
#   --min-severity <level> leave out alerts below it (default low; info rules prove nothing)
#   --json <file>          the full scorecard as JSON, to compare runs
```

With Docker, copy the file into the container and run the same command
there with `docker compose exec`.

### 4. Read the scorecard

A step and an alert are tied when one of the alert's sample events (or a
correlation's time span) falls within the step's time and is about the
same host:

- **detected (command):** the event's command line runs the step's command,
  or is a whole command of it;
- **detected (host and time):** the event is on the step's host at that time
  (for example a correlation grouped by host, or an auth log line);
- **possible (time only):** the event names no host (web logs) and falls in
  the step's time. Not counted as detected;
- **missed:** nothing tied.

Steps that did not run (discarded, untrusted agent) are listed but not
scored. *Alerts tied to no step* are other activity on the hosts or false
positives. *Time to first alert* runs from the end of a step to the first
alert that detected it.

### 5. Keep what you learn

A miss is a rule to write or telemetry to add. To keep a run as a
regression test, add its logs and event logs under `content/harness/` like
`content/harness/cyberstrike/` and a test like
`crates/soc-harness/tests/cyberstrike.rs`; its committed `REPORT.md` then
changes whenever detection does.

### Limits

- The scorer reads Caldera's event logs file; it does not call Caldera's
  API or start operations, so rust-soc holds no Caldera credentials.
- Alerts carry at most 20 sample events. An alert whose samples are all
  outside a step's time does not tie to it.
- Steps run from an outside host against a web server tie only by time,
  since web access logs name no host.
- The event logs layout was written from Caldera's documentation; if a
  Caldera version writes it differently, entries without a time are left
  out and counted in the scorecard. Please report such a file.

## 繁體中文

MITRE Caldera（現在也稱 Apache Caldera）透過代理程式在主機上執行 ATT&CK
技術，並記錄每一個指令。rust-soc 照常收集主機的記錄。接著
`soc-server harness caldera` 把演練中的每個指令對應到 rust-soc 發出的告警，
並印出評分表：偵測到哪些步驟與技術、告警花了多久，以及哪些告警不屬於任何
步驟。

**請使用實驗環境。** Caldera 的代理程式會接收並執行 Caldera 伺服器下達的
指令。請使用自己擁有、可以重建、位於獨立網路的主機，絕不要在正式環境執行。
演練結束後移除代理程式。

### 1. 準備主機

在一台全新的 VM 上，`deploy/caldera-lab/caldera-lab.sh install` 會完成以下全部步驟，並一併建立 Caldera、其代理以及（預設）rust-soc；見 `deploy/caldera-lab/README.md`。

- 在每台目標主機安裝 `soc-agent`，把記錄送到 rust-soc（README「採集代理」）：
  載入 `deploy/auditd/rust-soc.rules` 的 `auditd` input（記錄每次程式啟動，
  以及對 SSH 金鑰、sudoers、cron 和帳號的寫入）、auth 記錄（`syslog`），
  若主機提供網站服務，再加上網站存取記錄。沒有稽核記錄，rust-soc 就看不到
  任何指令。
- 主機、Caldera 伺服器與 rust-soc 的時鐘要同步（NTP 或 chrony）。評分表預設
  容許 10 秒的差距。
- 確認事件有送到：在「瀏覽」頁搜尋主機名稱。

### 2. 執行演練

依照 Caldera 的官方說明，在目標主機部署 Caldera 代理程式，並以含有 Linux
能力的攻擊者設定檔執行演練。先從小規模開始（偵察類設定檔），再加入持久化、
提權與資料外傳的能力。記下代理程式回報的主機名稱：評分表會用它對照記錄中的
主機名稱（`web01` 與 `web01.lab.example` 視為同一台）。

### 3. 等待，然後評分

偵測規則依排程執行（`[detections] interval_secs`），並等待延遲的記錄
（`[alerts] settle_secs`，關聯規則另依各記錄來源的 `delay`）。最後一個步驟
結束後至少等待這麼久，預設約 10 分鐘，否則較晚的步驟會顯示為漏掉。

從 Caldera 下載演練的**事件紀錄（event logs）** JSON（在演練的下載選項中；
「報告」下載的格式不同，不會被讀取）。在 rust-soc 主機上執行：

```sh
soc-server harness caldera ops-event-logs.json --config /etc/soc/soc.toml > scorecard.md
# 選項：
#   --alerts <檔案>        其他告警歷史（預設：<data_dir>/alert_history.jsonl 與 .1）
#   --skew <秒>            容許的時鐘差距（預設 10）
#   --tail <分鐘>          最後一個步驟之後多久內的告警仍計入（預設 30）
#   --min-severity <等級>  略過低於此等級的告警（預設 low；info 規則不能證明什麼）
#   --json <檔案>          完整評分表的 JSON，用來比較多次演練
```

使用 Docker 時，把檔案複製進容器，再以 `docker compose exec` 執行同樣的指令。

### 4. 解讀評分表

當告警的某個樣本事件（或關聯規則的時間範圍）落在步驟的時間內、且與步驟是
同一台主機時，兩者即對應：

- **偵測到（指令）：** 事件的指令列執行了該步驟的指令，或是其中一個完整指令；
- **偵測到（主機與時間）：** 事件發生在該步驟的主機與時間（例如依主機分組的
  關聯規則，或一行 auth 記錄）；
- **可能（僅時間）：** 事件沒有主機名稱（網站記錄），但落在步驟的時間內。
  不計為已偵測；
- **漏掉：** 沒有任何對應。

沒有執行的步驟（被捨棄、代理程式不受信任）會列出但不評分。「未對應任何步驟
的告警」是主機上的其他活動或誤報。「首個告警延遲」是從步驟結束到第一個偵測到
它的告警的時間。

### 5. 留下學到的東西

漏掉的步驟代表要寫的規則或要補的記錄來源。若要把一次演練保留為回歸測試，
仿照 `content/harness/cyberstrike/` 在 `content/harness/` 下加入它的記錄與
事件紀錄，並仿照 `crates/soc-harness/tests/cyberstrike.rs` 加入測試；之後
偵測結果一改變，提交的 `REPORT.md` 就會跟著改變。

### 限制

- 評分只讀取 Caldera 的事件紀錄檔，不呼叫 Caldera 的 API、也不啟動演練，
  因此 rust-soc 不保存任何 Caldera 憑證。
- 每個告警最多帶 20 個樣本事件。樣本全都不在步驟時間內的告警不會對應到該步驟。
- 從外部主機對網站伺服器執行的步驟只能依時間對應，因為網站存取記錄沒有主機名稱。
- 事件紀錄的格式是依 Caldera 的說明文件撰寫；若某個 Caldera 版本的格式不同，
  沒有時間的紀錄會被略過並在評分表中計數。遇到這種檔案請回報。
