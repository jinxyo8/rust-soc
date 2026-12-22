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
  SSH keys, sudoers, cron, accounts, systemd units, shell startup files and
  `/etc/ld.so.preload`), the auth log (`syslog`), and the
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
same host. How much the tie proves decides whether the step counts:

- **detected (command):** the event's command line runs the step's command,
  or is a whole command of it;
- **ambiguous (host and time):** the event is on the step's host at that
  time, but nothing says the step caused it: another job on the host looks
  the same. Not counted as detected. Open the alert; if it is the step's,
  the scorer simply cannot prove it from the alert alone;
- **possible (time only):** the event names no host (web logs) and falls in
  the step's time. Not counted as detected;
- **missed:** nothing tied.

A replay can prove more, because it has the events behind the alerts:
**detected (labelled event)** means an alert's evidence is an event the
step started (the step's process, what it started, and the lines it wrote;
see "Campaign manifest" below). A live run has the alerts but not the
events, so it scores by command.

Steps that did not run (discarded, untrusted agent) are listed but not
scored. *Alerts during a run tied to no step* are other activity on the
hosts, false positives, or alerts that only coincide with a step's host and
time. *Time to first alert* runs from the end of a step to the first alert
that detected it.

Until 2026-12-05, "host and time" counted as detected. It does not any
more: it let any alert on a busy host credit a step, and one alert credit
several (ADR 0026, amendment).

### 5. Keep what you learn

A miss is a rule to write or telemetry to add. To keep a run as a
regression test, add its logs, its event logs and a `manifest.json` under
`content/harness/` like `content/harness/caldera-discovery/`, and a test
like `crates/soc-harness/tests/caldera_discovery.rs`; its committed
`REPORT.md` then changes whenever detection does.

**Campaign manifest.** `manifest.json` names the campaign, the period whose
alerts all count, and the operations in it (a stage a day, for example),
each with its event log and how its events are labelled:

```json
{"campaign": "lab-week-1",
 "period": {"from": "2026-12-03T00:00:00Z", "to": "2026-12-04T00:00:00Z"},
 "operations": [
   {"id": "discovery", "event_log": "event-logs.json", "labels": "process-lineage"}]}
```

Step ids are `<operation id>#<n>`. Every alert in the period is counted per
host and day in the report's *Exposure* table, whether or not an operation
ran, together with the cases rust-soc opened for them; an empty
`operations` list measures what the rules raise on everyday work
(`content/harness/benign-interval/`). `labels: process-lineage` labels the
events of the step's process, its descendants, and the lines it wrote
(auditd `pid` and `ppid`, a syslog line's process id) on the step's host
during the step. Records that name no process (cloud, MCP and network logs)
can be listed instead: `"labels": "listed", "label_file": "labels.json"`, a
JSON object from a log line (`"cloudtrail.log:12"`) to its step's number, as
in `content/harness/agent-misuse/`. Only the scorer reads the manifest;
detection never does.

### Limits

- The scorer reads Caldera's event logs file; it does not call Caldera's
  API or start operations, so rust-soc holds no Caldera credentials.
- Alerts carry at most 20 sample events. An alert whose samples are all
  outside a step's time does not tie to it.
- Steps run from an outside host against a web server tie only by time,
  since web access logs name no host.
- A replay shows what the rules raise, not when: single-event rules run
  once over the whole period, with no settle time, delay or throttle, so it
  has no time to first alert. Run the operation live to measure that.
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
  以及對 SSH 金鑰、sudoers、cron、帳號、systemd 單元、shell 啟動檔和
  `/etc/ld.so.preload` 的寫入）、auth 記錄（`syslog`），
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
同一台主機時，兩者即對應。對應能證明多少，決定該步驟算不算已偵測：

- **偵測到（指令）：** 事件的指令列執行了該步驟的指令，或是其中一個完整指令；
- **不明確（主機與時間）：** 事件發生在該步驟的主機與時間，但沒有任何證據顯示
  是該步驟造成：主機上的其他工作看起來一模一樣。不計為已偵測。請打開告警
  查看；若確實是該步驟造成，只是評分器無法單憑告警證明；
- **可能（僅時間）：** 事件沒有主機名稱（網站記錄），但落在步驟的時間內。
  不計為已偵測；
- **漏掉：** 沒有任何對應。

重播能證明更多，因為它有告警背後的事件：**偵測到（標註事件）** 表示告警的
證據是該步驟啟動的事件（步驟的程序、它啟動的程序，以及它寫下的記錄行；見下方
「戰役清單」）。實際執行時只有告警、沒有事件，因此依指令評分。

沒有執行的步驟（被捨棄、代理程式不受信任）會列出但不評分。「演練期間未對應
任何步驟的告警」是主機上的其他活動、誤報，或只是與步驟的主機與時間相符的告警。
「首個告警延遲」是從步驟結束到第一個偵測到它的告警的時間。

2026-12-05 以前，「主機與時間」算已偵測；現在不算了：那會讓繁忙主機上的任何
告警都能替步驟加分，也會讓一個告警替好幾個步驟加分（ADR 0026 修訂）。

### 5. 留下學到的東西

漏掉的步驟代表要寫的規則或要補的記錄來源。若要把一次演練保留為回歸測試，
仿照 `content/harness/caldera-discovery/` 在 `content/harness/` 下加入它的記錄、
事件紀錄與 `manifest.json`，並仿照 `crates/soc-harness/tests/caldera_discovery.rs`
加入測試；之後偵測結果一改變，提交的 `REPORT.md` 就會跟著改變。

**戰役清單。** `manifest.json` 寫明戰役名稱、其告警全部計入的期間，以及期間內的
演練（例如每天一個階段），每個演練附上事件紀錄與事件的標註方式：

```json
{"campaign": "lab-week-1",
 "period": {"from": "2026-12-03T00:00:00Z", "to": "2026-12-04T00:00:00Z"},
 "operations": [
   {"id": "discovery", "event_log": "event-logs.json", "labels": "process-lineage"}]}
```

步驟編號為 `<演練 id>#<序號>`。期間內的每個告警都會在報告的「曝險」表中依主機與
日期計數，不論當時有沒有演練，並附上 rust-soc 為它們開啟的案件；`operations`
為空清單時，量的是規則在日常工作上發出的告警（`content/harness/benign-interval/`）。
`labels: process-lineage` 會標註步驟期間、該步驟所在主機上，由步驟的程序、其
子程序，以及它寫下的記錄行所產生的事件（auditd 的 `pid` 與 `ppid`，或 syslog 行的
程序 ID）。沒有程序資訊的記錄（雲端、MCP 與網路日誌）可改為逐行列出：
`"labels": "listed", "label_file": "labels.json"`，內容是從記錄行
（`"cloudtrail.log:12"`）到步驟編號的 JSON 物件，例如
`content/harness/agent-misuse/`。只有評分器讀取這份清單，偵測從不讀取。

### 限制

- 評分只讀取 Caldera 的事件紀錄檔，不呼叫 Caldera 的 API、也不啟動演練，
  因此 rust-soc 不保存任何 Caldera 憑證。
- 每個告警最多帶 20 個樣本事件。樣本全都不在步驟時間內的告警不會對應到該步驟。
- 從外部主機對網站伺服器執行的步驟只能依時間對應，因為網站存取記錄沒有主機名稱。
- 重播顯示規則發出了什麼，而不是何時發出：單一事件規則對整段期間只執行一次，
  沒有等待時間、延遲或節流，因此沒有首個告警延遲。要衡量它，請實際執行演練。
- 事件紀錄的格式是依 Caldera 的說明文件撰寫；若某個 Caldera 版本的格式不同，
  沒有時間的紀錄會被略過並在評分表中計數。遇到這種檔案請回報。
