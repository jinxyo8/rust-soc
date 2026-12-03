# ADR 0019: Command collection with auditd / 以 auditd 收集主機指令

Status: accepted, 2026-12-03

## English

**Why.** In the CyberStrike replay (2026-12-03) only `sudo -l` raised an alert. Execution through PHP, planted SSH keys, crontab changes and uploads to ntfy.sh are commands, and no log we collected showed them. A raw `audit.log` line did not even parse.

**What.** A built-in `auditd` parser and a `format = "auditd"` mode in `soc-agent`. No new columns: process fields live in `raw_data` as a JSON object, read by Sigma through the existing `json: true` mappings (`linux:auditd` for `{product: linux, service: auditd}` and `{product: linux, category: process_creation}`).

**One event per audit event.** auditd writes one event as several records with the same `msg=audit(time:serial)`: SYSCALL has the user, exe and key; EXECVE the arguments; CWD the directory. Rules need them together ("www-data started a shell that writes authorized_keys"). The parser is stateless, one line in, events out, so the agent groups consecutive records with the same stamp (and `node=`) and joins them with 0x1E, which auditd never writes raw (it hex-encodes control characters). auditd writes an event's records together, so they are almost always in one batch; an event cut by a batch boundary arrives as two partial events, which still carry the command line or the user. The agent's at-least-once positions are unchanged. Single records, raw lines and syslog-forwarded records (audisp-syslog) also parse, one event per record.

**The host.** auditd writes `node=<host>` only when `name_format` is set in `auditd.conf`, and the default is `NONE`, so raw `audit.log` lines name no machine. The agent therefore adds `node=<its host name>` to bare records, the lines that start with `type=` (the top-level `host` option overrides the name). Records that carry `node=` keep it, and records forwarded through syslog are left as they are, since the syslog header names the host and a prefix in front of it would make the line unreadable. Without it every agent-sent event had an empty `device_hostname`, and rules grouped by host never fired (found in the review of #74).

**auditd, not eBPF, first.** auditd ships with every distribution, needs no kernel build or extra privileges in the agent (it only reads a file), and its records are what Sigma's Linux rules expect. eBPF (parent image, container ids, lower overhead) can come later as another agent input with the same event shape.

**Not included.** Parent image (needs process tracking), container and pod names, journald input, rate limits on the host side. `deploy/auditd/rust-soc.rules` records every exec; busy build hosts should exclude noisy programs with auditd filters.

## 繁體中文

**原因。** 在 CyberStrike 重播（2026-12-03）中，只有 `sudo -l` 觸發告警。透過 PHP 執行、植入 SSH 金鑰、修改 crontab、上傳到 ntfy.sh 都是指令，而我們收集的記錄都看不到。原始 `audit.log` 行甚至無法解析。

**內容。** 內建 `auditd` 解析器，以及 `soc-agent` 的 `format = "auditd"` 模式。不新增欄位：程序相關欄位以 JSON 物件放在 `raw_data`，Sigma 透過既有的 `json: true` 對應讀取（`linux:auditd` 對應 `{product: linux, service: auditd}` 與 `{product: linux, category: process_creation}`）。

**一個稽核事件就是一個事件。** auditd 把一個事件寫成數筆共用 `msg=audit(時間:序號)` 的記錄：SYSCALL 有使用者、執行檔和標籤；EXECVE 有參數；CWD 有目錄。規則需要把它們放在一起看（「www-data 啟動了一個寫入 authorized_keys 的 shell」）。解析器沒有狀態，一行進、事件出，所以由代理把相同時間戳記（及 `node=`）的連續記錄合併，以 0x1E 連接；auditd 不會原樣寫出控制字元（會改用十六進位），所以不會衝突。auditd 會一起寫出同一事件的記錄，因此幾乎都在同一批；被批次邊界切開的事件會成為兩個不完整的事件，仍各自帶有指令列或使用者。代理「至少一次」的位置記錄方式不變。單筆記錄、原始行和經 syslog（audisp-syslog）轉送的記錄也能解析，每筆記錄一個事件。

**主機。** auditd 只有在 `auditd.conf` 設定 `name_format` 時才寫入 `node=<主機>`，而預設為 `NONE`，因此原始 `audit.log` 行不帶任何機器名稱。代理因此會在原始記錄（以 `type=` 開頭的行）前加上 `node=<本機名稱>`（最上層的 `host` 選項可覆寫）。已帶 `node=` 的記錄保持不變；經 syslog 轉送的記錄也原樣送出，因為 syslog 標頭已有主機名稱，在標頭前加上前綴會讓該行無法解析。否則經代理送出的每個事件 `device_hostname` 都是空的，依主機分組的規則從不觸發（#74 審查時發現）。

**先用 auditd，而非 eBPF。** 每個發行版都內建 auditd，代理不需要編譯核心模組或額外權限（只讀檔案），而且 Sigma 的 Linux 規則本來就以這些記錄為準。eBPF（父程序、容器 ID、較低負擔）之後可作為另一種代理輸入，產生相同格式的事件。

**未包含。** 父程序執行檔（需要追蹤程序）、容器與 pod 名稱、journald 輸入、主機端的速率限制。`deploy/auditd/rust-soc.rules` 會記錄每次執行；建置頻繁的主機請用 auditd 篩選排除吵雜的程式。
