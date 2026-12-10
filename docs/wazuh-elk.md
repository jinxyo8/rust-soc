# Running beside Wazuh and ELK / 與 Wazuh 和 ELK 並行運作

## English

A team that already runs Wazuh and an ELK stack does not have to replace or
re-plumb them to try rust-soc. Each sends rust-soc a **copy** of what it
already has; nothing in Wazuh, Elasticsearch or Kibana changes, and rust-soc
never writes to them. rust-soc then adds what those tools lack on their own:
correlation and Sigma rules over all sources together, automatic cases, AI
triage with checked citations, rule exceptions with reasons and expiry, and
the Caldera scorecard.

| From | Parser | `source_type` | What arrives |
|---|---|---|---|
| Wazuh manager, `alerts.json` | `wazuh_alerts` | `wazuh:alert` | every Wazuh alert, with `rule.level`, `rule.id`, `rule.groups`, `rule.mitre`, `agent.name`, `data.*`, `full_log` |
| Wazuh manager, `archives.json` (optional) | `wazuh_alerts` | `wazuh:archive` | every event Wazuh decoded, alert or not |
| Wazuh, auditd events | `wazuh_alerts` | `wazuh:audit` | program starts, with the Sigma `process_creation` names, so rust-soc's Linux rules run on them |
| Logstash, Filebeat, Auditbeat, Elastic Agent | `ecs` | `ecs`, `ecs:process`, `ecs:web` | ECS documents; process starts get the Sigma names too; nginx/apache/iis access logs (`event.dataset` `*.access`) run the `webserver` rules |

**Columns.** Both parsers fill the event columns (host, user, source and
destination, URL and method, cloud account) and keep the vendor's whole record
in `raw_data`, so Sigma rules and searches can use Wazuh's or ECS's own field
names (`logsource: {product: wazuh, service: alerts}` or `{product: ecs}`).
A Wazuh rule level becomes the severity: 0-3 informational, 4-7 low, 8-11
medium, 12-13 high, 14-15 critical. The bundled rule
`wazuh_high_level_alert` turns Wazuh alerts of level 12 and above into
rust-soc alerts, so they join cases and AI triage.

**Program starts.** For Wazuh's auditd decoder the parser reads
`data.audit.exe`, `data.audit.execve.a0`, `a1`, ... (or `data.audit.command`),
`data.audit.pid`, `ppid`, `uid`, `auid` and `cwd`. These names follow
Wazuh's auditd decoder; Wazuh only puts the arguments it can read
(`aN="..."`) in `execve`, and leaves hex-encoded ones out, so check one record
from your manager before relying on command-line rules. For ECS,
`process.executable`, `process.command_line` (or `process.args`),
`process.pid`, `process.parent.pid`, `process.working_directory`,
`user.name` and `user.audit.name`; Auditbeat records without an audit login
user get `LogonUser = unset`, as auditd writes it.

### 1. Sources on the rust-soc server

```toml
[[sources]]
name = "wazuh"
type = "http"
parser = "wazuh_alerts"
token_secret = "SOC_WAZUH_TOKEN"

[[sources]]
name = "elk"
type = "http"
parser = "ecs"
token_secret = "SOC_ELK_TOKEN"
```

Store each token with `soc-server secret set SOC_WAZUH_TOKEN` (and
`SOC_ELK_TOKEN`), then restart.

### 2. Wazuh: soc-agent on the manager follows the alerts file

Read-only: the agent only reads the file and keeps its own position.

```toml
# /etc/soc-agent/soc-agent.toml on the Wazuh manager
server = "https://soc.example.com"
state_file = "/var/lib/soc-agent/state.json"

[[inputs]]
source = "wazuh"
paths = ["/var/ossec/logs/alerts/alerts.json"]
token_env = "SOC_WAZUH_TOKEN"
```

The agent needs read access to `/var/ossec/logs/alerts/` (group `wazuh`).
For every decoded event, not only alerts, Wazuh must write `archives.json`
(`<logall_json>yes</logall_json>` in `ossec.conf`): a change to the manager,
with the disk that comes with it, so leave it for a later stage of a pilot.

### 3. ELK: an isolated copy from Logstash

Do **not** add the `http` output next to the `elasticsearch` output in the
same pipeline. Outputs in one pipeline share its back-pressure: if rust-soc is
down or slow, Logstash stops sending to Elasticsearch too. Use Logstash's
output-isolator pattern instead (pipeline-to-pipeline): the existing pipeline
hands each event to two downstream pipelines, each with its own persistent
queue, and only the rust-soc one talks to rust-soc.

```yaml
# pipelines.yml
- pipeline.id: intake                  # your existing inputs and filters
  path.config: "/etc/logstash/conf.d/intake.conf"
- pipeline.id: to-es
  queue.type: persisted
  config.string: |
    input  { pipeline { address => es_out } }
    output { elasticsearch { ... } }   # unchanged
- pipeline.id: to-soc
  queue.type: persisted
  queue.max_bytes: 2gb                 # covers the longest rust-soc outage you plan for
  config.string: |
    input  { pipeline { address => soc_out } }
    filter {
      if [event][dataset] not in ["auditd.log", "nginx.access", "system.auth"] { drop {} }
    }
    output {
      http {
        url => "https://soc.example.com/api/v1/ingest/elk"
        http_method => "post"
        format => "json_batch"         # one JSON array per request
        headers => { "Authorization" => "Bearer ${SOC_ELK_TOKEN}" }
        retry_failed => false          # shadow mode: drop a copy rather than wait
        connect_timeout => 5
        socket_timeout => 10
      }
    }
```

```ruby
# intake.conf: the existing output block becomes
output { pipeline { send_to => [es_out, soc_out] } }
```

A full persistent queue still blocks the upstream pipeline, so the queue only
buys time. With `retry_failed => false` the rust-soc branch drops copies it
cannot deliver instead of filling up; the gap shows in the per-source counts.
Before a pilot, test it on a staging Logstash: stop rust-soc and check that the
Elasticsearch indexing rate and lag stay normal. Start with one pipeline or one
dataset, not everything. If a Logstash change is not possible, wait for a
read-only Elasticsearch source instead.

The HTTP source takes newline-delimited JSON or one JSON array per request,
up to 2 MB. Documents may be nested (`{"host": {"name": ...}}`) or have dotted
keys (`{"host.name": ...}`).

### What is not covered yet

- Pulling from Elasticsearch (a search-based source). Logstash's copy is
  simpler and puts no query load on the cluster.
- Wazuh's API (agents, vulnerabilities, inventory). Only its event files.
- Windows event fields in Wazuh and ECS records: kept in `raw_data`, but no
  Windows rules are bundled.
- Field names were written from Wazuh's and Elastic's documentation and
  public examples; check them against one real record from each before a
  pilot (`soc-server parser test wazuh_alerts sample.json`).

## 繁體中文

已經在使用 Wazuh 與 ELK 的團隊，不必替換或重新串接它們就能試用 rust-soc：兩者各自把
既有資料送一份**副本**給 rust-soc，Wazuh、Elasticsearch、Kibana 都不需修改，rust-soc
也不會寫入它們。rust-soc 補上它們單獨缺少的部分：跨所有來源的關聯與 Sigma 規則、自動
案件、引用經過核驗的 AI 分流、附原因與到期日的規則例外，以及 Caldera 評分表。

| 來源 | 解析器 | `source_type` | 內容 |
|---|---|---|---|
| Wazuh manager 的 `alerts.json` | `wazuh_alerts` | `wazuh:alert` | 所有 Wazuh 告警，含 `rule.level`、`rule.id`、`rule.groups`、`rule.mitre`、`agent.name`、`data.*`、`full_log` |
| Wazuh manager 的 `archives.json`（選用） | `wazuh_alerts` | `wazuh:archive` | Wazuh 解碼的所有事件，不論是否告警 |
| Wazuh 的 auditd 事件 | `wazuh_alerts` | `wazuh:audit` | 程式啟動，並加上 Sigma `process_creation` 欄位名稱，rust-soc 的 Linux 規則可直接使用 |
| Logstash、Filebeat、Auditbeat、Elastic Agent | `ecs` | `ecs`、`ecs:process`、`ecs:web` | ECS 文件；程式啟動同樣加上 Sigma 欄位名稱；nginx/apache/iis 存取記錄（`event.dataset` 為 `*.access`）會套用 `webserver` 規則 |

**欄位。** 兩個解析器都會填入事件欄位（主機、使用者、來源與目的地、URL 與方法、雲端
帳號），並把原始記錄完整保留在 `raw_data`，因此 Sigma 規則與搜尋可直接使用 Wazuh 或
ECS 的欄位名稱。Wazuh 規則等級對應嚴重度：0-3 資訊、4-7 低、8-11 中、12-13 高、
14-15 嚴重。內建規則 `wazuh_high_level_alert` 會把等級 12 以上的 Wazuh 告警轉成
rust-soc 告警，進入案件與 AI 分流。

**程式啟動。** Wazuh 的 auditd 解碼器欄位：`data.audit.exe`、`data.audit.execve.a0`、
`a1`…（或 `data.audit.command`）、`pid`、`ppid`、`uid`、`auid`、`cwd`。Wazuh 只會把
能讀取的參數（`aN="..."`）放進 `execve`，十六進位編碼的參數會被略過，依賴指令列的規則
上線前請先以 manager 上的一筆真實記錄確認。ECS 使用 `process.executable`、
`process.command_line`（或 `process.args`）、`process.pid`、`process.parent.pid`、
`process.working_directory`、`user.name` 與 `user.audit.name`；沒有稽核登入使用者的
Auditbeat 記錄，`LogonUser` 為 `unset`（與 auditd 相同）。

**設定步驟**（設定範例見英文部分）：

1. 在 rust-soc 伺服器新增兩個 HTTP 資料源 `wazuh`（parser `wazuh_alerts`）與 `elk`
   （parser `ecs`），以 `soc-server secret set` 儲存各自的令牌。
2. Wazuh：在 manager 上以 soc-agent 唯讀跟踪 `/var/ossec/logs/alerts/alerts.json`
   （需要 `wazuh` 群組的讀取權限）。若要所有事件而不只是告警，需在 `ossec.conf` 開啟
   `logall_json`，這會修改 manager 並增加磁碟用量，建議留到試點後期。
3. ELK：**不要**在同一條 pipeline 的 `elasticsearch` 輸出旁直接加 `http` 輸出：同一條
   pipeline 的輸出共用背壓，rust-soc 停機或變慢時，送往 Elasticsearch 也會停住。改用
   Logstash 的輸出隔離模式（pipeline 對 pipeline）：原本的 pipeline 把事件交給兩條下游
   pipeline，各有自己的持久化佇列，只有 rust-soc 那條連到 rust-soc（`json_batch`，帶
   Bearer 令牌，影子模式下設 `retry_failed => false`，寧可丟掉副本也不等待）。持久化佇列
   滿了仍會擋住上游，所以它只是爭取時間。試點前請在測試用 Logstash 上停掉 rust-soc，
   確認 Elasticsearch 的寫入速率與延遲維持正常。先只送一個 pipeline 或一個資料集，不要全部。

**尚未涵蓋。** 從 Elasticsearch 主動查詢拉取；Wazuh API（代理、弱點、資產）；Wazuh 與
ECS 中的 Windows 事件欄位（保留在 `raw_data`，但沒有內建 Windows 規則）。欄位名稱依
Wazuh 與 Elastic 的文件及公開範例撰寫，試點前請各用一筆真實記錄確認
（`soc-server parser test wazuh_alerts sample.json`）。
