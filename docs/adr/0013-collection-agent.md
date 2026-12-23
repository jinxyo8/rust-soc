# ADR 0013: A small collection agent over the HTTP source / 基于 HTTP 数据源的轻量采集代理

Status: accepted, 2026-11-28

## English

**What.** `soc-agent` is a separate binary for the hosts whose logs we want. It follows files that match glob patterns, the way `tail -F` does, and sends new lines in batches to the server's existing HTTP sources (`POST /api/v1/ingest/{source}`, with the source's bearer token). It keeps its position in each file in a state file.

**Reuse the server's front door.** The agent does not parse anything. Each input goes to one HTTP source, and that source's parser reads the lines: `nginx_access`, `syslog`, `json`, or any VRL parser. Parsing, dead-lettering, the write-ahead log and per-source tokens all stay in one place, the server. The agent depends on no server crate. It stays small and can be upgraded on its own.

**At least once.** The server answers only after the events are in its WAL. The agent moves a file's saved position forward only after that answer, and saves positions atomically (temp file, then rename). A failed send rewinds to the saved position and is retried with backoff, from the poll interval up to one minute. If the agent stops between the server's answer and saving its position, those lines are sent again. Duplicates are possible; loss is not.

**Files are device and inode.** A file is identified by its device and inode, not its path.
- **Rotation (rename and create):** the old file is marked detached and read to its end, including a last line without a newline, before it is dropped. Lines go out in order.
- **Truncation in place (copytruncate):** caught when the file gets shorter, or when the 64 bytes before the read position no longer match what was read. The second check catches a file that was truncated and then grew past the old position between two polls. The file is then read from the start.
- **First start:** files already there are read from their end, unless `from_beginning` is set. Files that appear later are read from the start.

**Rotation that keeps the name pattern.** Patterns like `access.log*` also match the rotated names (`access.log.1`, `.2.gz`). A followed file that is renamed to a name that still matches stays followed at its position, and is never re-read from the start. Only a file that matches no pattern any more is read to its end and let go; its position is remembered in case it comes back, unless the file was deleted. These positions are written to the state file too, so a file that comes back after a restart also resumes; a file that was followed but is not found after a restart is treated the same way. They are forgotten after seven days. Saved positions carry the file's creation time where the file system has one, so a new file that reuses a freed inode is not mistaken for the old one and is read from the start. Compressed files (`.gz`, `.bz2`, `.xz`, `.zst`, `.zip`, `.lz4`) are never followed, and `exclude` patterns leave out more. Lines go out oldest first: by last write, then by when the file was first followed.

**One refused source does not stop the others.** Connection errors, 5xx and 429 mean the server cannot take data: the poll stops and the agent backs off. Any other 4xx (a wrong token, an unknown source) is about one input: that input pauses on its own, waiting 30 seconds and up to 10 minutes, with an error in the log, while the others continue.

**Tokens only over TLS.** `http://` is accepted only for a server on the same host, unless `allow_insecure_http = true`.

**Bounded requests.** A batch holds at most `max_lines` lines and `max_bytes` bytes (the server takes 2 MB), counted as they are sent: invalid UTF-8 is replaced, which can triple it. When the server or a proxy before it still answers 413, that input's batches are halved until they fit, and stay that size until the agent restarts. Lines longer than `max_line_bytes` are cut, and the rest of such a line is skipped up to its newline. Whether the rest is being skipped is saved with the position, so a failed send or a restart does not send that rest as a line. Blank lines are skipped.

**Not included.** Windows (inodes), journald and Windows Event Log readers, on-disk buffering beyond the files themselves, compression and mTLS. These come later; the HTTP contract stays the same.

## 中文

**内容。** `soc-agent` 是一个独立的程序，部署在需要采集日志的主机上。它像 `tail -F` 一样跟踪匹配通配符的文件，把新增的行分批发送到服务器上已有的 HTTP 数据源（`POST /api/v1/ingest/{source}`，携带该数据源的 Bearer 令牌），并在状态文件中记录每个文件的读取位置。

**复用服务器的入口。** 代理不做任何解析。每个 input 对应一个 HTTP 数据源，由该数据源的解析器解析这些行：`nginx_access`、`syslog`、`json` 或任意 VRL 解析器。解析、死信、预写日志和按数据源的令牌都集中在服务器一处。代理不依赖任何服务器 crate，因此体积小，也可以单独升级。

**至少一次。** 服务器在事件写入 WAL 后才应答。代理收到应答后才推进文件的保存位置，并以原子方式保存位置（先写临时文件，再重命名）。发送失败时回退到已保存的位置，并按退避间隔重试，从轮询间隔逐步增加到最长一分钟。如果代理在收到应答之后、保存位置之前停止，这些行会被再次发送。可能重复，但不会丢失。

**按设备号和 inode 识别文件。** 文件由设备号和 inode 识别，而不是路径。
- **轮转（重命名后新建）：** 旧文件标记为已分离，读到末尾后才释放，包括没有换行符的最后一行，因此各行按顺序发出。
- **原地截断（copytruncate）：** 当文件变短，或读取位置之前的 64 个字节与已读内容不一致时，即判定为截断。第二种检查可以发现两次轮询之间被截断、随后又增长到超过原位置的文件。此时从头重新读取。
- **首次启动：** 已存在的文件从末尾开始读，除非设置了 `from_beginning`；之后出现的新文件从头读取。

**保持名称模式的轮转。** `access.log*` 这样的模式也会匹配轮转后的名称（`access.log.1`、`.2.gz`）。正在跟踪的文件改名后若仍匹配，会继续在原位置跟踪，绝不会从头重读。只有不再匹配任何模式的文件才会读到末尾并释放，其位置会被记住，以防它再次出现；已删除的文件则不记录。这些位置也会写入状态文件，因此重启后再出现的文件同样会接着读；重启后找不到的、之前在跟踪的文件也按同样方式处理。这些位置保留七天后清除。保存的位置同时记录文件的创建时间（文件系统支持时），因此复用了已释放 inode 的新文件不会被误认为旧文件，而是从头读取。压缩文件（`.gz`、`.bz2`、`.xz`、`.zst`、`.zip`、`.lz4`）从不跟踪，`exclude` 模式可以排除更多文件。各行按从旧到新的顺序发出：先按最后写入时间，再按首次跟踪的时间。

**一个数据源被拒绝不会影响其他数据源。** 连接错误、5xx 和 429 表示服务器暂时无法接收数据：本次轮询停止，代理退避重试。其他 4xx（令牌错误、数据源不存在）只与某个 input 有关：该 input 单独暂停，等待时间从 30 秒逐步增加到最多 10 分钟，并在日志中记录错误，其他 input 照常工作。

**令牌只经 TLS 发送。** 只有服务器在本机时才接受 `http://`，除非设置 `allow_insecure_http = true`。

**请求有上限。** 每批最多 `max_lines` 行、`max_bytes` 字节（服务器最多接受 2 MB），按实际发送的内容计算：无效的 UTF-8 会被替换，长度最多变为三倍。如果服务器或其前面的代理仍返回 413，该输入的批次会减半直到可以接受，并保持该大小直到代理重启。超过 `max_line_bytes` 的行会被截断，该行剩余部分会跳过直到换行符。是否正在跳过剩余部分会与位置一起保存，因此发送失败或重启都不会把剩余部分当作一行发送。空行会被跳过。

**未包含。** Windows（没有 inode）、journald 和 Windows 事件日志读取、文件之外的磁盘缓冲、压缩以及 mTLS。这些以后再加，HTTP 接口保持不变。

**Update (2026-12-14): stored once.** At-least-once delivery let a lost answer store a batch twice: the server parsed the resend again and gave its events new random ids. Each request now carries `x-soc-origin: v1 <agent id> <dev>:<inode>@<offset>+<records> ...`, one entry per file in body order (the agent id is made on first start and kept in the state file). A resend starts at the saved offsets, so the server can make each event's id from the source, the agent, the file, the offset, the record's place and its text (`soc_schema::stable_uid`, a version 5 UUID); the text keeps a file truncated and written again from reusing ids. The pipeline leaves out events whose stable id it stored in the last hour (500,000 at most) and, for ten minutes after a start, asks the store. Audit records are grouped per file, so a record has one origin. A body that does not fit its header keeps random ids. A forwarder can only make its own source's events collide.

**更新（2026-12-14）：只存一次。** 至少一次投递会让应答丢失时同一批次存两次：服务器重新解析重发的内容，给事件新的随机 ID。现在每个请求带上 `x-soc-origin: v1 <代理 ID> <dev>:<inode>@<偏移>+<记录数> ...`，按正文顺序每个文件一项（代理 ID 在首次启动时生成并保存在状态文件中）。重发从保存的偏移开始，因此服务器可以用来源、代理、文件、偏移、记录序号和内容生成每个事件的 ID（`soc_schema::stable_uid`，第 5 版 UUID）；加入内容可避免被截断后重写的文件重复使用 ID。管道会略去一小时内（最多 500,000 个）已存过的稳定 ID，启动后十分钟内还会向存储查询。审计记录按文件分组，因此每条记录只有一个来源。正文与请求头不符时使用随机 ID。转发端只能让自己来源的事件相撞。
