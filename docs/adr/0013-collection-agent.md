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

**Bounded requests.** A batch holds at most `max_lines` lines and `max_bytes` bytes (the server takes 2 MB). Lines longer than `max_line_bytes` are cut. Blank lines are skipped.

**Not included.** Windows (inodes), journald and Windows Event Log readers, on-disk buffering beyond the files themselves, compression and mTLS. These come later; the HTTP contract stays the same.

## 中文

**内容。** `soc-agent` 是一个独立的程序，部署在需要采集日志的主机上。它像 `tail -F` 一样跟踪匹配通配符的文件，把新增的行分批发送到服务器上已有的 HTTP 数据源（`POST /api/v1/ingest/{source}`，携带该数据源的 Bearer 令牌），并在状态文件中记录每个文件的读取位置。

**复用服务器的入口。** 代理不做任何解析。每个 input 对应一个 HTTP 数据源，由该数据源的解析器解析这些行：`nginx_access`、`syslog`、`json` 或任意 VRL 解析器。解析、死信、预写日志和按数据源的令牌都集中在服务器一处。代理不依赖任何服务器 crate，因此体积小，也可以单独升级。

**至少一次。** 服务器在事件写入 WAL 后才应答。代理收到应答后才推进文件的保存位置，并以原子方式保存位置（先写临时文件，再重命名）。发送失败时回退到已保存的位置，并按退避间隔重试，从轮询间隔逐步增加到最长一分钟。如果代理在收到应答之后、保存位置之前停止，这些行会被再次发送。可能重复，但不会丢失。

**按设备号和 inode 识别文件。** 文件由设备号和 inode 识别，而不是路径。
- **轮转（重命名后新建）：** 旧文件标记为已分离，读到末尾后才释放，包括没有换行符的最后一行，因此各行按顺序发出。
- **原地截断（copytruncate）：** 当文件变短，或读取位置之前的 64 个字节与已读内容不一致时，即判定为截断。第二种检查可以发现两次轮询之间被截断、随后又增长到超过原位置的文件。此时从头重新读取。
- **首次启动：** 已存在的文件从末尾开始读，除非设置了 `from_beginning`；之后出现的新文件从头读取。

**请求有上限。** 每批最多 `max_lines` 行、`max_bytes` 字节（服务器最多接受 2 MB）。超过 `max_line_bytes` 的行会被截断，空行会被跳过。

**未包含。** Windows（没有 inode）、journald 和 Windows 事件日志读取、文件之外的磁盘缓冲、压缩以及 mTLS。这些以后再加，HTTP 接口保持不变。
