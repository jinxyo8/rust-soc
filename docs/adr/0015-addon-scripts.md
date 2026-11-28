# ADR 0015: Add-ons as Lua scripts in the server and programs outside it / 附加组件：服务端内的 Lua 脚本和服务端外的程序

Status: accepted, 2026-11-28

## English

**What.** Users extend rust-soc in three ways, from closest to the server to furthest:

1. **Rust crates** behind Cargo features, for first-party add-ons (paid or internal editions). They are compiled in and can do anything; they are licensed separately.
2. **Lua scripts** (this ADR), run inside the server in a sandbox. They are for work done on every event: parsing a log format, and enriching, tagging or dropping events after any parser.
3. **External programs** in any language, Python first, for response steps that call other systems (vendor SDKs, ticketing, EDR). They run as separate processes and only in a playbook run that an analyst approved. They come in the next change.

**Why Lua, and why Luau.** Per-event code has to be fast and must not be able to harm the server. Luau, Roblox's Lua, is built to run untrusted code. It has no file, process or network functions. Its sandbox makes the shared libraries read-only and gives each script its own globals. It can be interrupted and memory-limited. It is small, embeds with no runtime to install, and Lua is already the scripting language of Suricata, Nmap, Wireshark and nginx. Python cannot be sandboxed inside a process and carries a large runtime, so it goes to tier 3. WASM gives the strongest isolation but is harder to write and debug; it may come later for third-party add-ons.

**What a script is.** A Lua file that defines `parse(record, data)`, `transform(event)`, or both.
- `parse` gets the raw record and, when the record is a JSON object, the decoded table. It returns a table of fields named like the events table's columns, a list of such tables, or `nil` to drop the record. Unknown fields go to `unmapped`, as with VRL parsers (ADR 0006). Building the event is shared code, so VRL and Lua treat fields the same way.
- `transform` gets an event as a table and returns it, changed or not, or `nil` to drop it. Platform fields (`uid`, `received_time`, `source_name`, `source_type`, `category_uid`, `type_uid`) keep their values whatever the script returns. A field set to `nil` is cleared.

**How they plug in.** `[[scripts]]` loads a script. A `[[parsers]]` entry uses it as a parser (`script = "..."`), or names another parser (`base = "cloudtrail"`) and lists `transforms`. The result is an ordinary parser under its own name. Sources pick it with `parser = "..."` as before, so no source changes, and `soc-server parser test` works on it.

**Sandbox and limits.** Scripts get Luau's safe libraries (`string`, `table`, `math`, `os.time`/`os.date`/`os.clock`, ...) plus `soc.json_decode`, `soc.json_encode` and `soc.log`. `require`, `load`, `loadstring`, `getfenv` and `setfenv` are removed. Each call has a time limit (`time_ms`, default 100 ms, at most 1,000), enforced by Luau's interrupt, which also fires inside library calls such as string matching. Each Lua state has a memory limit (`memory_mb`, default 32 MB, at most 256). Calls run on the source's task, so the caps keep one script from holding a worker thread for long. A script that fails, runs too long or uses too much memory fails that record, which goes to the dead-letter queue like any parse error; the state stays usable. A load error stops the server at start, with the script's name and line.

**Numbers.** Lua has one number type, a 64-bit float. Every number in an event passes through it, including those in `unmapped`, even if the script does not touch them. Whole numbers within the signed 64-bit range come back as integers; larger ones stay floats. Integers above 2^53 (9,007,199,254,740,992) lose precision, and a whole-valued float such as `2.0` comes back as `2`. Fields that hold large IDs should be strings.

**Concurrency.** A script is loaded into one Lua state per CPU, up to 8, so several sources can call it at once. A call takes a free state. Globals a script changes are seen only in that state, so scripts should not count on state between calls.

**Not included.** Scripts cannot make network calls, read files, see secrets, or write events anywhere other than their return value. Detection rules in Lua, Lua playbook steps, and a UI for editing scripts may come later.

## 中文

**内容。** 用户可以通过三种方式扩展 rust-soc，按与服务端的距离由近到远：

1. **Rust crate**：通过 Cargo feature 启用，用于官方附加组件（付费版或内部版）。它们编译进服务端，能力不受限制，单独授权。
2. **Lua 脚本**（本 ADR）：在服务端内部的沙箱中运行，用于每个事件都要执行的工作：解析某种日志格式，以及在任意解析器之后丰富、标记或丢弃事件。
3. **外部程序**：可用任何语言编写，首先支持 Python，用于调用其他系统的响应步骤（厂商 SDK、工单、EDR）。它们作为独立进程运行，并且只在分析员批准的剧本运行中执行。将在下一个改动中加入。

**为什么选 Lua，为什么选 Luau。** 每个事件都要执行的代码必须快，而且不能危害服务端。Luau（Roblox 的 Lua）专为运行不受信任的代码而设计：没有文件、进程或网络函数；沙箱模式使共享库只读，每个脚本有自己的全局变量；可以中断执行并限制内存。它体积小，嵌入后无需安装运行时；Lua 也已是 Suricata、Nmap、Wireshark 和 nginx 的脚本语言。Python 无法在进程内做沙箱，运行时也很大，因此放在第 3 种方式。WASM 隔离性最强，但编写和调试更难，以后可能用于第三方附加组件。

**脚本是什么。** 一个定义了 `parse(record, data)`、`transform(event)` 或两者都有的 Lua 文件。
- `parse` 接收原始记录；如果记录是 JSON 对象，还会收到解码后的表。它返回以事件表列名为键的字段表、这类表的列表，或返回 `nil` 丢弃该记录。未知字段放入 `unmapped`，与 VRL 解析器（ADR 0006）相同。构造事件的代码是共用的，因此 VRL 和 Lua 对字段的处理方式一致。
- `transform` 以表的形式接收事件，返回它（无论是否修改），或返回 `nil` 丢弃。无论脚本返回什么，平台字段（`uid`、`received_time`、`source_name`、`source_type`、`category_uid`、`type_uid`）都保持原值。设为 `nil` 的字段会被清空。

**如何接入。** `[[scripts]]` 加载脚本。`[[parsers]]` 条目可以把脚本用作解析器（`script = "..."`），也可以指定另一个解析器（`base = "cloudtrail"`）并列出 `transforms`。结果是一个有自己名称的普通解析器。数据源照常用 `parser = "..."` 选择它，因此数据源无需任何改动，`soc-server parser test` 也可以直接测试它。

**沙箱与限制。** 脚本可以使用 Luau 的安全库（`string`、`table`、`math`、`os.time`/`os.date`/`os.clock` 等），以及 `soc.json_decode`、`soc.json_encode` 和 `soc.log`。`require`、`load`、`loadstring`、`getfenv` 和 `setfenv` 已被移除。每次调用有时间限制（`time_ms`，默认 100 毫秒，最多 1000），通过 Luau 的中断机制执行，字符串匹配等库函数内部也会触发。每个 Lua 状态有内存限制（`memory_mb`，默认 32 MB，最多 256）。调用在数据源的任务中执行，这些上限可以防止单个脚本长时间占用工作线程。脚本出错、超时或超出内存时，该条记录失败并进入死信队列，与其他解析错误相同，Lua 状态仍可继续使用。加载出错时服务端启动失败，并给出脚本名称和行号。

**数字。** Lua 只有一种数字类型，即 64 位浮点数。事件中的每个数字都会经过它，包括 `unmapped` 中的数字，即使脚本没有用到。64 位有符号整数范围内的整数值会转换回整数，更大的仍是浮点数。大于 2^53（9,007,199,254,740,992）的整数会丢失精度，`2.0` 这样的整数值浮点数会变成 `2`。存放大 ID 的字段应使用字符串。

**并发。** 每个脚本按 CPU 数量加载到多个 Lua 状态中（最多 8 个），因此多个数据源可以同时调用。每次调用使用一个空闲的状态。脚本修改的全局变量只在该状态中可见，因此脚本不应依赖两次调用之间保留的状态。

**不包含。** 脚本不能发起网络请求、读取文件、访问密钥，也不能通过返回值以外的方式写入事件。用 Lua 编写检测规则、Lua 剧本步骤，以及编辑脚本的界面，以后可能会加入。
