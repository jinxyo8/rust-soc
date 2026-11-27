# ADR 0006: Parsers as VRL programs / 用 VRL 编写解析器

Status: accepted, 2026-11-27

## English

**What.** Besides the built-in Rust parsers, a parser can be a VRL program (Vector Remap Language, the `vrl` crate). Programs are content: bundled ones live in `content/parsers/` and are compiled into the binary (`nginx_access`); others come from `[[parsers]]` in config, by file or inline. `soc-server parser test <name> [file]` shows what a parser makes of sample lines.

**Contract with the program.** Input `.` is the record's JSON object, or `{"message": "<line>"}` for text. Fields named like the events table's columns fill those columns, with types checked against the schema; everything else goes to `unmapped`. `time` must be a timestamp (default: now). `uid`, `received_time`, `source_name`, `source_type`, `category_uid` and `type_uid` stay under the platform's control (values set for them go to `unmapped`). `abort` drops the record; an array makes several events.

**Restricted function set.** Only the `compiler` and `stdlib-base` features are enabled: no network (`http_request`), environment (`get_env_var`), system or crypto functions. A parser transforms a record and cannot make requests or read secrets. Programs are compiled at startup, before any source runs; a program that does not compile stops startup with VRL's diagnostic.

**Why VRL.** It is purpose-built for log transformation, typed and checked at compile time (fallible calls must be handled), fast, and used widely through Vector, so existing knowledge and programs carry over.

**Later.** Sample files with expected output next to each bundled program, run in CI; more bundled content (Linux auth, Kubernetes audit).

## 中文

**内容。** 除内置 Rust 解析器外，解析器还可以是 VRL 程序（Vector Remap Language，`vrl` crate）。程序属于内容：随平台提供的放在 `content/parsers/` 并编译进程序（`nginx_access`）；其他的通过配置中的 `[[parsers]]` 以文件或内联方式提供。`soc-server parser test <名称> [文件]` 可查看解析器对样例行的输出。

**与程序的约定。** 输入 `.` 为记录的 JSON 对象，文本行则为 `{"message": "<行>"}`。与事件表列同名的字段写入对应列，并按模式检查类型；其他字段写入 `unmapped`。`time` 必须是时间戳（默认当前时间）。`uid`、`received_time`、`source_name`、`source_type`、`category_uid` 和 `type_uid` 由平台控制（为它们设置的值写入 `unmapped`）。`abort` 丢弃该记录；数组会生成多个事件。

**受限的函数集。** 只启用 `compiler` 和 `stdlib-base` 特性：没有网络（`http_request`）、环境变量（`get_env_var`）、系统或加密函数。解析器只转换记录，无法发起请求或读取密钥。程序在启动时、任何数据源运行之前编译；无法编译的程序会使服务拒绝启动，并显示 VRL 的诊断信息。

**为什么选 VRL。** 它专为日志转换设计，有类型且在编译期检查（可能失败的调用必须处理），速度快，并通过 Vector 被广泛使用，已有的经验和程序可以直接复用。

**后续。** 为每个内置程序附带样例文件和期望输出并在 CI 中运行；更多内置内容（Linux 认证日志、Kubernetes 审计日志）。
