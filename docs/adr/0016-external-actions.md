# ADR 0016: External programs as response steps / 外部程序作为响应步骤

Status: accepted, 2026-11-28

## English

**What.** A playbook step `{ action = "run", name = "...", params = { ... } }` starts an external program, written in Python or any other language, that an admin listed in `[[actions]]`. This is how responses reach outside systems: firewalls, identity providers, EDR, ticketing. It is the third add-on path in ADR 0015, next to Rust crates and Lua scripts.

**Why a separate process.** Integrations use vendor SDKs, make network calls and are often written by the people who run the SOC, usually in Python. Python cannot be sandboxed inside the server, and an SDK's dependencies do not belong in it. A separate process has its own runtime and its own failures, and the server can stop it. It also keeps the server's address space and secrets out of reach.

**Only what an admin listed, only after approval.** Programs are listed in the server config with an exact `command` (program and arguments, no shell). Playbooks name them, and the server refuses to start if a `run` step names an unknown action. A `run` step goes through the same approval as every other step (ADR 0012). The plan an analyst approves shows the command and the filled-in params, and the approval and outcome go to the audit log.

**The contract.**
- **stdin:** one JSON object with `run_id`, `playbook`, `approved_by`, `params` (step params with `{rule_name}` and the other placeholders filled) and `alert` (the fired alert, with its columns and rows).
- **Environment:** empty except `PATH`, `SOC_RUN_ID`, `SOC_PLAYBOOK`, the action's `env`, and the `secrets` it names. Secrets are read from the secret store, or the environment, at run time. One that is not set is left out and logged, so a dry run works without it. Nothing else from the server's environment is passed: not the master key, not API keys.
- **Result:** exit code 0 is success. Stdout becomes the step's detail: a JSON object's `detail` field (with `"ok": false` to report a failure), or the text itself. On failure, the end of stderr is shown. Details are capped at 2,000 characters, and at most 64 KB of each stream is read.
- **Time:** `timeout_secs` (default 30, at most 600). The program runs in its own process group. On timeout, and when it exits, the whole group is killed. This is cleanup, not containment: a process that leaves the group (`setsid`, a daemon) keeps running, as the server's user. A program stopped by the time limit or by a signal may have done its work or part of it, so its step is `unknown`, not failed, and so is the run (since 2026-12-31). The program's exit ends the step; its input is written and its output read for one more second, so a process left holding the pipes cannot turn a finished step into a timeout.

A failed step stops the run, like any other step. The approval request waits up to 20 seconds for the steps, less than a reverse proxy's usual 60-second timeout; after that it returns the run as `running`, the steps finish in the background, and the alert page refreshes until the run ends. Long tasks should still hand off to their own system and return.

**Inputs can be forged.** The alert's rows come from logs, and log fields such as source addresses can be forged (UDP syslog, `X-Forwarded-For`). The plan shows the params, not the rows. A program that acts on addresses or accounts from the rows must refuse ones that must never be acted on. The example `content/actions/example_block_ip.py` skips private, loopback, link-local, multicast, reserved, unspecified and other addresses that are not globally routable (such as 100.64.0.0/10), and an `allow` list for the SOC's own hosts.

**Not included.** Retrying a failed program, running steps in parallel, and passing data from one step to the next. A program's result is text for the analyst; it is not parsed into events.

## 中文

**内容。** 剧本步骤 `{ action = "run", name = "...", params = { ... } }` 会启动一个外部程序。程序可用 Python 或任何其他语言编写，由管理员在 `[[actions]]` 中列出。响应通过这种方式作用于外部系统：防火墙、身份提供商、EDR、工单系统。这是 ADR 0015 中的第三种附加组件方式，另外两种是 Rust crate 和 Lua 脚本。

**为什么用独立进程。** 集成程序会使用厂商 SDK、发起网络请求，而且通常由 SOC 运维人员自己编写，多半用 Python。Python 无法在服务端进程内做沙箱，SDK 的依赖也不应放进服务端。独立进程有自己的运行时，出错也只影响自己，服务端可以随时停止它。服务端的内存和密钥也不会暴露给它。

**只运行管理员列出的程序，只在批准后运行。** 程序在服务端配置中列出，`command` 是确切的程序和参数，不经过 shell。剧本按名称引用它们；如果 `run` 步骤引用了未知的动作，服务端拒绝启动。`run` 步骤与其他步骤一样需要批准（ADR 0012）。分析员批准的执行计划会显示命令和填充后的参数，批准和结果都会写入审计日志。

**约定。**
- **stdin：** 一个 JSON 对象，包含 `run_id`、`playbook`、`approved_by`、`params`（步骤参数，`{rule_name}` 等占位符已填充）和 `alert`（触发的告警，含列和行）。
- **环境变量：** 除 `PATH`、`SOC_RUN_ID`、`SOC_PLAYBOOK`、该动作的 `env` 及其列出的 `secrets` 外为空。密钥在运行时从密钥存储或环境变量中读取；未设置的密钥会被跳过并记录日志，因此不需要密钥的演练也能运行。服务端环境中的其他内容都不会传入：既不传主密钥，也不传 API 密钥。
- **结果：** 退出码 0 表示成功。stdout 成为该步骤的详情：JSON 对象的 `detail` 字段（`"ok": false` 表示失败），或文本本身。失败时显示 stderr 的末尾部分。详情最多 2000 个字符，每个输出流最多读取 64 KB。
- **时间：** `timeout_secs`（默认 30，最多 600）。程序在自己的进程组中运行。超时时以及程序退出时，整个进程组都会被终止。这只是清理，不是隔离：离开进程组的进程（`setsid`、守护进程）会以服务端用户的身份继续运行。因时间限制或信号而停止的程序可能已完成全部或部分工作，因此其步骤为 `unknown`（结果不明）而不是失败，整个运行也是如此（自 2026-12-31 起）。程序退出即结束该步骤；之后输入最多再写一秒、输出最多再读一秒，因此残留进程占着管道也不会让已完成的步骤变成超时。

步骤失败会停止整个运行，与其他步骤相同。批准请求最多等待 20 秒（短于反向代理常见的 60 秒超时）；超过后以 `running` 状态返回该运行，步骤在后台继续执行，告警页面会刷新直到运行结束。耗时较长的任务仍应交给它们自己的系统处理，然后立即返回。

**输入可能被伪造。** 告警的行来自日志，源地址等日志字段可能被伪造（UDP syslog、`X-Forwarded-For`）。执行计划显示的是参数，而不是行数据。根据行中的地址或账号执行操作的程序，必须拒绝那些绝不能处理的对象。示例 `content/actions/example_block_ip.py` 会跳过私有、回环、链路本地、组播、保留、未指定地址以及其他非全局可路由地址（如 100.64.0.0/10），以及 `allow` 列表中 SOC 自己的主机。

**不包含。** 失败后重试程序、并行执行步骤，以及在步骤之间传递数据。程序的结果是给分析员看的文本，不会被解析成事件。
