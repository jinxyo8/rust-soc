use anyhow::Context;
use soc_server::{Config, printable, start};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:\n  soc-server [--config <path>]\n  soc-server create-admin <username> [--config <path>]\n  soc-server secret set <name> | list | delete <name> [--config <path>]\n  soc-server parser test <name> [file] [--config <path>]\n  soc-server sigma test <file>... [--config <path>]\n  soc-server sigma import <dir> [--filter <key=value>]... [--out <dir>] [--json] [--config <path>]\n  soc-server content keygen [--out <secret-key-file>]\n  soc-server content pack <dir> --name <n> --version <v> --key <secret-key-file> [--description <text>] [--out <dir>]\n  soc-server content update <file|https-url> [--apply] [--allow-downgrade] [--config <path>]\n  soc-server content list [--config <path>]\n  soc-server lists [check <file>] [--config <path>]\n  soc-server mcp tools <server> [--config <path>]\n  soc-server mcp call <server> <tool> [<arguments as JSON>] [--config <path>]\n  soc-server alerts volume [--days <n>] [--tz <name>] [--json] [--config <path>]\n  soc-server rules export [--url <server>] [--config <path>]\n  soc-server rules import <file|-> [--apply] [--url <server>] [--config <path>]\n  soc-server harness caldera <event-logs.json> [--alerts <file>] [--skew <seconds>] [--tail <minutes>] [--min-severity <level>] [--json <file>] [--config <path>]\n\n\
Starts rust-soc. Without --config, ./soc.toml is used if it exists, \
otherwise built-in defaults (local store, API on 127.0.0.1:8080, no sources).\n\n\
create-admin adds an admin account and exits. The password is read from \
SOC_ADMIN_PASSWORD, or from standard input.\n\n\
secret manages the encrypted secret store. `set` reads the value from \
SOC_SECRET_VALUE, or from standard input; values are never printed.\n\n\
parser test runs a parser (built-in or from [[parsers]]) on each line of \
the file, or of standard input, and prints the events as JSON.\n\n\
sigma test translates Sigma rule files with the configured mappings and \
prints the alert SQL each would run, or why it cannot be used.\n\n\
sigma import reads every Sigma rule under a folder (such as a SigmaHQ \
checkout's rules/), keeps those matching each --filter (product, service, \
category, status or level), translates them, runs them over the bundled \
sample events and prints how many sample events each matches, and every \
rule it refused with the feature it lacks. --out copies the rules that \
translate into <dir>/rules, ready for content pack.\n\n\
content keygen makes an ed25519 signing key pair. content pack builds a \
signed pack (<name>-<version>.socpack and .sig) from a folder with rules/, \
and optionally mappings.yml, parsers/ and replays/. content update checks a \
pack's signature against [content] trusted_keys, shows which files it \
adds, changes or removes, and with --apply installs it in the data folder; \
its rules load at the next start, new ones in test mode. content list \
shows the installed packs.\n\n\
lists prints the named lists ([[lists]] and those made in Settings) with \
their columns and size, and lists that could not be read. lists check \
reads a list file (CSV with a header, JSON, or one value per line) the way \
the server would and prints its columns and first rows.\n\n\
mcp tools connects to an MCP server from [[mcp.servers]] and prints its \
tools, their arguments and whether rust-soc would call them. mcp call \
calls one of the server's listed `tools` and prints the result, to see \
its shape before writing a source.\n\n\
alerts volume counts each rule's alerts per day over the last --days (1 to \
90, default 14) in a time zone (--tz, an IANA name such as Asia/Taipei; \
default UTC), with how analysts closed them and which enabled rules raised \
none, as a table or as JSON. It reads the data directory and can run while \
the server runs.\n\n\
rules export prints the custom rules (not Sigma or other managed rules) \
as NDJSON, one per line; rules import checks such a file and prints what \
each rule would do (create, update, unchanged, or why it is refused), and \
with --apply makes the changes if none is refused. Both use a running \
server's API (--url, default the [api] listen address) with a personal API \
key from SOC_API_KEY.\n\n\
harness caldera scores a Caldera operation: it ties each step of the \
operation's event logs (downloaded from Caldera) to the alerts in this \
server's alert history, and prints which steps and ATT&CK techniques were \
detected and how long the alerts took, as Markdown.\n\n\
Run create-admin and secret while the server is stopped.";

/// One-shot commands that edit stored state and exit.
enum Command {
    CreateAdmin(String),
    SecretSet(String),
    SecretList,
    SecretDelete(String),
    ParserTest(String, Option<String>),
    SigmaTest(Vec<String>),
    SigmaImport(soc_server::content_cli::ImportArgs),
    Content(soc_server::content_cli::ContentCmd),
    Lists(Option<String>),
    McpTools(String),
    McpCall(String, String, Option<String>),
    AlertsVolume(soc_server::volume::Args),
    RulesExport(soc_server::rules_cli::Args),
    RulesImport(soc_server::rules_cli::Args),
    HarnessCaldera(soc_server::harness::Args),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut args = std::env::args().skip(1);
    let mut path = None;
    let mut command: Option<Command> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = Some(args.next().context("--config needs a path")?),
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "create-admin" => {
                command = Some(Command::CreateAdmin(
                    args.next().context("create-admin needs a username")?,
                ))
            }
            "secret" => {
                command = Some(match args.next().as_deref() {
                    Some("set") => {
                        Command::SecretSet(args.next().context("secret set needs a name")?)
                    }
                    Some("list") => Command::SecretList,
                    Some("delete") => {
                        Command::SecretDelete(args.next().context("secret delete needs a name")?)
                    }
                    _ => anyhow::bail!("secret needs set <name>, list or delete <name>\n\n{USAGE}"),
                })
            }
            "parser" => {
                anyhow::ensure!(
                    args.next().as_deref() == Some("test"),
                    "usage: parser test <name> [file]"
                );
                let name = args.next().context("parser test needs a parser name")?;
                // An optional file, unless the next word is a flag.
                let mut rest: Vec<String> = args.by_ref().collect();
                let file = (!rest.is_empty() && !rest[0].starts_with('-')).then(|| rest.remove(0));
                let mut it = rest.into_iter();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        "--config" | "-c" => {
                            path = Some(it.next().context("--config needs a path")?)
                        }
                        other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                    }
                }
                command = Some(Command::ParserTest(name, file));
                break;
            }
            "sigma" => {
                let sub = args.next();
                if sub.as_deref() == Some("import") {
                    let mut a = soc_server::content_cli::ImportArgs {
                        dir: args.next().context("sigma import needs a folder")?.into(),
                        ..Default::default()
                    };
                    while let Some(x) = args.next() {
                        let mut value =
                            || args.next().with_context(|| format!("{x} needs a value"));
                        match x.as_str() {
                            "--config" | "-c" => path = Some(value()?),
                            "--filter" => a
                                .filters
                                .push(soc_server::content_cli::parse_filter(&value()?)?),
                            "--out" => a.out = Some(value()?.into()),
                            "--json" => a.json = true,
                            other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                        }
                    }
                    command = Some(Command::SigmaImport(a));
                    break;
                }
                anyhow::ensure!(
                    sub.as_deref() == Some("test"),
                    "usage: sigma test <file>... | sigma import <dir> [options]"
                );
                let mut files = Vec::new();
                while let Some(a) = args.next() {
                    match a.as_str() {
                        "--config" | "-c" => {
                            path = Some(args.next().context("--config needs a path")?)
                        }
                        _ => files.push(a),
                    }
                }
                anyhow::ensure!(!files.is_empty(), "sigma test needs at least one rule file");
                command = Some(Command::SigmaTest(files));
            }
            "lists" => {
                let mut file = None;
                while let Some(a) = args.next() {
                    match a.as_str() {
                        "--config" | "-c" => {
                            path = Some(args.next().context("--config needs a path")?)
                        }
                        "check" => file = Some(args.next().context("lists check needs a file")?),
                        other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                    }
                }
                command = Some(Command::Lists(file));
                break;
            }
            "mcp" => {
                let usage =
                    "usage: mcp tools <server> | mcp call <server> <tool> [<arguments as JSON>]";
                command = Some(match args.next().as_deref() {
                    Some("tools") => Command::McpTools(args.next().context(usage)?),
                    Some("call") => {
                        let server = args.next().context(usage)?;
                        let tool = args.next().context(usage)?;
                        let mut rest: Vec<String> = args.by_ref().collect();
                        let json =
                            (!rest.is_empty() && !rest[0].starts_with('-')).then(|| rest.remove(0));
                        let mut it = rest.into_iter();
                        while let Some(a) = it.next() {
                            match a.as_str() {
                                "--config" | "-c" => {
                                    path = Some(it.next().context("--config needs a path")?)
                                }
                                other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                            }
                        }
                        Command::McpCall(server, tool, json)
                    }
                    _ => anyhow::bail!("{usage}"),
                });
            }
            "alerts" => {
                anyhow::ensure!(
                    args.next().as_deref() == Some("volume"),
                    "usage: alerts volume [--days <n>] [--tz <name>] [--json]"
                );
                let mut v = soc_server::volume::Args::default();
                while let Some(a) = args.next() {
                    let mut value = || args.next().with_context(|| format!("{a} needs a value"));
                    match a.as_str() {
                        "--config" | "-c" => path = Some(value()?),
                        "--days" => v.days = value()?.parse().context("--days is a number")?,
                        "--tz" => v.tz = value()?,
                        "--json" => v.json = true,
                        other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                    }
                }
                command = Some(Command::AlertsVolume(v));
            }
            "rules" => {
                let usage = "usage: rules export [--url <server>] | rules import <file|-> [--apply] [--url <server>]";
                let export = match args.next().as_deref() {
                    Some("export") => true,
                    Some("import") => false,
                    _ => anyhow::bail!("{usage}"),
                };
                let mut r = soc_server::rules_cli::Args::default();
                while let Some(a) = args.next() {
                    let mut value = || args.next().with_context(|| format!("{a} needs a value"));
                    match a.as_str() {
                        "--config" | "-c" => path = Some(value()?),
                        "--url" => r.url = Some(value()?),
                        "--apply" if !export => r.apply = true,
                        f if !export && r.file.is_none() && (f == "-" || !f.starts_with('-')) => {
                            r.file = Some(f.to_string())
                        }
                        other => anyhow::bail!("unknown argument {other}\n\n{usage}"),
                    }
                }
                command = Some(if export {
                    Command::RulesExport(r)
                } else {
                    Command::RulesImport(r)
                });
            }
            "content" => {
                use soc_server::content_cli::ContentCmd;
                let usage = "usage: content keygen | pack <dir> --name <n> --version <v> --key <file> | update <file|url> [--apply] [--allow-downgrade] | list";
                let sub = args.next().context(usage)?;
                let mut positional = None;
                let mut opts: std::collections::BTreeMap<String, String> = Default::default();
                let mut apply = false;
                let mut allow_downgrade = false;
                while let Some(x) = args.next() {
                    match x.as_str() {
                        "--config" | "-c" => {
                            path = Some(args.next().context("--config needs a path")?)
                        }
                        "--apply" => apply = true,
                        "--allow-downgrade" => allow_downgrade = true,
                        "--name" | "--version" | "--key" | "--out" | "--description" => {
                            let v = args.next().with_context(|| format!("{x} needs a value"))?;
                            opts.insert(x.trim_start_matches('-').to_string(), v);
                        }
                        p if positional.is_none() && !p.starts_with("--") => {
                            positional = Some(p.to_string())
                        }
                        other => anyhow::bail!("unknown argument {other}\n\n{usage}"),
                    }
                }
                let need = |k: &str| {
                    opts.get(k)
                        .cloned()
                        .with_context(|| format!("content pack needs --{k}"))
                };
                command = Some(Command::Content(match sub.as_str() {
                    "keygen" => ContentCmd::Keygen {
                        out: opts.get("out").map(Into::into),
                    },
                    "pack" => ContentCmd::Pack {
                        dir: positional.context("content pack needs a folder")?.into(),
                        name: need("name")?,
                        version: need("version")?,
                        key: need("key")?.into(),
                        description: opts.get("description").cloned().unwrap_or_default(),
                        out: opts
                            .get("out")
                            .cloned()
                            .unwrap_or_else(|| ".".into())
                            .into(),
                    },
                    "update" => ContentCmd::Update {
                        source: positional.context("content update needs a pack file or URL")?,
                        apply,
                        allow_downgrade,
                    },
                    "list" => ContentCmd::List,
                    _ => anyhow::bail!("{usage}"),
                }));
            }
            "harness" => {
                anyhow::ensure!(
                    args.next().as_deref() == Some("caldera"),
                    "usage: harness caldera <event-logs.json> [options]"
                );
                let mut h = soc_server::harness::Args {
                    event_logs: args
                        .next()
                        .context("harness caldera needs the operation's event logs")?
                        .into(),
                    ..Default::default()
                };
                while let Some(a) = args.next() {
                    let mut value = || args.next().with_context(|| format!("{a} needs a value"));
                    match a.as_str() {
                        "--config" | "-c" => path = Some(value()?),
                        "--alerts" => h.alerts = Some(value()?.into()),
                        "--json" => h.json = Some(value()?.into()),
                        "--skew" => {
                            h.skew_secs = Some(value()?.parse().context("--skew is seconds")?)
                        }
                        "--tail" => {
                            h.tail_mins = Some(value()?.parse().context("--tail is minutes")?)
                        }
                        "--min-severity" => {
                            h.min_severity = Some(soc_server::harness::parse_severity(&value()?)?)
                        }
                        other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
                    }
                }
                command = Some(Command::HarnessCaldera(h));
            }
            other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
        }
    }
    let path = path.or_else(|| {
        std::path::Path::new("soc.toml")
            .exists()
            .then(|| "soc.toml".to_string())
    });
    let cfg = match &path {
        Some(p) => {
            Config::from_toml(&std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?)
                .with_context(|| format!("parsing {p}"))?
        }
        None => Config::from_toml("")?,
    };

    match command {
        Some(Command::CreateAdmin(name)) => return create_admin_user(&cfg, &name),
        Some(Command::SecretSet(name)) => {
            let value = read_value("SOC_SECRET_VALUE", &format!("Value for {name}"))?;
            soc_server::open_secrets(&cfg)?.set(&name, &value)?;
            println!("Stored {name} (encrypted). Restart the server to use it.");
            return Ok(());
        }
        Some(Command::SecretList) => {
            for s in soc_server::open_secrets(&cfg)?.list() {
                println!(
                    "{}\tupdated {}",
                    s.name,
                    s.updated.format("%Y-%m-%d %H:%M UTC")
                );
            }
            return Ok(());
        }
        Some(Command::SecretDelete(name)) => {
            if soc_server::open_secrets(&cfg)?.delete(&name)? {
                println!("Deleted {name}.");
                return Ok(());
            }
            anyhow::bail!("no stored secret named {name}");
        }
        Some(Command::ParserTest(name, file)) => return parser_test(&cfg, &name, file.as_deref()),
        Some(Command::SigmaTest(files)) => return sigma_test(&cfg, &files),
        Some(Command::SigmaImport(a)) => {
            print!("{}", soc_server::content_cli::sigma_import(&cfg, &a).await?);
            return Ok(());
        }
        Some(Command::Content(c)) => {
            print!("{}", soc_server::content_cli::content(&cfg, c).await?);
            return Ok(());
        }
        Some(Command::Lists(file)) => return lists(&cfg, file.as_deref()),
        Some(Command::McpTools(name)) => return mcp_tools(&cfg, &name).await,
        Some(Command::McpCall(server, tool, json)) => {
            return mcp_call(&cfg, &server, &tool, json.as_deref()).await;
        }
        Some(Command::AlertsVolume(v)) => {
            print!("{}", soc_server::volume::report(&cfg, &v)?);
            return Ok(());
        }
        Some(Command::RulesExport(r)) => {
            print!("{}", soc_server::rules_cli::export(&cfg, &r).await?);
            return Ok(());
        }
        Some(Command::RulesImport(r)) => {
            print!("{}", soc_server::rules_cli::import(&cfg, &r).await?);
            return Ok(());
        }
        Some(Command::HarnessCaldera(h)) => {
            print!("{}", soc_server::harness::caldera(&cfg, &h)?);
            return Ok(());
        }
        None => {}
    }

    let server = start(cfg).await?;
    let stop = server.shutdown.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutting down");
        stop.cancel();
    });
    server.wait().await;
    Ok(())
}

/// Calls one listed tool of an MCP server and prints what it returned.
async fn mcp_call(cfg: &Config, name: &str, tool: &str, json: Option<&str>) -> anyhow::Result<()> {
    let args = match json {
        Some(j) => match serde_json::from_str(j).context("the arguments are not JSON")? {
            serde_json::Value::Object(m) => m,
            _ => anyhow::bail!("the arguments must be a JSON object"),
        },
        None => Default::default(),
    };
    let secrets = std::sync::Arc::new(soc_server::open_secrets(cfg)?);
    let servers = soc_mcp::Servers::new(&cfg.mcp, secrets)?;
    let server = servers
        .get(name)
        .with_context(|| format!("no [[mcp.servers]] entry named {name}"))?;
    let r = server.call(tool, args).await?;
    let out = match r.json() {
        // JSON escapes control characters itself.
        Some(v) => serde_json::to_string_pretty(&v).unwrap_or_default(),
        None => printable(&r.text),
    };
    if r.is_error {
        eprintln!("{out}");
        anyhow::bail!("the tool reported an error");
    }
    println!("{out}");
    Ok(())
}

/// Prints an MCP server's tools, so the arguments of a source or of
/// `allow_args` can be written, and says which ones rust-soc would call.
async fn mcp_tools(cfg: &Config, name: &str) -> anyhow::Result<()> {
    let secrets = std::sync::Arc::new(soc_server::open_secrets(cfg)?);
    let servers = soc_mcp::Servers::new(&cfg.mcp, secrets)?;
    let server = servers
        .get(name)
        .with_context(|| format!("no [[mcp.servers]] entry named {name}"))?;
    let listed = &server.config().tools;
    for t in server.list_all().await? {
        let status = if !listed.contains(&t.name) {
            "not in `tools`".to_string()
        } else if let Some(why) = t.refusal(server.config().trust_unannotated) {
            format!("refused: {why}")
        } else if server.config().agent_tools.contains(&t.name) {
            "callable by sources and AI investigators".to_string()
        } else {
            "callable by sources".to_string()
        };
        println!("# {} ({status})", printable(&t.name));
        if !t.description.is_empty() {
            println!("{}", printable(t.description.trim()));
        }
        println!(
            "{}\n",
            serde_json::to_string_pretty(&t.input_schema).unwrap_or_default()
        );
    }
    Ok(())
}

/// Adds an admin account. The password never appears on the command line.
fn create_admin_user(cfg: &Config, name: &str) -> anyhow::Result<()> {
    let password = read_value("SOC_ADMIN_PASSWORD", &format!("Password for {name}"))?;
    let secrets = soc_server::open_secrets(cfg)?;
    let auth = soc_server::open_accounts(cfg, &secrets)?;
    let user = auth.create_user(name, None, soc_auth::Role::Admin, &password)?;
    println!(
        "Created admin {}. Start the server, sign in, and set up multi-factor sign-in.",
        user.username
    );
    Ok(())
}

/// Prints the lists, or checks one list file.
fn lists(cfg: &Config, file: Option<&str>) -> anyhow::Result<()> {
    if let Some(f) = file {
        let (columns, mut rows) = soc_lists::read_file(std::path::Path::new(f))?;
        soc_lists::check_table(&columns, &mut rows)?;
        println!("{} rows; columns: {}", rows.len(), columns.join(", "));
        for r in rows.iter().take(5) {
            println!("  {}", printable(&r.join(" | ")));
        }
        return Ok(());
    }
    let store =
        soc_lists::ListStore::open(Some(&cfg.data_dir.join("lists.json")), cfg.lists.clone())?;
    for l in store.summaries() {
        let from = match &l.origin {
            soc_lists::Origin::Api => {
                format!("Settings ({})", l.updated_by.as_deref().unwrap_or("-"))
            }
            soc_lists::Origin::Config { file: Some(f) } => f.display().to_string(),
            soc_lists::Origin::Config { file: None } => "config".into(),
        };
        println!(
            "{}\t{} rows\t{}\t{}",
            l.name,
            l.rows,
            l.columns.join(","),
            printable(&from)
        );
    }
    let problems = store.problems();
    for (n, e) in &problems {
        eprintln!("{n}: {}", printable(e));
    }
    anyhow::ensure!(
        problems.is_empty(),
        "{} list(s) could not be read",
        problems.len()
    );
    Ok(())
}

/// Prints the events a parser makes from each input line, or why it failed.
/// Translates rule files and prints their SQL. Fails if any file cannot be used.
fn sigma_test(cfg: &Config, files: &[String]) -> anyhow::Result<()> {
    let lists =
        soc_lists::ListStore::open(Some(&cfg.data_dir.join("lists.json")), cfg.lists.clone())?;
    let mappings = soc_server::detections::mappings(&cfg.detections)?.with_lists(lists.values());
    let mut texts = Vec::new();
    for f in files {
        texts.push((
            f.clone(),
            std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?,
        ));
    }
    // Bundled rules too, so a correlation can name them as base rules.
    let given: std::collections::HashSet<String> = files.iter().cloned().collect();
    let bundled = soc_sigma::BUNDLED_RULES
        .iter()
        .map(|(n, t)| (format!("bundled/{n}"), t.to_string()));
    let mut loaded = soc_sigma::load_all(bundled.chain(texts), &mappings);
    let mut problems = Vec::new();
    let reasons = soc_server::detections::apply_exceptions(
        &mut loaded,
        &cfg.detections,
        &mappings,
        &mut problems,
    );
    for (what, problem) in &problems {
        eprintln!("# {what}: {problem}");
    }
    let exception_problems = problems.len();
    for l in loaded.rules.iter().filter(|l| given.contains(&l.origin)) {
        let mut m = soc_server::detections::managed_rule(l, &cfg.detections);
        if let Some(r) = reasons.get(&l.origin) {
            soc_server::detections::note_exceptions(&mut m, r);
        }
        println!(
            "# {} ({})\n# id {}  severity {:?}  sources {}",
            l.origin,
            m.name,
            m.id,
            m.severity,
            l.translated.source_types.join(", ")
        );
        println!("{}\n", m.sql);
    }
    for c in loaded
        .correlations
        .iter()
        .filter(|c| given.contains(&c.origin))
    {
        let m = soc_server::detections::managed_correlation(c, &loaded.rules, &cfg.detections);
        println!(
            "# {} ({})\n# id {}  severity {:?}  correlation {}",
            c.origin,
            m.name,
            m.id,
            m.severity,
            serde_json::to_string(&c.translated.plan)?
        );
        println!("{}\n", m.sql);
    }
    let bad: Vec<_> = loaded
        .failed
        .iter()
        .filter(|(o, _)| given.contains(o))
        .collect();
    for (origin, e) in &bad {
        eprintln!("{origin}: {e}");
    }
    anyhow::ensure!(
        bad.is_empty(),
        "{} of {} rule files cannot be used",
        bad.len(),
        files.len()
    );
    // A CI gate: an exception that is expired, breaks the policy, names an
    // unknown rule or cannot be translated fails the run.
    anyhow::ensure!(
        exception_problems == 0,
        "{exception_problems} exception problem(s); see the lines starting with `# exception`"
    );
    Ok(())
}

fn parser_test(cfg: &Config, name: &str, file: Option<&str>) -> anyhow::Result<()> {
    use std::io::BufRead;
    let registry = soc_server::build_registry(cfg)?;
    let parser = registry.parsers().get(name).with_context(|| {
        format!(
            "no parser named {name} (known: {})",
            registry.parsers().names().join(", ")
        )
    })?;
    let input: Box<dyn BufRead> = match file {
        Some(f) => Box::new(std::io::BufReader::new(
            std::fs::File::open(f).with_context(|| format!("opening {f}"))?,
        )),
        None => Box::new(std::io::stdin().lock()),
    };
    let (mut ok, mut failed) = (0, 0);
    for (i, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match parser.parse("test", &line) {
            Ok(events) if events.is_empty() => println!("line {}: dropped", i + 1),
            Ok(events) => {
                for e in events {
                    println!("{}", serde_json::to_string(&e)?);
                    ok += 1;
                }
            }
            Err(e) => {
                eprintln!("line {}: {}", i + 1, e.0);
                failed += 1;
            }
        }
    }
    eprintln!("{ok} events, {failed} lines failed");
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// A sensitive value from an environment variable, or one line of standard
/// input. Never from the command line, where it would land in shell history.
fn read_value(env: &str, prompt: &str) -> anyhow::Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    if let Some(v) = std::env::var(env).ok().filter(|v| !v.is_empty()) {
        return Ok(v);
    }
    if std::io::stdin().is_terminal() {
        eprint!("{prompt} (shown as you type; or set {env}): ");
        std::io::stderr().flush().ok();
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Ctrl-C, or SIGTERM from Docker and systemd.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
