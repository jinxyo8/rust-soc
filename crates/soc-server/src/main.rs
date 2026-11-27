use anyhow::Context;
use soc_server::{Config, start};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:\n  soc-server [--config <path>]\n  soc-server create-admin <username> [--config <path>]\n  soc-server secret set <name> | list | delete <name> [--config <path>]\n\n\
Starts rust-soc. Without --config, ./soc.toml is used if it exists, \
otherwise built-in defaults (local store, API on 127.0.0.1:8080, no sources).\n\n\
create-admin adds an admin account and exits. The password is read from \
SOC_ADMIN_PASSWORD, or from standard input.\n\n\
secret manages the encrypted secret store. `set` reads the value from \
SOC_SECRET_VALUE, or from standard input; values are never printed.\n\n\
Run create-admin and secret while the server is stopped.";

/// One-shot commands that edit stored state and exit.
enum Command {
    CreateAdmin(String),
    SecretSet(String),
    SecretList,
    SecretDelete(String),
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
