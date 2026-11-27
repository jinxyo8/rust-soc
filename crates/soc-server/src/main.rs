use anyhow::Context;
use soc_server::{Config, start};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:\n  soc-server [--config <path>]\n  soc-server create-admin <username> [--config <path>]\n\n\
Starts rust-soc. Without --config, ./soc.toml is used if it exists, \
otherwise built-in defaults (local store, API on 127.0.0.1:8080, no sources).\n\n\
create-admin adds an admin account and exits. Run it while the server is \
stopped. The password is read from SOC_ADMIN_PASSWORD, or from standard input.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut args = std::env::args().skip(1);
    let mut path = None;
    let mut create_admin: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = Some(args.next().context("--config needs a path")?),
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "create-admin" => {
                create_admin = Some(args.next().context("create-admin needs a username")?)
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

    if let Some(name) = create_admin {
        return create_admin_user(&cfg, &name);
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
    use std::io::{BufRead, IsTerminal, Write};
    let password = match std::env::var("SOC_ADMIN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
    {
        Some(p) => p,
        None => {
            if std::io::stdin().is_terminal() {
                eprint!("Password for {name} (shown as you type; or set SOC_ADMIN_PASSWORD): ");
                std::io::stderr().flush().ok();
            }
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            line.trim_end_matches(['\r', '\n']).to_string()
        }
    };
    let auth = soc_server::open_accounts(cfg)?;
    let user = auth.create_user(name, None, soc_auth::Role::Admin, &password)?;
    println!(
        "Created admin {}. Start the server, sign in, and set up multi-factor sign-in.",
        user.username
    );
    Ok(())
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
