use anyhow::Context;
use soc_server::{Config, start};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: soc-server [--config <path>]\n\n\
Starts rust-soc. Without --config, ./soc.toml is used if it exists, \
otherwise built-in defaults (local store, API on 127.0.0.1:8080, no sources).";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut args = std::env::args().skip(1);
    let mut path = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = Some(args.next().context("--config needs a path")?),
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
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
