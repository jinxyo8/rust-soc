use anyhow::Context;
use soc_agent::{Agent, Config};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:\n  soc-agent [--config <path>]\n  soc-agent check [--config <path>]\n\n\
Follows the log files in the config and sends new lines to the rust-soc \
server's HTTP sources. Without --config, ./soc-agent.toml is used.\n\n\
check sends an empty batch to each source, to test the address, source \
names and tokens, and exits.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let mut args = std::env::args().skip(1);
    let mut path = "soc-agent.toml".to_string();
    let mut check = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = args.next().context("--config needs a path")?,
            "check" => check = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
        }
    }
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    let cfg = Config::from_toml(&text).with_context(|| format!("parsing {path}"))?;
    let agent = Agent::new(cfg)?;

    if check {
        let mut ok = true;
        for (source, result) in agent.check().await {
            match result {
                Ok(()) => println!("{source}: ok"),
                Err(e) => {
                    ok = false;
                    println!("{source}: {e}");
                }
            }
        }
        anyhow::ensure!(ok, "some sources cannot take data");
        return Ok(());
    }

    let stop = CancellationToken::new();
    let s = stop.clone();
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("signal handler");
            tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        let _ = ctrl_c.await;
        tracing::info!("stopping");
        s.cancel();
    });
    tracing::info!(config = %path, "soc-agent started");
    agent.run(stop).await;
    Ok(())
}
