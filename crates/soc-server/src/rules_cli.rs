//! `soc-server rules export|import`: custom rules as code (ADR 0041).
//!
//! Both talk to a running server's API, so the server's own checks apply
//! and they work against a remote server from CI too. The key comes from
//! `SOC_API_KEY` (a personal API key; an analyst's to import) or else
//! `SOC_API_TOKEN`.

use anyhow::Context;
use serde_json::Value;

use crate::Config;

#[derive(Debug, Default)]
pub struct Args {
    /// Base URL of the server; default `http://<[api] listen>`.
    pub url: Option<String>,
    /// `import`: the NDJSON file; `-` for standard input.
    pub file: Option<String>,
    /// `import`: make the changes, not only show them.
    pub apply: bool,
}

fn base(cfg: &Config, a: &Args) -> String {
    let url = a.url.clone().unwrap_or_else(|| {
        let listen = cfg.api.listen.replace("0.0.0.0", "127.0.0.1");
        format!("http://{listen}")
    });
    url.trim_end_matches('/').to_string()
}

fn key() -> anyhow::Result<String> {
    std::env::var("SOC_API_KEY")
        .or_else(|_| std::env::var("SOC_API_TOKEN"))
        .ok()
        .filter(|k| !k.is_empty())
        .context("set SOC_API_KEY to a personal API key (the Keys button in the web UI)")
}

fn client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()?)
}

async fn check(resp: reqwest::Response) -> anyhow::Result<String> {
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        let msg = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or(body);
        anyhow::bail!("the server answered {status}: {msg}");
    }
    Ok(body)
}

/// The custom rules as NDJSON.
pub async fn export(cfg: &Config, a: &Args) -> anyhow::Result<String> {
    let resp = client()?
        .get(format!("{}/api/v1/alerts/rules/export", base(cfg, a)))
        .bearer_auth(key()?)
        .send()
        .await
        .context("reaching the server")?;
    check(resp).await
}

/// Imports the file and describes what happened; an error when any rule
/// was refused.
pub async fn import(cfg: &Config, a: &Args) -> anyhow::Result<String> {
    let file = a
        .file
        .as_deref()
        .context("import needs a file (or - for standard input)")?;
    let body = if file == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?
    };
    let resp = client()?
        .post(format!(
            "{}/api/v1/alerts/rules/import?apply={}",
            base(cfg, a),
            a.apply
        ))
        .bearer_auth(key()?)
        .header("content-type", "application/x-ndjson")
        .body(body)
        .send()
        .await
        .context("reaching the server")?;
    let report: Value = serde_json::from_str(&check(resp).await?)?;
    let mut out = String::new();
    for r in report["rules"].as_array().into_iter().flatten() {
        let line = r["line"].as_u64().unwrap_or(0);
        let action = r["action"].as_str().unwrap_or("");
        let name = crate::printable(r["name"].as_str().unwrap_or(""));
        match r["error"].as_str() {
            Some(e) => out.push_str(&format!(
                "line {line}\t{action}\t{name}: {}\n",
                crate::printable(e)
            )),
            None => out.push_str(&format!("line {line}\t{action}\t{name}\n")),
        }
    }
    let n = |k: &str| report[k].as_u64().unwrap_or(0);
    let applied = report["applied"].as_bool().unwrap_or(false);
    out.push_str(&format!(
        "{} to create, {} to update, {} unchanged, {} errors: {}\n",
        n("create"),
        n("update"),
        n("unchanged"),
        n("errors"),
        if applied {
            "applied"
        } else if n("errors") > 0 {
            "nothing changed"
        } else {
            "dry run, nothing changed (add --apply)"
        }
    ));
    if n("errors") > 0 {
        anyhow::bail!("{out}");
    }
    Ok(out)
}
