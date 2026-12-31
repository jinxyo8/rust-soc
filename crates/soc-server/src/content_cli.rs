//! `soc-server content ...` (signed content packs) and `soc-server sigma
//! import` (SigmaHQ rules checked against the bundled samples), ADR 0046.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use soc_content::{ChangeKind, Pack};
use soc_query::{QueryEngine, QueryLimits};
use soc_store::Store as _;
use soc_store::local::LocalStore;

use crate::config::Config;

/// `content` subcommands.
pub enum ContentCmd {
    /// Prints a new key pair; the secret goes to `out` when given.
    Keygen { out: Option<PathBuf> },
    /// Builds and signs a pack from a folder.
    Pack {
        dir: PathBuf,
        name: String,
        version: String,
        description: String,
        key: PathBuf,
        out: PathBuf,
    },
    /// Shows what a pack (file or https URL) would change; installs it
    /// with `apply`. An older version than the installed one is refused
    /// unless `allow_downgrade`.
    Update {
        source: String,
        apply: bool,
        allow_downgrade: bool,
    },
    /// The installed packs.
    List,
}

pub async fn content(cfg: &Config, cmd: ContentCmd) -> anyhow::Result<String> {
    let packs = soc_content::packs_dir(&cfg.data_dir);
    match cmd {
        ContentCmd::Keygen { out } => {
            let (secret, public) = soc_content::keygen()?;
            let mut s = format!("public key (put it in [content] trusted_keys): {public}\n");
            match out {
                Some(p) => {
                    write_private(&p, &format!("{secret}\n"))?;
                    s.push_str(&format!(
                        "secret key written to {} (keep it out of the repository)\n",
                        p.display()
                    ));
                }
                None => s.push_str(&format!("secret key (store it safely): {secret}\n")),
            }
            Ok(s)
        }
        ContentCmd::Pack {
            dir,
            name,
            version,
            description,
            key,
            out,
        } => {
            let secret = std::fs::read_to_string(&key)
                .with_context(|| format!("reading {}", key.display()))?;
            let pack = Pack::from_dir(&dir, &name, &version, &description)?;
            for (path, text) in pack.checks() {
                soc_checks::file::check_text(text).map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
            }
            let bytes = pack.encode()?;
            let sig = soc_content::sign(&bytes, &secret)?;
            std::fs::create_dir_all(&out)?;
            let file = out.join(pack.file_name());
            std::fs::write(&file, &bytes)?;
            std::fs::write(sig_path(&file), &sig)?;
            Ok(format!(
                "wrote {} ({} files, {} rules, {} checks, sha256 {}) and its .sig\nsigned by {}\n",
                file.display(),
                pack.files.len(),
                pack.rules().count(),
                pack.checks().count(),
                soc_content::sha256_hex(&bytes),
                soc_content::public_key(&secret)?
            ))
        }
        ContentCmd::Update {
            source,
            apply,
            allow_downgrade,
        } => {
            anyhow::ensure!(
                !cfg.content.trusted_keys.is_empty(),
                "no [content] trusted_keys: add the public key of whoever signs the packs"
            );
            let (bytes, sig) = fetch(&source).await?;
            let key = soc_content::verify(&bytes, &sig, &cfg.content.trusted_keys)?;
            let pack = Pack::decode(&bytes)?;
            let installed = soc_content::read_installed(&packs, &pack.name)?;
            let (old_version, old_files) = match &installed {
                Some((m, f)) => (Some(m.version.clone()), f.clone()),
                None => (None, BTreeMap::new()),
            };
            if let Some(v) = &old_version
                && soc_content::version_cmp(&pack.version, v).is_lt()
                && !allow_downgrade
            {
                anyhow::bail!(
                    "pack {} {} is older than the installed {v}; run again with --allow-downgrade to go back",
                    pack.name,
                    pack.version
                );
            }
            let changes = soc_content::diff(&old_files, &pack);
            let mut s = format!(
                "pack {} {} (signed by {key}){}\n",
                pack.name,
                pack.version,
                match &old_version {
                    Some(v) => format!(", installed {v}"),
                    None => ", not installed".into(),
                }
            );
            if changes.is_empty() {
                s.push_str("no changes\n");
                return Ok(s);
            }
            for c in &changes {
                let sign = match c.kind {
                    ChangeKind::Added => '+',
                    ChangeKind::Changed => '~',
                    ChangeKind::Removed => '-',
                };
                s.push_str(&format!(
                    "  {sign} {}{}\n",
                    c.path,
                    c.title
                        .as_ref()
                        .map(|t| format!("  ({t})"))
                        .unwrap_or_default()
                ));
            }
            let new_in = |folder: &str| {
                let new = |c: &&soc_content::Change| {
                    c.kind == ChangeKind::Added && c.path.starts_with(folder)
                };
                changes.iter().filter(new).count()
            };
            let (new_rules, new_checks) = (new_in("rules/"), new_in("checks/"));
            if apply {
                soc_content::install(&packs, &pack, &bytes, &key)?;
                s.push_str(&format!(
                    "installed in {}. Restart the server to load it: its {new_rules} new rule(s) and {new_checks} new check(s) start in test mode.\n",
                    packs.join(&pack.name).display()
                ));
            } else {
                s.push_str("run again with --apply to install\n");
            }
            Ok(s)
        }
        ContentCmd::List => {
            let list = soc_content::list_installed(&packs)?;
            if list.is_empty() {
                return Ok("no content packs installed\n".into());
            }
            Ok(list
                .iter()
                .map(|m| {
                    format!(
                        "{}\t{}\t{} files\tinstalled {}\tkey {}\n",
                        m.name,
                        m.version,
                        m.files.len(),
                        m.installed.format("%Y-%m-%d %H:%M UTC"),
                        m.key
                    )
                })
                .collect())
        }
    }
}

fn sig_path(pack: &Path) -> PathBuf {
    let mut s = pack.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

fn write_private(path: &Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// A pack and its signature from a file (with `<file>.sig` beside it) or
/// an https URL (and `<url>.sig`), such as a GitHub release asset.
async fn fetch(source: &str) -> anyhow::Result<(Vec<u8>, String)> {
    if source.starts_with("https://") {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()?;
        let get = |u: String| {
            let http = http.clone();
            async move {
                let r = http.get(&u).send().await?.error_for_status()?;
                if r.content_length()
                    .is_some_and(|n| n > soc_content::MAX_PACK_BYTES)
                {
                    anyhow::bail!("{u}: the pack is too large");
                }
                let b = r.bytes().await?;
                anyhow::ensure!(
                    b.len() as u64 <= soc_content::MAX_PACK_BYTES,
                    "{u}: the pack is too large"
                );
                Ok::<_, anyhow::Error>(b.to_vec())
            }
        };
        let bytes = get(source.to_string()).await?;
        let sig = String::from_utf8(get(format!("{source}.sig")).await?)
            .context("the signature is not text")?;
        return Ok((bytes, sig));
    }
    anyhow::ensure!(
        !source.contains("://"),
        "packs come from a file or an https:// URL"
    );
    let p = Path::new(source);
    let bytes = std::fs::read(p).with_context(|| format!("reading {source}"))?;
    let sig =
        std::fs::read_to_string(sig_path(p)).with_context(|| format!("reading {source}.sig"))?;
    Ok((bytes, sig))
}

// ---- sigma import ----

/// `sigma import` options.
#[derive(Default)]
pub struct ImportArgs {
    pub dir: PathBuf,
    /// `product=linux`, `service=sshd`, `category=process_creation`,
    /// `status=stable`, `level=high`: all must match.
    pub filters: Vec<(String, String)>,
    /// Copy the rules that translate here (as `rules/...`, ready for
    /// `content pack`).
    pub out: Option<PathBuf>,
    pub json: bool,
}

pub fn parse_filter(s: &str) -> anyhow::Result<(String, String)> {
    let (k, v) = s
        .split_once('=')
        .context("--filter is key=value, such as product=linux")?;
    let k = k.trim().to_ascii_lowercase();
    anyhow::ensure!(
        ["product", "service", "category", "status", "level"].contains(&k.as_str()),
        "--filter key must be product, service, category, status or level"
    );
    Ok((k, v.trim().to_string()))
}

#[derive(serde::Serialize)]
struct Imported {
    file: String,
    title: String,
    /// Events of the bundled samples the rule matches (groups for a
    /// correlation).
    sample_hits: usize,
}

#[derive(serde::Serialize)]
struct Refused {
    file: String,
    reason: String,
}

#[derive(serde::Serialize, Default)]
struct ImportReport {
    read: usize,
    filtered_out: usize,
    imported: Vec<Imported>,
    refused: Vec<Refused>,
    /// Refusals counted by their reason's first words, most common first.
    reasons: Vec<(String, usize)>,
}

/// Every `.yml`/`.yaml` under a folder, by path relative to it.
fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) -> anyhow::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let ft = e.file_type()?;
        if ft.is_dir() {
            walk(root, &path, out)?;
        } else if ft.is_file() && (name.ends_with(".yml") || name.ends_with(".yaml")) {
            let rel = path.strip_prefix(root).expect("under root");
            let rel = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            match std::fs::read_to_string(&path) {
                Ok(t) => out.push((rel, t)),
                Err(_) => out.push((rel, String::new())),
            }
        }
    }
    Ok(())
}

fn keep(text: &str, filters: &[(String, String)]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let Ok(v) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) else {
        return true; // reported as refused when parsed
    };
    let ls = v.get("logsource");
    filters.iter().all(|(k, want)| {
        let got = match k.as_str() {
            "status" | "level" => v.get(k),
            _ => ls.and_then(|l| l.get(k)),
        };
        got.and_then(|g| g.as_str())
            .is_some_and(|g| g.eq_ignore_ascii_case(want))
    })
}

/// The reason's kind, for counting: up to the first `:` or 60 characters.
fn reason_kind(reason: &str) -> String {
    let head = reason.split([':', '\n']).next().unwrap_or(reason).trim();
    head.chars().take(60).collect()
}

/// The bundled sample events (`content/sigma/samples`), moved so that
/// 2026-11-26 is yesterday.
pub fn sample_events() -> anyhow::Result<Vec<soc_schema::Event>> {
    const SAMPLES: &[(&str, &str, bool)] = &[
        (
            "cloudtrail",
            include_str!("../../../content/sigma/samples/cloudtrail.json"),
            true,
        ),
        (
            "gcp_audit",
            include_str!("../../../content/sigma/samples/gcp_audit.jsonl"),
            false,
        ),
        (
            "m365",
            include_str!("../../../content/sigma/samples/m365_audit.jsonl"),
            false,
        ),
        (
            "nginx_access",
            include_str!("../../../content/sigma/samples/nginx.log"),
            false,
        ),
        (
            "syslog",
            include_str!("../../../content/sigma/samples/linux_auth.log"),
            false,
        ),
        (
            "auditd",
            include_str!("../../../content/sigma/samples/linux_audit.log"),
            false,
        ),
        (
            "aws_vpcflow",
            include_str!("../../../content/sigma/samples/aws_vpcflow.log"),
            false,
        ),
        (
            "zeek",
            include_str!("../../../content/sigma/samples/zeek.jsonl"),
            false,
        ),
        (
            "suricata_eve",
            include_str!("../../../content/sigma/samples/suricata_eve.jsonl"),
            false,
        ),
        (
            "netfilter",
            include_str!("../../../content/sigma/samples/netfilter.log"),
            false,
        ),
        (
            "pgaudit",
            include_str!("../../../content/sigma/samples/pgaudit.log"),
            false,
        ),
        (
            "mysql_audit",
            include_str!("../../../content/sigma/samples/mysql_audit.jsonl"),
            false,
        ),
        (
            "wazuh_alerts",
            include_str!("../../../content/sigma/samples/wazuh_alerts.jsonl"),
            false,
        ),
        (
            "ecs",
            include_str!("../../../content/sigma/samples/ecs.jsonl"),
            false,
        ),
        (
            "ecs",
            include_str!("../../../content/sigma/samples/windows_ecs.jsonl"),
            false,
        ),
    ];
    let parsers = soc_ingest::parsers::ParserRegistry::with_builtins();
    let mut events = Vec::new();
    for (parser, text, whole) in SAMPLES {
        let p = parsers.get(parser).context("bundled parser")?;
        if *whole {
            events.extend(
                p.parse("samples", text)
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            );
        } else {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                events.extend(p.parse("samples", line).unwrap_or_default());
            }
        }
    }
    let from = chrono::NaiveDate::from_ymd_opt(2026, 11, 26).expect("date");
    let delta = (chrono::Utc::now() - chrono::Duration::days(1)).date_naive() - from;
    for e in &mut events {
        e.time += delta;
    }
    Ok(events)
}

pub async fn sigma_import(cfg: &Config, a: &ImportArgs) -> anyhow::Result<String> {
    let mut files = Vec::new();
    walk(&a.dir, &a.dir, &mut files)?;
    let mut report = ImportReport {
        read: files.len(),
        ..Default::default()
    };
    let (kept, dropped): (Vec<_>, Vec<_>) =
        files.into_iter().partition(|(_, t)| keep(t, &a.filters));
    report.filtered_out = dropped.len();
    let mappings = crate::detections::mappings(&cfg.detections)?;
    let texts: BTreeMap<String, String> = kept.iter().cloned().collect();
    let loaded = soc_sigma::load_all(kept, &mappings);

    // Run what translated over the bundled samples.
    let dir = tempfile::tempdir()?;
    let store = Arc::new(LocalStore::new(dir.path().join("store")));
    store.init().await?;
    store
        .write(soc_schema::to_record_batch(&sample_events()?)?)
        .await?;
    let engine = QueryEngine::new(store, QueryLimits::default());
    for r in &loaded.rules {
        let sql = format!(
            "SELECT uid FROM events WHERE time > now() - INTERVAL '7 days' AND {}",
            r.translated.condition
        );
        match engine.run(&sql).await {
            Ok(out) => report.imported.push(Imported {
                file: r.origin.clone(),
                title: r.rule.title.clone(),
                sample_hits: out.result.rows.len(),
            }),
            Err(e) => report.refused.push(Refused {
                file: r.origin.clone(),
                reason: format!("does not run: {e}"),
            }),
        }
    }
    let lit =
        |t: chrono::DateTime<chrono::Utc>| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"));
    let now = chrono::Utc::now();
    for c in &loaded.correlations {
        let sql = c
            .translated
            .detection_sql()
            .replace("$window_start", &lit(now - chrono::Duration::days(2)))
            .replace("$window_end", &lit(now + chrono::Duration::minutes(1)));
        match engine.run(&sql).await {
            Ok(out) => report.imported.push(Imported {
                file: c.origin.clone(),
                title: c.rule.title.clone(),
                sample_hits: soc_sigma::correlation::evaluate(
                    &c.translated.plan,
                    &out.result.rows,
                    None,
                )
                .len(),
            }),
            Err(e) => report.refused.push(Refused {
                file: c.origin.clone(),
                reason: format!("does not run: {e}"),
            }),
        }
    }
    for (file, e) in &loaded.failed {
        report.refused.push(Refused {
            file: file.clone(),
            reason: e.to_string(),
        });
    }
    report.imported.sort_by(|x, y| x.file.cmp(&y.file));
    report.refused.sort_by(|x, y| x.file.cmp(&y.file));
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for r in &report.refused {
        *kinds.entry(reason_kind(&r.reason)).or_default() += 1;
    }
    let mut kinds: Vec<_> = kinds.into_iter().collect();
    kinds.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    report.reasons = kinds;

    if let Some(out) = &a.out {
        for i in &report.imported {
            let target = out.join("rules").join(&i.file);
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(&target, &texts[&i.file])?;
        }
    }

    if a.json {
        return Ok(serde_json::to_string_pretty(&report)? + "\n");
    }
    let mut s = format!(
        "read {} rule files, {} left out by --filter, {} translate, {} refused\n",
        report.read,
        report.filtered_out,
        report.imported.len(),
        report.refused.len()
    );
    if !report.imported.is_empty() {
        s.push_str("\ntranslated (sample hits, file, title):\n");
        for i in &report.imported {
            s.push_str(&format!(
                "  {:>4}  {}  {}\n",
                i.sample_hits, i.file, i.title
            ));
        }
    }
    if !report.refused.is_empty() {
        s.push_str("\nrefused, by reason:\n");
        for (k, n) in &report.reasons {
            s.push_str(&format!("  {n:>5}  {k}\n"));
        }
        s.push_str("\nrefused (file: reason):\n");
        for r in &report.refused {
            s.push_str(&format!("  {}: {}\n", r.file, r.reason));
        }
    }
    if let Some(out) = &a.out {
        s.push_str(&format!(
            "\ncopied {} rules to {}; `soc-server content pack {} --name <n> --version <v> --key <file>` makes a signed pack of them\n",
            report.imported.len(),
            out.join("rules").display(),
            out.display()
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sigma_import_reports_translated_and_refused_rules() {
        let src = tempfile::tempdir().unwrap();
        let w = |p: &str, t: &str| {
            let f = src.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        };
        // A bundled rule (hits the samples), one with an unsupported
        // modifier, one for a product with no mapping, and a Windows rule
        // the filter leaves out.
        w(
            "linux/shadow.yml",
            include_str!("../../../content/sigma/linux/linux_sudo_shadow_access.yml"),
        );
        w(
            "linux/windash.yml",
            "title: W\nlogsource: {product: linux, category: process_creation}\ndetection:\n  s:\n    CommandLine|windash|contains: ' -x '\n  condition: s\n",
        );
        w(
            "linux/macos.yml",
            "title: M\nlogsource: {product: linux, service: nothing}\ndetection:\n  s:\n    a: b\n  condition: s\n",
        );
        w(
            "windows/x.yml",
            include_str!(
                "../../../content/sigma/windows/proc_creation_win_shadow_copy_deletion.yml"
            ),
        );
        let out = tempfile::tempdir().unwrap();
        let cfg = Config::from_toml("").unwrap();
        let args = ImportArgs {
            dir: src.path().into(),
            filters: vec![parse_filter("product=linux").unwrap()],
            out: Some(out.path().into()),
            json: true,
        };
        let v: serde_json::Value =
            serde_json::from_str(&sigma_import(&cfg, &args).await.unwrap()).unwrap();
        assert_eq!(v["read"], 4);
        assert_eq!(v["filtered_out"], 1);
        assert_eq!(v["imported"].as_array().unwrap().len(), 1, "{v}");
        assert_eq!(v["imported"][0]["file"], "linux/shadow.yml");
        assert_eq!(v["imported"][0]["sample_hits"], 1);
        let refused = v["refused"].to_string();
        assert!(refused.contains("windash"), "{refused}");
        assert!(refused.contains("no mapping"), "{refused}");
        assert!(out.path().join("rules/linux/shadow.yml").exists());
        assert!(!out.path().join("rules/linux/windash.yml").exists());
        assert!(parse_filter("color=red").is_err());

        // Text report.
        let args = ImportArgs {
            dir: src.path().into(),
            ..Default::default()
        };
        let text = sigma_import(&cfg, &args).await.unwrap();
        assert!(
            text.starts_with("read 4 rule files, 0 left out by --filter, 2 translate, 2 refused"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn content_pack_build_update_and_install() {
        let data = tempfile::tempdir().unwrap();
        let cfg_text = |keys: &str| {
            format!(
                "data_dir = {:?}\n[content]\ntrusted_keys = [{keys}]\n",
                data.path().display().to_string()
            )
        };
        let key = data.path().join("signing.key");
        let out = content(
            &Config::from_toml(&cfg_text("")).unwrap(),
            ContentCmd::Keygen {
                out: Some(key.clone()),
            },
        )
        .await
        .unwrap();
        let public = out
            .lines()
            .next()
            .unwrap()
            .rsplit(' ')
            .next()
            .unwrap()
            .to_string();
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("rules")).unwrap();
        // The bundled rule under a new id, so it does not clash with itself.
        let rule = include_str!("../../../content/sigma/linux/linux_sudo_shadow_access.yml")
            .lines()
            .map(|l| {
                if l.starts_with("id:") {
                    "id: 5b1d7c2e-0f7e-4a8e-9a51-2f1f6f0d0a11"
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(src.path().join("rules/a.yml"), rule).unwrap();
        std::fs::create_dir_all(src.path().join("checks")).unwrap();
        let check = |id: &str| {
            let text =
                format!("id: {id}\nversion: 1\ntitle: No owner\nseverity: low\nrequire: owner\n");
            std::fs::write(src.path().join("checks/b.yml"), text).unwrap();
        };
        let built = tempfile::tempdir().unwrap();
        let cfg = Config::from_toml(&cfg_text(&format!("{public:?}"))).unwrap();
        let pack = || ContentCmd::Pack {
            dir: src.path().into(),
            name: "lab".into(),
            version: "1.0.0".into(),
            description: String::new(),
            key: key.clone(),
            out: built.path().into(),
        };
        // A check no server would run is not signed.
        check("HIDS-001");
        let e = content(&cfg, pack()).await.unwrap_err().to_string();
        assert_eq!(e, "checks/b.yml: HIDS-001 is a built-in check");
        check("LAB-001");
        content(&cfg, pack()).await.unwrap();
        let file = built.path().join("lab-1.0.0.socpack");
        let source = file.display().to_string();
        // Untrusted: refused.
        let other = Config::from_toml(&cfg_text("\"AAAA\"")).unwrap();
        assert!(
            content(
                &other,
                ContentCmd::Update {
                    source: source.clone(),
                    apply: true,
                    allow_downgrade: false,
                }
            )
            .await
            .is_err()
        );
        let shown = content(
            &cfg,
            ContentCmd::Update {
                source: source.clone(),
                apply: false,
                allow_downgrade: false,
            },
        )
        .await
        .unwrap();
        assert!(shown.contains("+ rules/a.yml"), "{shown}");
        assert!(shown.contains("not installed"), "{shown}");
        assert!(
            soc_content::list_installed(&soc_content::packs_dir(&cfg.data_dir))
                .unwrap()
                .is_empty()
        );
        let done = content(
            &cfg,
            ContentCmd::Update {
                source,
                apply: true,
                allow_downgrade: false,
            },
        )
        .await
        .unwrap();
        let new = "1 new rule(s) and 1 new check(s) start in test mode";
        assert!(done.contains(new), "{done}");
        // The installed rule loads, in test mode, with a pack origin.
        let (rules, failed) = crate::detections::load(&cfg.detections).unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        let r = rules
            .iter()
            .find(|r| r.origin.contains("pack/lab/rules/a.yml"))
            .expect("pack rule loaded");
        assert_eq!(r.mode, soc_detect::RuleMode::Test);
        let listed = content(&cfg, ContentCmd::List).await.unwrap();
        assert!(listed.starts_with("lab\t1.0.0"), "{listed}");
        // An older, validly signed version is refused unless asked for.
        content(
            &cfg,
            ContentCmd::Pack {
                dir: src.path().into(),
                name: "lab".into(),
                version: "0.9.0".into(),
                description: String::new(),
                key: key.clone(),
                out: built.path().into(),
            },
        )
        .await
        .unwrap();
        let older = built.path().join("lab-0.9.0.socpack").display().to_string();
        let refused = content(
            &cfg,
            ContentCmd::Update {
                source: older.clone(),
                apply: true,
                allow_downgrade: false,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(refused.contains("--allow-downgrade"), "{refused}");
        let back = content(
            &cfg,
            ContentCmd::Update {
                source: older,
                apply: true,
                allow_downgrade: true,
            },
        )
        .await
        .unwrap();
        assert!(back.contains("pack lab 0.9.0"), "{back}");
    }
}
