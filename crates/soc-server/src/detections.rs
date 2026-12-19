//! Sigma detections: rule files become managed alert rules.
//!
//! At startup the server reads the bundled content pack and any folders in
//! `[detections]`, translates each rule (see `soc-sigma`) and hands the result
//! to [`soc_detect::AlertService::sync_managed`], which adds, updates and
//! removes rules so they match the files.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Context;
use soc_detect::ManagedRule;
use soc_sigma::{LoadedRule, Mappings};

use crate::config::DetectionsConfig;

/// Every managed Sigma rule's origin starts with this.
pub const ORIGIN_PREFIX: &str = "sigma:";

/// Columns a detection returns; enough to triage without opening the event.
pub(crate) const COLUMNS: &str = "time, source_type, severity_id, device_hostname, actor_user_name, \
                       src_endpoint_ip, api_operation, http_request_url, message, uid";

/// The alert SQL for a translated Sigma condition. The `time` bound lets the
/// store skip old partitions; the window bounds make each run see new events
/// once.
pub fn detection_sql(condition: &str) -> String {
    format!(
        "SELECT {COLUMNS} FROM events WHERE time > now() - INTERVAL '7 days' \
         AND received_time >= $window_start AND received_time < $window_end AND ({condition})"
    )
}

/// The mappings named in the config, or the bundled ones.
pub fn mappings(cfg: &DetectionsConfig) -> anyhow::Result<Mappings> {
    match &cfg.mappings {
        Some(p) => {
            let text =
                std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
            Mappings::from_yaml(&text).with_context(|| format!("parsing {}", p.display()))
        }
        None => Ok(Mappings::bundled()),
    }
}

/// Rule files to load: the bundled pack, then each configured folder.
pub fn rule_files(cfg: &DetectionsConfig) -> anyhow::Result<Vec<(String, String)>> {
    let mut files = Vec::new();
    if cfg.bundled {
        files.extend(
            soc_sigma::BUNDLED_RULES
                .iter()
                .map(|(name, text)| (format!("{ORIGIN_PREFIX}bundled/{name}"), text.to_string())),
        );
    }
    for dir in &cfg.dirs {
        let found =
            soc_sigma::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
        files.extend(
            found
                .into_iter()
                .map(|(p, t)| (format!("{ORIGIN_PREFIX}{p}"), t)),
        );
    }
    Ok(files)
}

/// (origin, reason) for a rule file that could not be used.
pub type Skipped = (String, String);

/// Loads and translates the configured rules. Returns the rules to sync and
/// an error message per file that could not be used.
pub fn load(cfg: &DetectionsConfig) -> anyhow::Result<(Vec<ManagedRule>, Vec<Skipped>)> {
    load_with(cfg, &BTreeMap::new())
}

/// [`load`] with named lists for the `expand` modifier.
pub fn load_with(
    cfg: &DetectionsConfig,
    lists: &BTreeMap<String, Vec<String>>,
) -> anyhow::Result<(Vec<ManagedRule>, Vec<Skipped>)> {
    let mappings = mappings(cfg)?.with_lists(lists.clone());
    let mut loaded = soc_sigma::load_all(rule_files(cfg)?, &mappings);
    let mut failed: Vec<Skipped> = loaded
        .failed
        .iter()
        .map(|(o, e)| (o.clone(), e.to_string()))
        .collect();
    let reasons = apply_exceptions(&mut loaded, cfg, &mappings, &mut failed);
    let mut seen = HashSet::new();
    let mut rules = Vec::new();
    let all = loaded
        .standalone()
        .into_iter()
        .map(|l| (l.origin.clone(), managed_rule(l, cfg)))
        .chain(
            loaded
                .correlations
                .iter()
                .map(|c| (c.origin.clone(), managed_correlation(c, &loaded.rules, cfg))),
        );
    for (origin, mut m) in all {
        if let Some(r) = reasons.get(&origin) {
            note_exceptions(&mut m, r);
        }
        if !seen.insert(m.id.clone()) {
            failed.push((origin, format!("another rule already has id {}", m.id)));
            continue;
        }
        rules.push(m);
    }
    Ok((rules, failed))
}

/// The lists each rule file names in a `%placeholder%`, by list: a list
/// in use cannot be deleted, as the rules naming it would stop loading.
/// Rule files that do not use `expand` are skipped.
pub fn lists_in_use(cfg: &DetectionsConfig) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Ok(files) = rule_files(cfg) else {
        return out;
    };
    let mut texts: Vec<(String, String)> = files;
    for (i, e) in cfg.exceptions.iter().enumerate() {
        texts.push((format!("exception {}", i + 1), format!("{:?}", e.when)));
    }
    for (origin, text) in texts {
        if !text.contains("expand") {
            continue;
        }
        let mut rest = text.as_str();
        while let Some(start) = rest.find('%') {
            let tail = &rest[start + 1..];
            let Some(len) = tail.find('%') else { break };
            let name = &tail[..len];
            if soc_lists::check_name(name).is_ok() {
                out.entry(name.to_string())
                    .or_default()
                    .insert(origin.clone());
                rest = &tail[len + 1..];
            } else {
                rest = tail;
            }
        }
    }
    out
}

/// Applies `[[detections.exceptions]]` to loaded rules. Problems (an expired
/// exception, a rule name that matches nothing, a bad selection) are added
/// to `failed` so they show in the health endpoint. Returns each changed
/// rule's exception reasons, by origin.
pub fn apply_exceptions(
    loaded: &mut soc_sigma::Loaded,
    cfg: &DetectionsConfig,
    mappings: &Mappings,
    failed: &mut Vec<Skipped>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    if cfg.exceptions.is_empty() {
        return Default::default();
    }
    let applied = soc_sigma::exceptions::apply_with(
        loaded,
        &cfg.exceptions,
        mappings,
        chrono::Utc::now().date_naive(),
        &exception_policy(cfg),
    );
    for (i, problem) in &applied.problems {
        failed.push((
            format!(
                "exception {} ({})",
                i + 1,
                cfg.exceptions[*i].rules.join(", ")
            ),
            problem.clone(),
        ));
    }
    soc_sigma::exceptions::reasons(&cfg.exceptions, &applied)
}

/// The `[detections]` settings every exception must follow.
pub fn exception_policy(cfg: &DetectionsConfig) -> soc_sigma::exceptions::Policy {
    soc_sigma::exceptions::Policy {
        max_days: cfg.exception_max_days,
        require_owner: cfg.exception_require_owner,
    }
}

/// Says on the rule which events its exceptions leave out, and why.
pub fn note_exceptions(m: &mut ManagedRule, reasons: &[String]) {
    let mut d = m.description.take().unwrap_or_default();
    if !d.is_empty() {
        d.push_str("\n\n");
    }
    d.push_str("Exceptions (events left out) / 例外（排除的事件）: ");
    d.push_str(&reasons.join("; "));
    m.description = Some(d);
}

/// One translated correlation rule as an alert rule.
pub fn managed_correlation(
    c: &soc_sigma::LoadedCorrelation,
    base: &[LoadedRule],
    cfg: &DetectionsConfig,
) -> ManagedRule {
    let id = c
        .rule
        .id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, c.origin.as_bytes()).to_string()
        });
    let p = &c.translated.plan;
    let mut description = c
        .rule
        .description
        .clone()
        .unwrap_or_default()
        .trim()
        .to_string();
    if !description.is_empty() {
        description.push_str("\n\n");
    }
    description.push_str(&format!(
        "Correlation ({:?}) of {} within {} s, grouped by {}.",
        p.kind,
        p.rules.join(", "),
        p.timespan_secs,
        if p.group_by.is_empty() {
            "nothing".to_string()
        } else {
            p.group_by.join(", ")
        }
    ));
    if !c.rule.tags.is_empty() {
        description.push_str("\n\nTags: ");
        description.push_str(&c.rule.tags.join(", "));
    }
    // A correlation detects what its base rules detect, from the sources
    // they read.
    let mut attack = soc_attack::from_tags(&c.rule.tags);
    let mut source_types: Vec<String> = Vec::new();
    for name in &c.rule.correlation.rules {
        if let Some(b) = soc_sigma::correlation::find_rule(base, name) {
            for a in soc_attack::from_tags(&b.rule.tags) {
                if !attack.contains(&a) {
                    attack.push(a);
                }
            }
            for s in &b.translated.source_types {
                if !source_types.contains(s) {
                    source_types.push(s.clone());
                }
            }
        }
    }
    ManagedRule {
        id,
        origin: c.origin.clone(),
        name: c.rule.title.clone(),
        description: Some(description),
        sql: c.translated.detection_sql(),
        severity: severity(c.rule.level.as_deref()),
        interval_secs: cfg.interval_secs,
        channels: cfg.channels.clone(),
        throttle_secs: cfg.throttle_secs,
        enabled_when_new: cfg.enable_new,
        correlation: Some(p.clone()),
        group_by: None,
        attack,
        tags: c.rule.tags.clone(),
        source_types,
    }
}

/// One translated Sigma rule as an alert rule.
pub fn managed_rule(l: &LoadedRule, cfg: &DetectionsConfig) -> ManagedRule {
    let id = l
        .rule
        .id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, l.origin.as_bytes()).to_string()
        });
    let mut description = l
        .rule
        .description
        .clone()
        .unwrap_or_default()
        .trim()
        .to_string();
    if !l.rule.tags.is_empty() {
        if !description.is_empty() {
            description.push_str("\n\n");
        }
        description.push_str("Tags: ");
        description.push_str(&l.rule.tags.join(", "));
    }
    ManagedRule {
        id,
        origin: l.origin.clone(),
        name: l.rule.title.clone(),
        description: (!description.is_empty()).then_some(description),
        sql: detection_sql(&l.translated.condition),
        severity: severity(l.rule.level.as_deref()),
        interval_secs: cfg.interval_secs,
        channels: cfg.channels.clone(),
        throttle_secs: cfg.throttle_secs,
        enabled_when_new: cfg.enable_new,
        correlation: None,
        group_by: l.rule.group_by.clone(),
        attack: soc_attack::from_tags(&l.rule.tags),
        tags: l.rule.tags.clone(),
        source_types: l.translated.source_types.clone(),
    }
}

fn severity(level: Option<&str>) -> soc_notify::Severity {
    use soc_notify::Severity::*;
    match soc_sigma::severity(level) {
        "info" => Info,
        "low" => Low,
        "high" => High,
        "critical" => Critical,
        _ => Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_pack_loads_cleanly() {
        let cfg = DetectionsConfig::default();
        let (rules, failed) = load(&cfg).unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        // Every bundled file but the quiet building blocks.
        assert_eq!(rules.len(), soc_sigma::BUNDLED_RULES.len() - 5);
        assert!(!rules.iter().any(|r| {
            r.origin.ends_with("/linux_process_start.yml")
                || r.origin.ends_with("/net_vpcflow_rejected.yml")
                || r.origin.ends_with("/web_post_to_server_page.yml")
                || r.origin.ends_with("/linux_discovery_command.yml")
                || r.origin.ends_with("/linux_shell_from_daemon.yml")
        }));
        assert_eq!(rules.iter().filter(|r| r.correlation.is_some()).count(), 7);
        assert!(rules.iter().all(|r| r.origin.starts_with("sigma:bundled/")));
        assert!(rules.iter().all(|r| r.sql.contains("$window_start")));
    }

    #[test]
    fn sigma_attack_tags_reach_rules_and_correlations_take_their_base_rules() {
        let (rules, _) = load(&DetectionsConfig::default()).unwrap();
        // Every bundled rule that alerts on its own names a technique,
        // except the Wazuh passthrough, whose alerts carry their own.
        for r in &rules {
            assert!(
                r.attack.iter().any(|a| soc_attack::is_technique(a))
                    || r.origin.ends_with("/wazuh_high_level_alert.yml"),
                "{} has no ATT&CK technique",
                r.origin
            );
            assert!(!r.source_types.is_empty(), "{}", r.origin);
        }
        let keys = rules
            .iter()
            .find(|r| r.tags.iter().any(|t| t == "attack.t1098.004"))
            .expect("a bundled rule tagged attack.t1098.004");
        assert!(
            keys.attack.iter().any(|a| a == "T1098.004"),
            "{:?}",
            keys.attack
        );
        assert!(keys.attack.iter().any(|a| a == "persistence"));
        for c in rules.iter().filter(|r| r.correlation.is_some()) {
            assert!(
                !c.attack.is_empty() && !c.source_types.is_empty(),
                "{}",
                c.origin
            );
        }

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("base.yml"),
            "title: Base\nname: base_rule\nlogsource: {product: aws, service: cloudtrail}\n\
             tags: [attack.t1078.004, attack.initial_access]\n\
             detection: {sel: {eventName: ConsoleLogin}, condition: sel}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("corr.yml"),
            "title: Many\ncorrelation: {type: event_count, rules: [base_rule], group-by: [sourceIPAddress], \
             timespan: 5m, condition: {gte: 3}}\ntags: [attack.t1110]\n",
        )
        .unwrap();
        let cfg = DetectionsConfig {
            bundled: false,
            dirs: vec![dir.path().into()],
            ..Default::default()
        };
        let (rules, failed) = load(&cfg).unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        let corr = rules.iter().find(|r| r.correlation.is_some()).unwrap();
        assert_eq!(corr.attack, ["T1110", "T1078.004", "initial-access"]);
        assert_eq!(corr.source_types, ["aws:cloudtrail"]);
    }

    #[test]
    fn exceptions_change_the_rule_and_say_so_and_problems_are_reported() {
        let cfg: DetectionsConfig = toml::from_str(
            r#"
[[exceptions]]
rules = ["linux_daemon_shell_commands"]
reason = "CI agents"
when = { User = "jenkins" }

[[exceptions]]
rules = ["linux_network_scanner"]
reason = "old scan job"
expires = "2020-01-01"
when = { User = "scanner" }
"#,
        )
        .unwrap();
        let (rules, failed) = load(&cfg).unwrap();
        let ci = rules
            .iter()
            .find(|r| r.origin.ends_with("/linux_daemon_shell_commands.yml"))
            .unwrap();
        assert!(ci.sql.contains("= 'jenkins')), FALSE)"), "{}", ci.sql);
        assert!(ci.description.as_deref().unwrap().contains("CI agents"));
        let scan = rules
            .iter()
            .find(|r| r.origin.ends_with("/linux_network_scanner.yml"))
            .unwrap();
        assert!(!scan.sql.contains("'scanner'"), "{}", scan.sql);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].0.starts_with("exception 2"));
        assert!(failed[0].1.contains("expired"));
    }

    #[test]
    fn folder_rules_without_id_get_a_stable_one_and_duplicates_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rule = "title: Test\nlogsource: {product: aws, service: cloudtrail}\n\
                    detection: {sel: {eventName: ConsoleLogin}, condition: sel}\nlevel: high\n";
        std::fs::write(dir.path().join("a.yml"), rule).unwrap();
        let dup = format!(
            "id: {}\n{}",
            soc_sigma::parse_rule(soc_sigma::BUNDLED_RULES[0].1)
                .unwrap()
                .id
                .unwrap(),
            rule
        );
        std::fs::write(dir.path().join("b.yml"), dup).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "ignored").unwrap();
        let cfg = DetectionsConfig {
            dirs: vec![dir.path().into()],
            ..Default::default()
        };
        let (rules, failed) = load(&cfg).unwrap();
        let a = rules.iter().find(|r| r.origin.ends_with("/a.yml")).unwrap();
        assert_eq!(a.severity, soc_notify::Severity::High);
        let (again, _) = load(&cfg).unwrap();
        assert_eq!(
            again
                .iter()
                .find(|r| r.origin.ends_with("/a.yml"))
                .unwrap()
                .id,
            a.id
        );
        assert_eq!(failed.len(), 1);
        assert!(failed[0].0.ends_with("b.yml") && failed[0].1.contains("already has id"));
    }
}
