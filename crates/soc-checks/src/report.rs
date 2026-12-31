//! What a run found, as one page a person can keep, print or hand on. It is
//! written once, when the run ends: findings change with every later run,
//! and a report must go on saying what was known then. English and Chinese
//! stand side by side, as whoever gets it cannot switch the language.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};

use crate::config::ChecksConfig;
use crate::evaluate::Counts;
use crate::file::Mode;
use crate::finding::{Finding, FindingState, Outcome, Severity, built_in};
use crate::model::{Instance, ScopeInfo, ScopeKind};
use crate::run::{Run, RunStatus, ScopeStatus};
use crate::store::State;

/// Rows of one table; the count of the rest is given.
const MAX_ROWS: usize = 2_000;

/// Texts for codes as "English / 中文", by table. The web page uses the same
/// ones.
static LABELS: LazyLock<BTreeMap<String, BTreeMap<String, String>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("labels.json")).expect("the bundled labels are valid")
});

/// Facts that say which instance it is; the table has a column for that.
const SHOWN_FACTS: [&str; 6] = [
    "name",
    "instance_id",
    "instance_state",
    "os",
    "first_seen",
    "launched_at",
];

pub(crate) struct Source<'a> {
    pub state: &'a State,
    pub run: &'a Run,
    /// Every configured scope.
    pub scopes: &'a BTreeMap<String, ScopeInfo>,
    pub cfg: &'a ChecksConfig,
    /// Who the `assets` list names for an instance.
    pub owner: &'a dyn Fn(&Instance) -> Option<String>,
}

/// Text from outside, made safe for the page.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Both languages, the Chinese one below.
fn two(en: &str, zh: &str) -> String {
    format!("{}<span lang=\"zh-Hant\">{}</span>", esc(en), esc(zh))
}

/// The text of a code, or the code.
fn label(table: &str, code: &str) -> String {
    match LABELS.get(table).and_then(|t| t.get(code)) {
        Some(t) => t
            .split_once(" / ")
            .map_or_else(|| esc(t), |(en, zh)| two(en, zh)),
        None => esc(code),
    }
}

fn time(t: DateTime<Utc>) -> String {
    t.format("<time>%Y-%m-%d %H:%M:%S</time>").to_string()
}

/// A table; every cell is already safe. Rows past the limit are not made.
fn table(
    out: &mut String,
    head: &[(&str, &str)],
    rows: impl ExactSizeIterator<Item = Vec<String>>,
) {
    out.push_str("<table><thead><tr>");
    for (en, zh) in head {
        let _ = write!(out, "<th>{}</th>", two(en, zh));
    }
    out.push_str("</tr></thead><tbody>");
    let more = rows.len().saturating_sub(MAX_ROWS);
    for r in rows.take(MAX_ROWS) {
        out.push_str("<tr>");
        for c in r {
            let _ = write!(out, "<td>{c}</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    if more > 0 {
        let _ = write!(
            out,
            "<p>{}</p>",
            two(
                &format!("{more} more are not listed here."),
                &format!("另有 {more} 項未列出。")
            )
        );
    }
}

fn heading(out: &mut String, en: &str, zh: &str) {
    let _ = write!(out, "<h2>{}</h2>", two(en, zh));
}

fn severity(s: Severity) -> String {
    let (class, en, zh) = match s {
        Severity::High => ("high", "High", "高"),
        Severity::Medium => ("medium", "Medium", "中"),
        Severity::Low => ("low", "Low", "低"),
    };
    format!("<b class=\"{class}\">{}</b>", two(en, zh))
}

fn title(f: &Finding) -> String {
    let id = f.check.as_str();
    let name = match built_in(&f.check) {
        Some(_) => label("titles", id),
        // A file brings its own title; ours has a translation.
        None => match LABELS["titles"].get(id) {
            Some(t) if t.starts_with(f.title()) => label("titles", id),
            _ => esc(f.title()),
        },
    };
    format!("{} · {name}", esc(id))
}

impl Source<'_> {
    fn asset(&self, f: &Finding) -> Option<&Instance> {
        let a = self.state.assets.get(f.asset_id.as_deref()?)?;
        Some(&a.instance)
    }

    fn subject(&self, f: &Finding) -> String {
        match self.asset(f).and_then(|i| i.name.as_deref()) {
            Some(n) => format!("{}<small>{}</small>", esc(n), esc(f.subject())),
            None => esc(f.subject()),
        }
    }

    fn owner_of(&self, f: &Finding) -> String {
        let named = self.asset(f).and_then(|i| {
            let tag = || i.tags.get(self.cfg.owner_tag.as_deref()?).cloned();
            (self.owner)(i).or_else(tag)
        });
        esc(named.as_deref().unwrap_or("—"))
    }

    fn evidence(&self, f: &Finding) -> String {
        let mut s = label("reasons", &f.latest.reason);
        let facts = (f.latest.facts.iter()).filter(|x| !SHOWN_FACTS.contains(&x.name.as_str()));
        for x in facts {
            let table = if LABELS["facts"].contains_key(&x.name) {
                "facts"
            } else {
                "reasons"
            };
            let _ = write!(
                s,
                "<small>{}: {}</small>",
                label(table, &x.name),
                esc(&x.value)
            );
        }
        s
    }

    /// New, back, or not looked at by this run.
    fn mark(&self, f: &Finding) -> String {
        let o = f.current();
        if o.first.run_id == self.run.id {
            return match o.number {
                1 => format!("<i>{}</i>", two("new in this run", "本次新增")),
                _ => format!("<i>{}</i>", two("came back in this run", "本次再次出現")),
            };
        }
        if f.latest.run_id != self.run.id || f.latest.outcome != Outcome::Fail {
            return format!(
                "<i>{}</i>",
                two("not confirmed by this run", "本次執行未能確認")
            );
        }
        String::new()
    }

    fn open(&self, out: &mut String, findings: &[&Finding]) {
        let rows = findings.iter().map(|f| {
            vec![
                severity(f.severity()),
                title(f) + &self.mark(f),
                self.subject(f),
                self.owner_of(f),
                time(f.current().opened_at),
                self.evidence(f),
            ]
        });
        let head = [
            ("Severity", "嚴重性"),
            ("Finding", "發現"),
            ("Instance or scope", "主機或範圍"),
            ("Owner", "負責單位"),
            ("Open since", "發現時間"),
            ("Evidence", "證據"),
        ];
        table(out, &head, rows);
    }

    fn coverage(&self, out: &mut String) {
        heading(out, "Agent coverage", "代理覆蓋");
        let clouds = (self.run.scopes.iter())
            .filter_map(|s| self.scopes.get(&s.scope))
            .filter(|s| s.kind == ScopeKind::Cloud);
        let mut rows = Vec::new();
        let mut not_compared = Vec::new();
        for s in clouds {
            let c = self.state.coverage.get(&s.id);
            let Some(c) = c.filter(|c| c.run_id == self.run.id) else {
                not_compared.push(esc(&s.id));
                continue;
            };
            let n = &c.counts;
            rows.push(vec![
                esc(&s.id),
                n.total.to_string(),
                n.undetermined.to_string(),
                n.eligible().to_string(),
                n.healthy.to_string(),
                n.offline.to_string(),
                n.installed_unknown.to_string(),
                n.missing.to_string(),
                n.open().to_string(),
                share(n),
            ]);
        }
        if !rows.is_empty() {
            let head = [
                ("Scope", "範圍"),
                ("Instances", "主機總數"),
                ("Not known if eligible", "無法得知是否適用"),
                ("Eligible", "適用主機"),
                ("Healthy", "健康"),
                ("Agent offline", "代理離線"),
                ("State unknown", "狀態未知"),
                ("No agent", "無代理"),
                ("Not settled", "尚無定論"),
                ("Has an agent", "已有代理"),
            ];
            table(out, &head, rows.into_iter());
        }
        if !not_compared.is_empty() {
            let _ = write!(
                out,
                "<p>{} {}</p>",
                two(
                    "Not compared with an agent inventory in this run:",
                    "本次執行未與代理清單比對："
                ),
                not_compared.join(", ")
            );
        }
    }

    fn sources(&self, out: &mut String) {
        heading(out, "What was read", "讀取的來源");
        let rows = (self.run.scopes.iter()).map(|s| {
            let problem = s.error.as_ref();
            vec![
                esc(&s.scope),
                match s.status {
                    ScopeStatus::Complete => two("In full", "完整"),
                    _ => format!("<b class=\"high\">{}</b>", two("Not in full", "不完整")),
                },
                s.observed_at.map_or("—".into(), time),
                s.requests.to_string(),
                s.records.to_string(),
                problem.map_or(String::new(), |e| {
                    let name = |v: serde_json::Result<serde_json::Value>| v.unwrap_or_default();
                    let (table, key) = match e.cause {
                        Some(c) => ("causes", name(serde_json::to_value(c))),
                        None => ("errors", name(serde_json::to_value(e.kind))),
                    };
                    label(table, key.as_str().unwrap_or_default())
                }),
            ]
        });
        let head = [
            ("Source", "來源"),
            ("Result", "結果"),
            ("Read at", "讀取時間"),
            ("Requests", "請求數"),
            ("Records", "筆數"),
            ("Problem", "問題"),
        ];
        table(out, &head, rows);
    }

    fn checks(&self, out: &mut String) {
        heading(out, "Checks", "檢查");
        let rows = (self.run.outcomes.iter()).map(|c| {
            let id = c.check.as_str();
            let trial = match self.state.mode(&c.check) {
                Mode::Live => String::new(),
                _ => format!("<i>{}</i>", two("in test mode", "測試模式")),
            };
            vec![
                format!("{} v{} {trial}", esc(id), c.version),
                c.pass.to_string(),
                c.fail.to_string(),
                c.unknown.to_string(),
                c.not_applicable.to_string(),
            ]
        });
        let head = [
            ("Check", "檢查"),
            ("Pass", "通過"),
            ("Fail", "未通過"),
            ("Unknown", "未知"),
            ("Not applicable", "不適用"),
        ];
        table(out, &head, rows);
    }
}

/// The share with a proven agent; only when every instance is settled, as on
/// the overview.
fn share(n: &Counts) -> String {
    let v = n.verified();
    match (n.eligible(), n.open(), n.undetermined) {
        (0, _, 0) => "—".into(),
        (0, ..) => two("Not known", "無法得知"),
        (all, 0, 0) => format!("{:.1}%", v as f64 * 100.0 / all as f64),
        (all, _, 0) => two(
            &format!("at least {v} of {all}"),
            &format!("{all} 台中至少 {v} 台"),
        ),
        (all, 0, _) => two(
            &format!("{v} of the {all} known to be eligible"),
            &format!("已知適用的 {all} 台中有 {v} 台"),
        ),
        (all, ..) => two(
            &format!("at least {v} of the {all} known to be eligible"),
            &format!("已知適用的 {all} 台中至少 {v} 台"),
        ),
    }
}

/// The page. `run` has ended and `state` holds what it changed.
pub(crate) fn render(d: &Source<'_>) -> String {
    let run = d.run;
    let ours = |scope: &str| run.scopes.iter().any(|s| s.scope == scope);
    let mut open: Vec<&Finding> = Vec::new();
    let mut trial: Vec<&Finding> = Vec::new();
    let mut closed: Vec<&Finding> = Vec::new();
    for f in d.state.findings.values().filter(|f| ours(&f.scope)) {
        let live = d.state.mode(&f.check) == Mode::Live;
        match f.state {
            FindingState::Open if live => open.push(f),
            FindingState::Open => trial.push(f),
            _ if live => {
                let end = f
                    .current()
                    .closed
                    .as_ref()
                    .and_then(|c| c.evidence.as_ref());
                if end.is_some_and(|e| e.run_id == run.id) {
                    closed.push(f);
                }
            }
            _ => {}
        }
    }
    for v in [&mut open, &mut trial, &mut closed] {
        v.sort_by_key(|f| {
            (
                std::cmp::Reverse(f.severity()),
                f.check.clone(),
                f.subject().to_string(),
            )
        });
    }

    let mut out = String::from(HEAD);
    let _ = write!(out, "<h1>{}</h1>", two("Check run report", "檢查執行報告"));
    if run.synthetic {
        let _ = write!(
            out,
            "<p class=\"note\">{}</p>",
            two(
                "Made-up data from fixture files, not a real inventory.",
                "來自範例檔案的虛構資料，並非真實清單。"
            )
        );
    }
    let all = run.scopes.len();
    let bad = (run.scopes.iter())
        .filter(|s| s.status != ScopeStatus::Complete)
        .count();
    let said = match run.status {
        RunStatus::Complete => two(
            "Every selected source was read in full.",
            "所有選取的來源皆已完整讀取。",
        ),
        _ => two(
            &format!(
                "{bad} of {all} sources could not be read in full. What depends on them is not \
                 known: it is neither fine nor fixed."
            ),
            &format!(
                "{all} 個來源中有 {bad} 個未能完整讀取。與其相關的結果為未知，既不代表正常，也不代表已修復。"
            ),
        ),
    };
    let class = if bad == 0 { "" } else { " class=\"note\"" };
    let _ = write!(out, "<p{class}>{said}</p><dl>");
    let c = &run.changes;
    for (en, zh, v) in [
        ("Run by", "執行者", esc(&run.operator)),
        ("Started", "開始", time(run.started_at) + " UTC"),
        (
            "Finished",
            "結束",
            run.finished_at.map_or("—".into(), |t| time(t) + " UTC"),
        ),
        (
            "Open findings",
            "未解決的發現",
            two(
                &format!("{}, of which {} new", open.len(), c.opened + c.reopened),
                &format!("{} 項，其中 {} 項為新增", open.len(), c.opened + c.reopened),
            ),
        ),
        (
            "Closed by this run",
            "本次結束",
            (c.resolved + c.retired).to_string(),
        ),
        ("Run", "執行編號", esc(&run.id)),
    ] {
        let _ = write!(out, "<dt>{}</dt><dd>{v}</dd>", two(en, zh));
    }
    out.push_str("</dl>");

    d.coverage(&mut out);
    heading(&mut out, "Open findings", "未解決的發現");
    if open.is_empty() {
        let _ = write!(
            out,
            "<p>{}</p>",
            two("None in the scopes of this run.", "本次執行的範圍內沒有。")
        );
    } else {
        d.open(&mut out, &open);
    }
    if !closed.is_empty() {
        heading(&mut out, "Closed by this run", "本次結束的發現");
        let rows = closed.iter().map(|f| {
            let how = f.current().closed.as_ref().map(|c| c.how);
            let how = serde_json::to_value(how).unwrap_or_default();
            vec![
                title(f),
                d.subject(f),
                label("closed", how.as_str().unwrap_or_default()),
            ]
        });
        let head = [
            ("Finding", "發現"),
            ("Instance or scope", "主機或範圍"),
            ("How", "方式"),
        ];
        table(&mut out, &head, rows);
    }
    if !trial.is_empty() {
        heading(&mut out, "Checks in test mode", "測試模式中的檢查");
        let _ = write!(
            out,
            "<p>{}</p>",
            two(
                "These checks are being tried out. Their findings are not counted above.",
                "這些檢查仍在試用中，其發現未計入上方數字。"
            )
        );
        d.open(&mut out, &trial);
    }
    d.sources(&mut out);
    d.checks(&mut out);
    let _ = write!(
        out,
        "<footer>{} rust-soc {}</footer></body></html>",
        two(
            "Written when the run ended; later runs do not change it. Only the scopes of this run \
             are listed. Times are UTC.",
            "於執行結束時寫入，後續執行不會更改。僅列出本次執行的範圍。時間為 UTC。"
        ),
        env!("CARGO_PKG_VERSION")
    );
    out
}

const HEAD: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Check run report / 檢查執行報告</title>
<style>
body { font: 14px/1.5 system-ui, "PingFang TC", "Noto Sans TC", "Microsoft JhengHei", sans-serif; color: #1d2430; background: #fff; max-width: 1080px; margin: 32px auto; padding: 0 20px; }
h1 { font-size: 24px; margin: 0 0 12px; } h2 { font-size: 17px; margin: 28px 0 8px; }
[lang="zh-Hant"] { display: block; color: #566073; font-weight: 400; font-size: 0.92em; }
.note { border-left: 4px solid #c77714; background: #fff6e8; padding: 8px 12px; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 20px; margin: 0; } dt { font-weight: 600; } dd { margin: 0; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; } th, td { border: 1px solid #d5dae3; padding: 6px 8px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f2f4f8; overflow-wrap: normal; } b, time { white-space: nowrap; } small { display: block; color: #566073; } small [lang], i [lang] { display: inline; margin-left: 4px; }
i { display: block; color: #1f56c4; font-style: normal; font-size: 0.92em; }
.high { color: #b3261e; } .medium { color: #a05a00; } .low { color: #1f56c4; }
footer { margin-top: 28px; border-top: 1px solid #d5dae3; padding-top: 8px; color: #566073; font-size: 0.92em; }
@media print { body { margin: 0; max-width: none; } tr { break-inside: avoid; } thead { display: table-header-group; } }
</style></head><body>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_label_has_both_languages() {
        for (table, labels) in LABELS.iter() {
            for (code, text) in labels {
                let parts: Vec<&str> = text.split(" / ").collect();
                assert_eq!(parts.len(), 2, "{table}.{code}");
                assert!(!parts[1].is_ascii(), "{table}.{code}");
            }
        }
    }

    #[test]
    fn text_from_outside_is_escaped() {
        assert_eq!(
            esc(r#"<a href="x" title='y'>&"#),
            "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;"
        );
        assert_eq!(label("reasons", "<b>"), "&lt;b&gt;");
    }
}
