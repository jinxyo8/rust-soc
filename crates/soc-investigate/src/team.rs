//! The two investigators together, and the escalation decision.
//!
//! The main investigator looks first. The identity and business
//! investigator follows when the subject names a user or a session, or
//! when the main investigator asks it a question, and only while its
//! result could still change the outcome (not when the main result is
//! already escalated). It does not see the main investigator's findings,
//! only its question, so it is a second, separate look rather than an echo.
//!
//! Rust, not a model, combines the two and decides on escalation:
//!
//! - **Verdict.** The main investigator's, unless the identity investigator
//!   finds a true positive: the second look can raise the result, never
//!   lower it. Its "unknown" is an abstention (no identity logs, say) and
//!   leaves the main result as it is. When both dismiss, the lower
//!   confidence is kept; when both find a true positive, the higher. When
//!   either run read text written to instruct an AI, the combined verdict is
//!   never a dismissal.
//! - **Escalate** when an investigator found a true positive with at least
//!   medium confidence and a verified finding that cites the subject's own
//!   events or related ones ([`CheckedFinding::backs_escalation`]), or when
//!   the subject's own log data (the alert's rows, which Rust read, not the
//!   model) holds text written to instruct an AI: that is a deliberate
//!   attacker. Text in query results does not escalate: the model chooses
//!   its queries and can select any constant it likes, so it could raise
//!   that signal itself. Escalation only ever raises: nothing here closes,
//!   dismisses or lowers an alert, and the first alert never waits for a
//!   model.
//!
//! [`CheckedFinding::backs_escalation`]: crate::evidence::CheckedFinding::backs_escalation

use serde::Serialize;

use crate::evidence::EventFacts;
use crate::{Brief, Confidence, Investigation, Investigator, Specialist, Verdict};
use soc_query::QueryEngine;

#[derive(Debug, Clone)]
pub struct TeamOptions {
    /// Run the identity and business investigator when it is needed.
    pub identity: bool,
    /// Queries the identity investigator may run.
    pub identity_steps: usize,
}

impl Default for TeamOptions {
    fn default() -> Self {
        Self {
            identity: true,
            identity_steps: 4,
        }
    }
}

/// Why a result was escalated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationReason {
    /// A true positive, with verified events of the subject or related ones.
    ConfirmedThreat,
    /// The subject's own log data held text written to instruct an AI.
    PromptInjection,
}

impl EscalationReason {
    /// The reason in English and Chinese.
    pub fn label(self) -> &'static str {
        match self {
            EscalationReason::ConfirmedThreat => {
                "a true positive with verified events / 已核驗事件的真實威脅"
            }
            EscalationReason::PromptInjection => {
                "the alert's log data holds text written to instruct an AI / 告警的日誌資料中有試圖向 AI 下指令的文字"
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamResult {
    pub main: Investigation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Investigation>,
    pub verdict: Verdict,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalate: Option<EscalationReason>,
}

impl TeamResult {
    pub fn runs(&self) -> impl Iterator<Item = &Investigation> {
        std::iter::once(&self.main).chain(self.identity.as_ref())
    }

    /// The investigators whose own result confirms a threat.
    pub fn confirmed_by(&self) -> Vec<Specialist> {
        self.runs()
            .filter(|i| confirms(i))
            .map(|i| i.specialist)
            .collect()
    }

    /// The stored events behind the escalation, as Rust read them: the
    /// subject's own and related events cited by findings that back it (not
    /// an unrelated event cited beside them), the confirming investigators'
    /// first, each event once.
    pub fn escalation_events(&self) -> Vec<(Specialist, EventFacts)> {
        let mut runs: Vec<&Investigation> = self.runs().collect();
        runs.sort_by_key(|i| !confirms(i));
        let mut out: Vec<(Specialist, EventFacts)> = Vec::new();
        for i in runs {
            for f in i.checked.iter().filter(|f| f.backs_escalation()) {
                for id in &f.backing {
                    if out.iter().any(|(_, e)| &e.uid == id) {
                        continue;
                    }
                    if let Some(e) = i.cited_events.iter().find(|e| &e.uid == id) {
                        out.push((i.specialist, e.clone()));
                    }
                }
            }
        }
        out
    }

    /// Text that was written to instruct an AI, from the subject's own log
    /// data (escalates) and from query results (blocks a dismissal only).
    pub fn suspected_injection(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for q in self.runs().flat_map(|i| {
            i.suspected_injection
                .iter()
                .chain(i.injection_in_results.iter())
        }) {
            if !out.contains(q) {
                out.push(q.clone());
            }
        }
        out
    }

    /// The combined result, for the top of the main report. What was done
    /// about an escalation is the caller's to add: this is the decision.
    pub fn header(&self) -> String {
        let decision = match self.escalate {
            Some(r) => format!("escalate / 升級: {}", r.label()),
            None => "do not escalate / 不升級".to_string(),
        };
        let mut s = format!(
            "Combined result / 綜合結論 ({} investigator{} / 位調查者): {} · confidence / 置信度: {:?}\n\
             Escalation decision / 升級判定: {decision}\n",
            self.runs().count(),
            if self.identity.is_some() { "s" } else { "" },
            self.verdict.label(),
            self.confidence,
        );
        let events = self.escalation_events();
        if !events.is_empty() {
            let ids: Vec<&str> = events.iter().map(|(_, e)| e.uid.as_str()).collect();
            s.push_str(&format!(
                "Verified events / 已核驗事件: {}\n",
                ids.join(", ")
            ));
        }
        s
    }
}

/// Whether one investigator's own result confirms a threat: a true
/// positive, with at least medium confidence, backed by at least one of its
/// own verified findings that cites the subject's events or related ones,
/// from a run that read no live cloud data.
fn confirms(i: &Investigation) -> bool {
    i.verdict == Verdict::TruePositive
        && i.confidence >= Confidence::Medium
        // A finding may cite a real event yet rest on live tool data that
        // the store cannot confirm: that goes to an analyst as it is.
        && !i.live_data
        && i.checked.iter().any(|f| f.backs_escalation())
}

/// Combines the two results and decides on escalation. Pure, so it can be
/// tested without a model.
pub fn combine(main: Investigation, identity: Option<Investigation>) -> TeamResult {
    let (mut verdict, mut confidence) = match &identity {
        Some(id) if id.verdict == Verdict::TruePositive => {
            if main.verdict == Verdict::TruePositive {
                (Verdict::TruePositive, main.confidence.max(id.confidence))
            } else {
                (Verdict::TruePositive, id.confidence)
            }
        }
        Some(id) if main.verdict.dismisses() && id.verdict.dismisses() => {
            (main.verdict, main.confidence.min(id.confidence))
        }
        _ => (main.verdict, main.confidence),
    };
    let runs = || std::iter::once(&main).chain(identity.as_ref());
    // Either run read text written to instruct an AI: no dismissal, even if
    // the run that read it was not the one that dismissed.
    if verdict.dismisses()
        && runs().any(|i| !i.suspected_injection.is_empty() || !i.injection_in_results.is_empty())
    {
        verdict = Verdict::Unknown;
        confidence = Confidence::Low;
    }
    let escalate = if runs().any(|i| !i.suspected_injection.is_empty()) {
        Some(EscalationReason::PromptInjection)
    } else if runs().any(confirms) {
        Some(EscalationReason::ConfirmedThreat)
    } else {
        None
    };
    TeamResult {
        main,
        identity,
        verdict,
        confidence,
        escalate,
    }
}

/// The brief the identity investigator gets: the same data, the subjects to
/// follow, and the main investigator's question. The question is model
/// output that may echo the logs, so it is data, scanned like query
/// results: it can block a dismissal, never escalate.
fn identity_brief(brief: &Brief, question: Option<&str>) -> Brief {
    let mut b = brief.clone();
    if !brief.identities.is_empty() {
        b.text.push_str(&format!(
            "\nUsers and sessions to follow: {}\n",
            brief.identities.join(", ")
        ));
    }
    if let Some(q) = question {
        b.text.push_str(&format!(
            "\nThe main investigator asks you to settle: {q}\n"
        ));
        b.model_text.push(q.to_string());
    }
    b
}

impl Investigator {
    /// Runs the main investigator, then the identity investigator when the
    /// subject names a user or session or the main one asks, and its result
    /// could still change the outcome; and combines them. Both run in the
    /// caller's one slot.
    pub async fn investigate_team(
        &self,
        subject: &str,
        brief: &Brief,
        engine: &QueryEngine,
        user: Option<&str>,
        opts: &TeamOptions,
    ) -> TeamResult {
        let main = self.investigate(subject, brief, engine, user).await;
        let question = main.identity_question.clone();
        let needed = !brief.identities.is_empty() || question.is_some();
        // A main run that failed (provider down) is not followed by another,
        // and one already escalated cannot be changed by a second look.
        let settled = combine(main.clone(), None).escalate.is_some();
        let identity = if opts.identity && needed && main.finished && !settled {
            Some(
                self.investigate_as(
                    Specialist::Identity,
                    Some(opts.identity_steps.max(1)),
                    subject,
                    &identity_brief(brief, question.as_deref()),
                    engine,
                    user,
                )
                .await,
            )
        } else {
            None
        };
        combine(main, identity)
    }
}
