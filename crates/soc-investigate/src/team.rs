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
//!   confidence is kept; when both find a true positive, the higher.
//! - **Escalate** when an investigator found a true positive with at least
//!   medium confidence and at least one verified finding of its own, or
//!   when the logs held text written to instruct an AI (that is a deliberate
//!   attacker). Escalation only ever raises: nothing here closes, dismisses
//!   or lowers an alert, and the first alert never waits for a model.

use serde::Serialize;

use crate::evidence::Support;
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
    /// A true positive, with verified events.
    ConfirmedThreat,
    /// The logs held text written to instruct an AI.
    PromptInjection,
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
    /// Verified findings of both investigators, each with its event ids.
    pub fn evidence(&self) -> Vec<(String, Vec<String>)> {
        self.runs()
            .flat_map(|i| i.checked.iter())
            .filter(|f| f.support == Support::Verified)
            .map(|f| (f.text.clone(), f.cites.clone()))
            .collect()
    }

    /// Text found in the logs that was written to instruct an AI.
    pub fn suspected_injection(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for q in self.runs().flat_map(|i| i.suspected_injection.iter()) {
            if !out.contains(q) {
                out.push(q.clone());
            }
        }
        out
    }

    pub fn runs(&self) -> impl Iterator<Item = &Investigation> {
        std::iter::once(&self.main).chain(self.identity.as_ref())
    }

    /// The combined result, for the top of the main report.
    pub fn header(&self) -> String {
        let escalate = match self.escalate {
            Some(EscalationReason::ConfirmedThreat) => {
                "yes: a true positive with verified events / 是：已核驗事件的真實威脅"
            }
            Some(EscalationReason::PromptInjection) => {
                "yes: the logs hold text written to instruct an AI / 是：日誌中有試圖向 AI 下指令的文字"
            }
            None => "no / 否",
        };
        let mut s = format!(
            "Combined result / 綜合結論 ({} investigator{} / 位調查者): {} · confidence / 置信度: {:?}\n\
             Escalated / 升級: {escalate}\n",
            self.runs().count(),
            if self.identity.is_some() { "s" } else { "" },
            self.verdict.label(),
            self.confidence,
        );
        let evidence = self.evidence();
        if !evidence.is_empty() {
            s.push_str("Verified events / 已核驗事件: ");
            let ids: Vec<String> = evidence
                .iter()
                .flat_map(|(_, ids)| ids.iter().cloned())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            s.push_str(&ids.join(", "));
            s.push('\n');
        }
        s
    }
}

/// Whether one investigator's own result confirms a threat: a true
/// positive, with at least medium confidence, backed by at least one of its
/// own verified findings.
fn confirms(i: &Investigation) -> bool {
    i.verdict == Verdict::TruePositive
        && i.confidence >= Confidence::Medium
        && i.checked.iter().any(|f| f.support == Support::Verified)
}

/// Combines the two results and decides on escalation. Pure, so it can be
/// tested without a model.
pub fn combine(main: Investigation, identity: Option<Investigation>) -> TeamResult {
    let (verdict, confidence) = match &identity {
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
    let escalate = if main
        .suspected_injection
        .iter()
        .chain(identity.iter().flat_map(|i| i.suspected_injection.iter()))
        .next()
        .is_some()
    {
        Some(EscalationReason::PromptInjection)
    } else if confirms(&main) || identity.as_ref().is_some_and(confirms) {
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
/// output that may echo the logs, so it is data too.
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
        b.from_logs.push(q.to_string());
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
