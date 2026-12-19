//! Short messages for chat channels (Slack, Telegram).
//!
//! Alert rows come from logs, so anyone who can get a line into a log can
//! put text into a chat message. The renderer therefore keeps to plain text:
//! control characters are removed, the table is limited to a few rows, and
//! each channel escapes what its own markup would act on.

use serde_json::Value;

use crate::{Alert, render_table};

/// Result rows shown in a chat message; the rest stay in the web UI.
pub const CHAT_ROWS: usize = 5;

/// The parts of a chat message.
pub struct ChatText {
    /// Title, severity, counts and description.
    pub head: String,
    /// Fixed-width table of the first rows, if the alert has any.
    pub table: Option<String>,
    /// Alert id (and a note when rows were left out).
    pub tail: String,
}

/// Replaces control characters (other than newline) with spaces.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c != '\n' && c.is_control() { ' ' } else { c })
        .collect()
}

pub fn render(a: &Alert) -> ChatText {
    let mut head = format!("[{}] {}\n", a.severity.label(), clean(&a.rule_name));
    if let Some(e) = &a.entity {
        head.push_str(&format!("About: {}\n", clean(e)));
    }
    if let Some(c) = &a.context {
        head.push_str(&format!("Inventory: {}\n", clean(&c.text())));
    }
    if !a.attack.is_empty() {
        head.push_str(&format!("ATT&CK: {}\n", clean(&a.attack.join(", "))));
    }
    head.push_str(&format!(
        "{} between {} and {} UTC",
        a.count_text(),
        a.window_from.format("%Y-%m-%d %H:%M"),
        a.window_to.format("%H:%M"),
    ));
    if let Some(d) = &a.description {
        head.push_str("\n\n");
        head.push_str(&clean(d));
    }
    let shown: Vec<Vec<Value>> = a.rows.iter().take(CHAT_ROWS).cloned().collect();
    let table = (!shown.is_empty()).then(|| clean(&render_table(&a.columns, &shown)));
    let mut tail = String::new();
    let total = if a.digest_of.is_empty() {
        a.row_count
    } else {
        a.digest_of.len()
    };
    if total > shown.len() {
        tail.push_str(&format!(
            "{} more {} in the web UI.\n",
            total - shown.len(),
            if a.digest_of.is_empty() {
                "rows"
            } else {
                "alerts"
            }
        ));
    }
    tail.push_str(&format!("Alert ID: {}", clean(&a.id)));
    ChatText { head, table, tail }
}

/// Cuts `s` to at most `max` characters, marking the cut.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}
