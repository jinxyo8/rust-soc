//! Measures what rust-soc detects during an adversary emulation run.
//!
//! An emulation tool such as MITRE Caldera runs known techniques on lab
//! hosts and records each command it ran ([`caldera`]). rust-soc collects
//! the hosts' logs and raises alerts as usual. [`score::score`] ties each
//! step of the run to the alerts that saw it, and [`report::markdown`]
//! writes the result: which steps and ATT&CK techniques were detected, how
//! long the alerts took, and which alerts belong to no step.
//!
//! The same scorer reads a replay (`tests/cyberstrike.rs`), where recorded
//! logs go through the parsers and rules without a running server, so a
//! change in detection shows up as a diff of a committed report.
//!
//! 對攻擊模擬演練（例如 MITRE Caldera）評分：把演練中每個步驟對應到 rust-soc
//! 的告警，列出偵測到哪些步驟與 ATT&CK 技術、告警花了多久，以及不屬於任何
//! 步驟的告警。

pub mod caldera;
pub mod report;
pub mod score;

pub use caldera::{Operation, Step};
pub use score::{Detection, Hit, Options, Scorecard, Strength, score};
