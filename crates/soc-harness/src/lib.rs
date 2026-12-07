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
//! Host and time do not make an alert a detection of a step: another job on
//! the same host at the same time looks the same. A step is detected when an
//! alert's evidence is an event the step started ([`labels`]) or runs the
//! step's own command; the rest is reported as ambiguous. Every alert of the
//! scored period is counted ([`exposure`]), also where no operation ran, and
//! a [`manifest`] names the campaign, its operations and its period.
//!
//! 對攻擊模擬演練（例如 MITRE Caldera）評分：把演練中每個步驟對應到 rust-soc
//! 的告警，列出偵測到哪些步驟與 ATT&CK 技術、告警花了多久，以及不屬於任何
//! 步驟的告警。主機與時間相符不算偵測（標為「不明確」），必須有該步驟啟動的
//! 事件或該步驟的指令作為證據；期間內的每個告警都會計入，沒有演練的期間也是。

pub mod caldera;
pub mod exposure;
pub mod labels;
pub mod manifest;
pub mod report;
pub mod score;

pub use caldera::{Operation, Step};
pub use exposure::{CaseRecord, Exposure};
pub use labels::{Labels, ProcessEvent};
pub use manifest::{Campaign, LabelMethod, Manifest};
pub use score::{Context, Detection, Hit, Options, Outcome, Scorecard, Strength, score};
