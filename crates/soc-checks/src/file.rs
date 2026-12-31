//! Checks written as small YAML files: the bundled ones, and those of
//! signed content packs (ADR 0049).
//!
//! A file says which instances it asks about and the one thing they must
//! have. It is data and no program: it names no address, reads nothing by
//! itself, and sees only what a run kept anyway. What differs between
//! companies, such as the approved regions, stays in the config file, and a
//! check whose setting is missing waits for it instead of failing everything.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::ChecksConfig;
use crate::finding::{CheckDef, CheckId, Fact, Outcome, Severity, built_in, fact};
use crate::model::{Instance, InstanceState, OsFamily, Provider};

/// The files this version brings: (name, text).
pub static BUNDLED: &[(&str, &str)] = &[
    (
        "instance_without_owner.yml",
        include_str!("../../../content/checks/instance_without_owner.yml"),
    ),
    (
        "instance_without_environment.yml",
        include_str!("../../../content/checks/instance_without_environment.yml"),
    ),
    (
        "instance_outside_approved_locations.yml",
        include_str!("../../../content/checks/instance_outside_approved_locations.yml"),
    ),
];

/// What a check does with what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Its findings are kept and shown apart. They raise no alert.
    Test,
    Live,
    /// It does not run.
    Off,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    id: CheckId,
    version: u32,
    title: String,
    #[serde(default)]
    description: String,
    severity: Severity,
    #[serde(default)]
    when: When,
    require: Require,
}

/// The instances it asks about; what is left out does not matter. A
/// terminated instance is never asked about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct When {
    pub provider: Vec<Provider>,
    pub state: Vec<InstanceState>,
    pub os: Vec<OsFamily>,
}

/// What each of them must have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Require {
    /// Somebody named by the `assets` list or the `owner_tag`.
    Owner,
    /// The tag of `environment`, with any value.
    EnvironmentTag,
    /// A place in `approved_locations`.
    ApprovedLocation,
    /// A tag, which must be in `approved_tags`: others are never kept.
    Tag {
        name: String,
        /// The values allowed; none means any but an empty one.
        #[serde(default)]
        one_of: BTreeSet<String>,
    },
}

/// A check read from a file.
#[derive(Debug, Clone)]
pub struct FileCheck {
    pub def: CheckDef,
    pub description: String,
    /// Where the file came from: `bundled/<file>` or `pack/<pack>/<path>`.
    pub origin: String,
    pub when: When,
    pub require: Require,
    /// The setting of `[checks]` it cannot do without and that is not set.
    pub waits_for: Option<&'static str>,
    /// Fingerprint of what it asks for, settings included. It changes also
    /// when an author forgets to raise the version.
    pub definition: String,
}

/// A file that cannot be used.
#[derive(Debug, Clone, Serialize)]
pub struct Refused {
    pub origin: String,
    pub error: String,
}

/// Reads one file. Says what is wrong with it in a sentence.
fn parse(text: &str) -> Result<Text, String> {
    // By way of plain values, which refuse a key given twice, and let
    // `require` be written as a word or as one key.
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).map_err(|e| e.to_string())?;
    let v = serde_json::to_value(v).map_err(|e| e.to_string())?;
    let t: Text = serde_json::from_value(v).map_err(|e| e.to_string())?;
    let title = t.title.trim();
    if title.is_empty() || title.chars().count() > 120 || title.contains('\n') {
        return Err("title must be one line of 1 to 120 characters".into());
    }
    if t.description.chars().count() > 2000 {
        return Err("description is longer than 2000 characters".into());
    }
    if t.when.state.contains(&InstanceState::Terminated)
        || t.when.state.contains(&InstanceState::Unknown)
        || t.when.os.contains(&OsFamily::Unknown)
    {
        return Err("when: only states and systems an instance can be known to have".into());
    }
    if let Require::Tag { name, .. } = &t.require
        && name.trim().is_empty()
    {
        return Err("require: the tag needs a name".into());
    }
    if built_in(&t.id).is_some() {
        return Err(format!("{} is a built-in check", t.id));
    }
    Ok(t)
}

/// Whether a file is a check this version can use; for whoever builds a
/// pack.
pub fn check_text(text: &str) -> Result<(), String> {
    parse(text).map(|_| ())
}

impl FileCheck {
    fn new(origin: String, t: Text, cfg: &ChecksConfig) -> Self {
        let waits_for = match &t.require {
            Require::Owner if cfg.owner_tag.is_none() => Some("owner_tag"),
            Require::EnvironmentTag if cfg.environment.is_none() => Some("environment"),
            Require::ApprovedLocation if cfg.approved_locations.is_empty() => {
                Some("approved_locations")
            }
            Require::Tag { name, .. } if !cfg.kept_tags().contains(name) => Some("approved_tags"),
            _ => None,
        };
        let setting = match &t.require {
            Require::Owner => serde_json::json!(cfg.owner_tag),
            Require::EnvironmentTag => serde_json::json!(cfg.environment.as_ref().map(|e| &e.tag)),
            Require::ApprovedLocation => serde_json::json!(cfg.approved_locations),
            Require::Tag { .. } => serde_json::Value::Null,
        };
        let asked = serde_json::json!([t.when, t.require, setting]).to_string();
        Self {
            def: CheckDef {
                id: t.id,
                version: t.version,
                title: Cow::Owned(t.title.trim().into()),
                severity: t.severity,
                needs_agents: false,
                dimension: "file",
            },
            description: t.description.trim().into(),
            origin,
            when: t.when,
            require: t.require,
            waits_for,
            definition: hex::encode(&Sha256::digest(asked.as_bytes())[..8]),
        }
    }

    /// What it looked at, beside what is said of every instance.
    pub(crate) fn facts(&self, i: &Instance) -> Vec<Fact> {
        let mut out = vec![fact("location", &i.location)];
        if let Require::Tag { name, .. } = &self.require {
            let value = i.tags.get(name).map_or("(none)", |v| v);
            out.push(fact("tag", format!("{name}: {value}")));
        }
        out
    }

    /// What it says about an instance: outcome, reason code and sentence.
    /// `owner` is who the `assets` list names for it.
    pub(crate) fn look_at(
        &self,
        i: &Instance,
        owner: impl FnOnce() -> Option<String>,
        cfg: &ChecksConfig,
    ) -> (Outcome, &'static str, String) {
        use Outcome::*;
        let w = &self.when;
        let out = |o, code, text: &str| (o, code, text.to_string());
        if i.state == InstanceState::Terminated {
            return out(NotApplicable, "terminated", "The instance is terminated.");
        }
        // What is known to be outside settles it before what is not known.
        let known_state = i.state != InstanceState::Unknown;
        let known_os = i.os.family != OsFamily::Unknown;
        if (!w.provider.is_empty() && !w.provider.contains(&i.provider))
            || (!w.state.is_empty() && known_state && !w.state.contains(&i.state))
            || (!w.os.is_empty() && known_os && !w.os.contains(&i.os.family))
        {
            return out(
                NotApplicable,
                "not_asked_about",
                "The check does not ask about instances like this one.",
            );
        }
        if !w.state.is_empty() && !known_state {
            return out(
                Unknown,
                "state_unknown",
                "The inventory does not say whether it runs.",
            );
        }
        if !w.os.is_empty() && !known_os {
            return out(
                Unknown,
                "os_unknown",
                "The inventory does not say which operating system it runs.",
            );
        }
        let tag = |name: &str| i.tags.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
        match &self.require {
            Require::Owner => {
                let tagged = cfg.owner_tag.as_deref().and_then(tag).is_some();
                if tagged || owner().is_some_and(|o| !o.trim().is_empty()) {
                    out(Pass, "owner_known", "Somebody is named for it.")
                } else {
                    out(
                        Fail,
                        "owner_missing",
                        "Neither its owner tag nor the assets list names anybody for it.",
                    )
                }
            }
            Require::EnvironmentTag => match cfg.environment.as_ref().and_then(|e| tag(&e.tag)) {
                Some(_) => out(Pass, "environment_known", "It has an environment tag."),
                None => out(
                    Fail,
                    "environment_missing",
                    "It has no environment tag, so it is not known whether it is production.",
                ),
            },
            Require::ApprovedLocation => {
                let approved = cfg
                    .approved_locations
                    .iter()
                    .any(|a| within(&i.location, a));
                if approved {
                    out(Pass, "location_approved", "It is in an approved location.")
                } else {
                    (
                        Fail,
                        "location_not_approved",
                        format!("{} is not an approved location.", i.location),
                    )
                }
            }
            Require::Tag { name, one_of } => match tag(name) {
                None => (Fail, "tag_missing", format!("It has no {name} tag.")),
                Some(v) if !one_of.is_empty() && !one_of.contains(v) => (
                    Fail,
                    "tag_not_allowed",
                    format!("Its {name} tag is {v}, which is not an allowed value."),
                ),
                Some(_) => (Pass, "tag_given", format!("It has a {name} tag.")),
            },
        }
    }
}

/// Whether a region or zone is `approved`, or a zone of it: Google Cloud's
/// `europe-west1-b` is in `europe-west1`.
fn within(location: &str, approved: &str) -> bool {
    match location.strip_prefix(approved) {
        Some("") => true,
        Some(zone) => {
            let mut c = zone.chars();
            c.next() == Some('-')
                && c.next().is_some_and(|c| c.is_ascii_lowercase())
                && c.next().is_none()
        }
        None => false,
    }
}

/// Reads all files, given as (origin, text). One that cannot be used does
/// not keep the others out.
pub fn load(
    files: impl IntoIterator<Item = (String, String)>,
    cfg: &ChecksConfig,
) -> (Vec<FileCheck>, Vec<Refused>) {
    let (mut out, mut refused) = (Vec::<FileCheck>::new(), Vec::new());
    for (origin, text) in files {
        let read = parse(&text).and_then(|t| match out.iter().find(|o| o.def.id == t.id) {
            Some(other) => Err(format!("{} is already in {}", t.id, other.origin)),
            None => Ok(t),
        });
        match read {
            Ok(t) => out.push(FileCheck::new(origin, t, cfg)),
            Err(error) => refused.push(Refused { origin, error }),
        }
    }
    out.sort_by(|a, b| a.def.id.cmp(&b.def.id));
    (out, refused)
}
