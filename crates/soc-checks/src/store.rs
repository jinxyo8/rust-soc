//! What the checks remember: `checks/state.json` in the data folder, one
//! file per complete snapshot and one per run's report. Nothing here goes into the event store.
//!
//! The state file is replaced as a whole and synced, so a stop leaves the
//! state of before or after a run and never part of one. The other files are
//! written first and named by the state afterwards; one the state does not
//! name is a leftover and is removed at the next start.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::connector::ReadError;
use crate::evaluate::{Coverage, HidsStatus};
use crate::file::Mode;
use crate::finding::{CheckId, Finding, built_in};
use crate::matching::Confirmation;
use crate::model::{Instance, Snapshot};
use crate::run::Run;

/// Version of `state.json`. A newer one stops the server instead of being
/// read wrong. 2: a finding may be about a scope and name no asset. 3: an
/// asset may have a confirmed agent. 4: checks from files. An older file needs no change to be read
/// as the current one.
pub const STATE_SCHEMA: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub schema: u32,
    /// Oldest first.
    #[serde(default)]
    pub runs: Vec<Run>,
    /// Complete snapshots kept, by scope, oldest first.
    #[serde(default)]
    pub snapshots: BTreeMap<String, Vec<SnapshotRef>>,
    #[serde(default)]
    pub assets: BTreeMap<String, Asset>,
    /// Connectors an admin switched off.
    #[serde(default)]
    pub disabled: BTreeSet<String>,
    /// When each cloud scope was first read in full.
    #[serde(default)]
    pub baselines: BTreeMap<String, DateTime<Utc>>,
    /// The latest try at each scope, complete or not.
    #[serde(default)]
    pub attempts: BTreeMap<String, Attempt>,
    /// By cloud scope.
    #[serde(default)]
    pub coverage: BTreeMap<String, Coverage>,
    #[serde(default)]
    pub findings: BTreeMap<String, Finding>,
    /// Findings whose current occurrence has no alert yet. Saved with the
    /// findings and cleared once the alert is written, so a stop in between
    /// loses none.
    #[serde(default)]
    pub pending_alerts: BTreeSet<String>,
    /// How checks from files run, where somebody decided.
    #[serde(default)]
    pub modes: BTreeMap<CheckId, Mode>,
}

/// A check from a file starts in test mode; a built-in one is always live.
pub(crate) fn mode_in(modes: &BTreeMap<CheckId, Mode>, check: &CheckId) -> Mode {
    if built_in(check).is_some() {
        return Mode::Live;
    }
    modes.get(check).copied().unwrap_or(Mode::Test)
}

impl State {
    pub fn mode(&self, check: &CheckId) -> Mode {
        mode_in(&self.modes, check)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub run_id: String,
    pub at: DateTime<Utc>,
    /// None when the scope was read in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            runs: Vec::new(),
            snapshots: BTreeMap::new(),
            assets: BTreeMap::new(),
            disabled: BTreeSet::new(),
            baselines: BTreeMap::new(),
            attempts: BTreeMap::new(),
            coverage: BTreeMap::new(),
            findings: BTreeMap::new(),
            pending_alerts: BTreeSet::new(),
            modes: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotRef {
    pub run_id: String,
    pub observed_at: DateTime<Utc>,
    pub records: usize,
    #[serde(default)]
    pub synthetic: bool,
}

/// An instance as last seen in a complete snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub scope: String,
    pub instance: Instance,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub last_run: String,
    /// In the latest complete snapshot of its scope. An instance that is
    /// gone from it may be deleted, moved or hidden: only the provider's
    /// `terminated` state proves it was decommissioned.
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub synthetic: bool,
    /// It was in the first complete inventory of its scope.
    #[serde(default)]
    pub baseline: bool,
    /// An analyst's word that a new instance is expected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<Decision>,
    /// The public addresses it had when CLOUD-002 last passed or was
    /// accepted; none until it was first seen running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_public: Option<BTreeSet<String>>,
    /// Its HIDS coverage, from the last run that could compare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hids: Option<HidsStatus>,
    /// The agent an analyst said runs on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<Confirmation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub at: DateTime<Utc>,
    pub by: String,
    pub reason: String,
}

pub struct Store {
    dir: Option<PathBuf>,
    state: Mutex<State>,
}

/// A scope's folder name: scope ids hold slashes.
fn folder(scope: &str) -> String {
    hex::encode(&Sha256::digest(scope.as_bytes())[..12])
}

impl Store {
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        soc_files::private_folder(dir)?;
        let state = match std::fs::read(dir.join("state.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
            Ok(b) => {
                #[derive(Deserialize)]
                struct Version {
                    schema: u32,
                }
                let v: Version = serde_json::from_slice(&b).map_err(std::io::Error::other)?;
                if v.schema > STATE_SCHEMA {
                    return Err(std::io::Error::other(format!(
                        "checks/state.json has schema {}, and this version reads up to {STATE_SCHEMA}: \
                         start the newer version, or restore a backup from before the upgrade",
                        v.schema
                    )));
                }
                let mut s: State = serde_json::from_slice(&b).map_err(std::io::Error::other)?;
                // The next save writes what this version writes.
                s.schema = STATE_SCHEMA;
                s
            }
        };
        let s = Self {
            dir: Some(dir.to_path_buf()),
            state: Mutex::new(state),
        };
        s.remove_leftovers();
        Ok(s)
    }

    pub fn in_memory() -> Self {
        Self {
            dir: None,
            state: Mutex::default(),
        }
    }

    pub fn read<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.state.lock().expect("checks state lock"))
    }

    /// Changes the state and saves it; on an error nothing changes.
    pub fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> std::io::Result<R> {
        let mut g = self.state.lock().expect("checks state lock");
        let mut next = g.clone();
        let r = f(&mut next);
        if let Some(dir) = &self.dir {
            soc_files::replace(
                &dir.join("state.json"),
                &serde_json::to_vec(&next).map_err(std::io::Error::other)?,
            )?;
        }
        *g = next;
        Ok(r)
    }

    fn snapshot_path(&self, scope: &str, run_id: &str) -> Option<PathBuf> {
        Some(
            self.dir
                .as_ref()?
                .join("snapshots")
                .join(folder(scope))
                .join(format!("{run_id}.json")),
        )
    }

    pub fn write_snapshot(&self, s: &Snapshot) -> std::io::Result<()> {
        let Some(p) = self.snapshot_path(&s.scope, &s.run_id) else {
            return Ok(());
        };
        soc_files::replace(&p, &serde_json::to_vec(s).map_err(std::io::Error::other)?)
    }

    pub fn read_snapshot(&self, scope: &str, run_id: &str) -> std::io::Result<Snapshot> {
        let p = self
            .snapshot_path(scope, run_id)
            .ok_or(std::io::ErrorKind::NotFound)?;
        serde_json::from_slice(&std::fs::read(p)?).map_err(std::io::Error::other)
    }

    fn report_path(&self, run_id: &str) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        Some(dir.join("reports").join(format!("{run_id}.html")))
    }

    /// Writes a run's report and returns its SHA-256, which goes into the
    /// state; None when nothing is kept on disk.
    pub fn write_report(&self, run_id: &str, html: &str) -> std::io::Result<Option<String>> {
        let Some(p) = self.report_path(run_id) else {
            return Ok(None);
        };
        soc_files::replace(&p, html.as_bytes())?;
        Ok(Some(hex::encode(Sha256::digest(html))))
    }

    /// A run's report, if the file is the one that was written.
    pub fn read_report(&self, run_id: &str, sha256: &str) -> std::io::Result<String> {
        let p = (self.report_path(run_id)).ok_or(std::io::ErrorKind::NotFound)?;
        let html = std::fs::read(p)?;
        if hex::encode(Sha256::digest(&html)) != sha256 {
            return Err(std::io::Error::other(format!(
                "the report of run {run_id} is not the one the run wrote"
            )));
        }
        String::from_utf8(html).map_err(std::io::Error::other)
    }

    /// Removes snapshot and report files the state does not name. Best
    /// effort: a file left behind costs only space.
    pub fn remove_leftovers(&self) {
        let Some(dir) = &self.dir else { return };
        let named: BTreeSet<PathBuf> = self.read(|s| {
            let snapshots = s.snapshots.iter().flat_map(|(scope, refs)| {
                refs.iter()
                    .filter_map(|r| self.snapshot_path(scope, &r.run_id))
            });
            let kept = s.runs.iter().filter(|r| r.report.is_some());
            let reports = kept.filter_map(|r| self.report_path(&r.id));
            snapshots.chain(reports).collect()
        });
        let files = |d: PathBuf| std::fs::read_dir(d).into_iter().flatten().flatten();
        let snapshots = files(dir.join("snapshots")).flat_map(|d| files(d.path()));
        for f in snapshots.chain(files(dir.join("reports"))) {
            if !named.contains(&f.path())
                && let Err(e) = std::fs::remove_file(f.path())
            {
                tracing::warn!(error = %e, "removing an old snapshot or report");
            }
        }
    }
}
