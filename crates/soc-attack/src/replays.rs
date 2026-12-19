//! What replays found per technique: "tested by replay" on the coverage
//! view (ADR 0036).
//!
//! `soc-server harness caldera` scores an emulation run and records, per
//! ATT&CK technique its steps used, how many steps ran and how many an
//! alert detected, in `coverage_replays.json` in the data folder. A later
//! run replaces the techniques it tested and keeps the others.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Matrix;

/// The latest replay of one technique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Replay {
    /// Steps of the technique that ran.
    pub steps: usize,
    /// Of those, steps an alert detected.
    pub detected: usize,
    /// Which run, such as `caldera:linux-discovery`.
    pub source: String,
    pub at: DateTime<Utc>,
}

/// The recorded replays by technique id; empty when the file is missing or
/// cannot be read.
pub fn read(path: &Path) -> BTreeMap<String, Replay> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Records one run's results, `(technique id, steps, detected)`, under the
/// ids the matrix knows now (a revoked id counts for its replacement;
/// unknown ids are dropped). Written atomically.
pub fn record(
    path: &Path,
    source: &str,
    at: DateTime<Utc>,
    results: &[(String, usize, usize)],
    matrix: &Matrix,
) -> std::io::Result<()> {
    let mut all = read(path);
    let mut this: BTreeMap<String, Replay> = BTreeMap::new();
    for (id, steps, detected) in results {
        let Some(t) = matrix.resolve(id) else {
            continue;
        };
        let e = this.entry(t.id.clone()).or_insert(Replay {
            steps: 0,
            detected: 0,
            source: source.to_string(),
            at,
        });
        e.steps += steps;
        e.detected += detected;
    }
    all.extend(this);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&all).map_err(std::io::Error::other)?,
    )?;
    std::fs::rename(tmp, path)
}
