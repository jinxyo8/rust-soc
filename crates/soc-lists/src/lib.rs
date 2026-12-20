//! Named lists and lookup tables.
//!
//! A list is a small table: named columns and rows of text. Its first
//! column is its values, so a one-column list is a plain list (office
//! networks, admin accounts, scanner addresses) and a wider one is a lookup
//! table (an address with its site and owner).
//!
//! - Sigma rules use a list's values through the `expand` modifier
//!   (`src_ip|expand|cidr: '%office_nets%'`).
//! - Pipes add columns from a list with `| lookup <list> <column> as <field>`.
//!
//! Lists come from two places. `[[lists]]` in the config names a file (CSV
//! with a header row, a JSON array, or text with one value per line) or
//! gives values inline; those are read-only on the web and are read again
//! when the file changes. Others are made in Settings or through the API
//! and kept in one JSON file. Every change bumps a version that the server
//! watches to translate Sigma rules again.

pub mod agents;
pub mod inventory;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Rows a list may hold.
pub const MAX_ROWS: usize = 100_000;
/// Columns a list may hold.
pub const MAX_COLUMNS: usize = 32;
/// Characters in one cell.
pub const MAX_CELL: usize = 1024;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ListError {
    #[error("{0}")]
    Invalid(String),
    #[error("the list {0} comes from the config file; change it there")]
    ReadOnly(String),
    #[error("could not save lists: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, ListError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(ListError::Invalid(msg.into()))
}

/// Where a list comes from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Origin {
    /// Made in Settings or through the API.
    Api,
    /// `[[lists]]` in the config, from a file or inline values.
    Config { file: Option<PathBuf> },
}

/// A named table of text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct List {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub origin: Origin,
    pub updated: DateTime<Utc>,
    #[serde(default)]
    pub updated_by: Option<String>,
}

impl List {
    /// The first column's values, without empty cells and repeats.
    pub fn values(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        self.rows
            .iter()
            .filter_map(|r| r.first())
            .filter(|v| !v.is_empty() && seen.insert(v.to_lowercase()))
            .cloned()
            .collect()
    }

    pub fn summary(&self) -> ListSummary {
        ListSummary {
            name: self.name.clone(),
            description: self.description.clone(),
            columns: self.columns.clone(),
            rows: self.rows.len(),
            origin: self.origin.clone(),
            updated: self.updated,
            updated_by: self.updated_by.clone(),
        }
    }
}

/// A list without its rows, for listings.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ListSummary {
    pub name: String,
    pub description: String,
    pub columns: Vec<String>,
    pub rows: usize,
    pub origin: Origin,
    pub updated: DateTime<Utc>,
    pub updated_by: Option<String>,
}

/// `[[lists]]` in the config: a file or inline values.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// CSV with a header row (`.csv`), a JSON array of values or objects
    /// (`.json`), or one value per line with `#` comments (anything else).
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Values given inline, as a one-column list named `value`.
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

/// `[a-z][a-z0-9_]*`, at most 64 characters: list names appear in Sigma
/// placeholders and pipe commands.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        invalid(format!(
            "{name:?} is not a list name; use lowercase letters, digits and _, starting with a letter"
        ))
    }
}

/// Checks columns and rows: names usable in SQL, no repeats, every row as
/// wide as the header, limits kept. Cells are trimmed.
pub fn check_table(columns: &[String], rows: &mut [Vec<String>]) -> Result<()> {
    if columns.is_empty() {
        return invalid("a list needs at least one column");
    }
    if columns.len() > MAX_COLUMNS {
        return invalid(format!("a list has at most {MAX_COLUMNS} columns"));
    }
    let mut seen = BTreeSet::new();
    for c in columns {
        let ok = !c.is_empty()
            && c.len() <= 64
            && c.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && c.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok {
            return invalid(format!(
                "column {c:?} is not a valid name; use letters, digits and _"
            ));
        }
        if !seen.insert(c.to_lowercase()) {
            return invalid(format!("column {c:?} appears twice"));
        }
    }
    if rows.len() > MAX_ROWS {
        return invalid(format!("a list has at most {MAX_ROWS} rows"));
    }
    for (i, row) in rows.iter_mut().enumerate() {
        if row.len() != columns.len() {
            return invalid(format!(
                "row {} has {} cells; the header has {}",
                i + 1,
                row.len(),
                columns.len()
            ));
        }
        for cell in row.iter_mut() {
            let t = cell.trim();
            if t.chars().count() > MAX_CELL {
                return invalid(format!(
                    "row {} has a cell longer than {MAX_CELL} characters",
                    i + 1
                ));
            }
            if t.len() != cell.len() {
                *cell = t.to_string();
            }
        }
    }
    Ok(())
}

/// CSV with a header row.
pub fn parse_csv(text: &str) -> Result<(Vec<String>, Vec<Vec<String>>)> {
    let mut r = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .comment(Some(b'#'))
        .from_reader(text.as_bytes());
    let columns: Vec<String> = r
        .headers()
        .map_err(|e| ListError::Invalid(format!("CSV header: {e}")))?
        .iter()
        .map(|h| h.trim().to_string())
        .collect();
    let mut rows = Vec::new();
    for rec in r.records() {
        let rec = rec.map_err(|e| ListError::Invalid(format!("CSV: {e}")))?;
        if rec.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        rows.push(rec.iter().map(str::to_string).collect());
        if rows.len() > MAX_ROWS {
            return invalid(format!("a list has at most {MAX_ROWS} rows"));
        }
    }
    Ok((columns, rows))
}

/// A JSON object with its keys in file order.
struct Ordered(Vec<(String, serde_json::Value)>);

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<Ordered, A::Error> {
                let mut out = Vec::new();
                while let Some(kv) = m.next_entry::<String, serde_json::Value>()? {
                    out.push(kv);
                }
                Ok(Ordered(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// An item of a JSON list: an object or a plain value.
#[derive(Deserialize)]
#[serde(untagged)]
enum Item {
    Object(Ordered),
    Value(serde_json::Value),
}

/// A JSON array of values (one column, `value`) or of objects (columns in
/// the order keys first appear, so the first key is the lookup key;
/// missing keys are empty cells).
pub fn parse_json(text: &str) -> Result<(Vec<String>, Vec<Vec<String>>)> {
    let items: Vec<Item> = serde_json::from_str(text).map_err(|e| {
        ListError::Invalid(format!(
            "JSON lists are an array of values or of objects: {e}"
        ))
    })?;
    let cell = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::Bool(b) => Ok(b.to_string()),
        serde_json::Value::Null => Ok(String::new()),
        _ => invalid("JSON list cells must be text, numbers, booleans or null"),
    };
    if items.iter().all(|i| matches!(i, Item::Value(_))) {
        let rows = items
            .iter()
            .map(|i| match i {
                Item::Value(v) => cell(v).map(|c| vec![c]),
                Item::Object(_) => unreachable!("checked"),
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok((vec!["value".into()], rows));
    }
    let mut columns: Vec<String> = Vec::new();
    for i in &items {
        let Item::Object(o) = i else {
            return invalid("a JSON list mixes objects and plain values");
        };
        for (k, _) in &o.0 {
            if !columns.contains(k) {
                columns.push(k.clone());
            }
        }
    }
    let rows = items
        .iter()
        .map(|i| {
            let Item::Object(o) = i else {
                unreachable!("checked")
            };
            columns
                .iter()
                .map(|c| {
                    o.0.iter()
                        .find(|(k, _)| k == c)
                        .map_or(Ok(String::new()), |(_, v)| cell(v))
                })
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((columns, rows))
}

/// One value per line; blank lines and `#` comments are skipped.
pub fn parse_lines(text: &str) -> (Vec<String>, Vec<Vec<String>>) {
    let rows = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| vec![l.to_string()])
        .collect();
    (vec!["value".into()], rows)
}

/// A file's table, by extension.
pub fn read_file(path: &Path) -> Result<(Vec<String>, Vec<Vec<String>>)> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ListError::Invalid(format!("reading {}: {e}", path.display())))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "csv" => parse_csv(&text),
        "json" => parse_json(&text),
        _ => Ok(parse_lines(&text)),
    }
}

struct Inner {
    lists: BTreeMap<String, Arc<List>>,
    /// (list, problem) for config lists that could not be read.
    problems: Vec<(String, String)>,
    /// Modification times of config files, to read them again on change.
    mtimes: BTreeMap<PathBuf, Option<SystemTime>>,
}

/// The inventory and the list version it was read at.
type CachedInventory = Option<(u64, Arc<inventory::Inventory>)>;

/// Every list, shared. Clones share the same lists.
#[derive(Clone)]
pub struct ListStore {
    path: Option<PathBuf>,
    config: Arc<Vec<ListConfig>>,
    inner: Arc<RwLock<Inner>>,
    version: Arc<tokio::sync::watch::Sender<u64>>,
    /// The inventory read from the lists, with the version it was read at.
    inventory: Arc<std::sync::Mutex<CachedInventory>>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl ListStore {
    /// Lists from the config and from `path` (the API's file; `None` keeps
    /// API lists in memory only). A config list that cannot be read is left
    /// out and reported by [`problems`](Self::problems); a broken API file
    /// is an error.
    pub fn open(path: Option<&Path>, config: Vec<ListConfig>) -> Result<Self> {
        let mut lists = BTreeMap::new();
        if let Some(p) = path {
            match std::fs::read(p) {
                Ok(b) => {
                    let saved: Vec<List> = serde_json::from_slice(&b)
                        .map_err(|e| ListError::Io(format!("{}: {e}", p.display())))?;
                    for l in saved {
                        lists.insert(l.name.clone(), Arc::new(l));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ListError::Io(format!("{}: {e}", p.display()))),
            }
        }
        let store = Self {
            path: path.map(Path::to_path_buf),
            config: Arc::new(config),
            inner: Arc::new(RwLock::new(Inner {
                lists,
                problems: Vec::new(),
                mtimes: BTreeMap::new(),
            })),
            version: Arc::new(tokio::sync::watch::channel(0).0),
            inventory: Arc::default(),
        };
        store.load_config(true);
        Ok(store)
    }

    /// API lists kept in memory only, and no config lists.
    pub fn in_memory() -> Self {
        Self::open(None, Vec::new()).expect("nothing to read")
    }

    /// (Re)reads config lists; with `force` false only files whose
    /// modification time changed. Returns whether anything changed.
    fn load_config(&self, force: bool) -> bool {
        let mut g = self.inner.write().expect("lists lock");
        let mut changed = false;
        let mut problems = Vec::new();
        let mut names = BTreeSet::new();
        for c in self.config.iter() {
            let current = c.file.as_deref().map(mtime);
            if !force
                && let (Some(f), Some(m)) = (&c.file, &current)
                && g.mtimes.get(f) == Some(m)
            {
                names.insert(c.name.clone());
                if let Some((_, p)) = g.problems.iter().find(|(n, _)| *n == c.name) {
                    problems.push((c.name.clone(), p.clone()));
                }
                continue;
            }
            if let (Some(f), Some(m)) = (&c.file, current) {
                g.mtimes.insert(f.clone(), m);
            }
            let read = (|| {
                check_name(&c.name)?;
                if !names.insert(c.name.clone()) {
                    return invalid("another [[lists]] entry has this name");
                }
                let (columns, mut rows) = match (&c.file, &c.values) {
                    (Some(f), None) => read_file(f)?,
                    (None, Some(v)) => (
                        vec!["value".to_string()],
                        v.iter().map(|v| vec![v.clone()]).collect(),
                    ),
                    _ => return invalid("give either file or values"),
                };
                check_table(&columns, &mut rows)?;
                inventory::check(&c.name, &columns, &rows)?;
                Ok(List {
                    name: c.name.clone(),
                    description: c.description.clone(),
                    columns,
                    rows,
                    origin: Origin::Config {
                        file: c.file.clone(),
                    },
                    updated: Utc::now(),
                    updated_by: None,
                })
            })();
            match read {
                Ok(l) => {
                    let same = g.lists.get(&l.name).is_some_and(|old| {
                        old.columns == l.columns
                            && old.rows == l.rows
                            && old.description == l.description
                            && old.origin == l.origin
                    });
                    if !same {
                        changed = true;
                        g.lists.insert(l.name.clone(), Arc::new(l));
                    }
                }
                Err(e) => {
                    tracing::warn!(list = %c.name, error = %e, "list not loaded");
                    // A list whose file broke keeps its last good rows.
                    problems.push((c.name.clone(), e.to_string()));
                }
            }
        }
        if g.problems != problems {
            g.problems = problems;
        }
        drop(g);
        if changed {
            self.version.send_modify(|v| *v += 1);
        }
        changed
    }

    /// Reads config files again if they changed; true if a list changed.
    pub fn refresh_files(&self) -> bool {
        self.load_config(false)
    }

    fn is_config(&self, name: &str) -> bool {
        self.config.iter().any(|c| c.name == name)
    }

    pub fn get(&self, name: &str) -> Option<Arc<List>> {
        self.inner
            .read()
            .expect("lists lock")
            .lists
            .get(name)
            .cloned()
    }

    pub fn summaries(&self) -> Vec<ListSummary> {
        self.inner
            .read()
            .expect("lists lock")
            .lists
            .values()
            .map(|l| l.summary())
            .collect()
    }

    /// (list, problem) for config lists that could not be read.
    pub fn problems(&self) -> Vec<(String, String)> {
        self.inner.read().expect("lists lock").problems.clone()
    }

    /// Every list as it is now.
    pub fn snapshot(&self) -> BTreeMap<String, Arc<List>> {
        self.inner.read().expect("lists lock").lists.clone()
    }

    /// Each list's values, for Sigma's `expand`.
    pub fn values(&self) -> BTreeMap<String, Vec<String>> {
        self.inner
            .read()
            .expect("lists lock")
            .lists
            .iter()
            .map(|(n, l)| (n.clone(), l.values()))
            .collect()
    }

    /// The asset and identity inventory (the `assets` and `identities`
    /// lists), read again only after a change.
    pub fn inventory(&self) -> Arc<inventory::Inventory> {
        let v = *self.version.borrow();
        let mut g = self.inventory.lock().expect("inventory lock");
        if let Some((at, inv)) = g.as_ref()
            && *at == v
        {
            return inv.clone();
        }
        let inv = Arc::new(inventory::Inventory::from_lists(&self.snapshot()));
        *g = Some((v, inv.clone()));
        inv
    }

    /// Bumped on every change.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.version.subscribe()
    }

    /// Creates or replaces an API list.
    pub fn put(
        &self,
        name: &str,
        description: &str,
        columns: Vec<String>,
        mut rows: Vec<Vec<String>>,
        by: Option<&str>,
    ) -> Result<Arc<List>> {
        check_name(name)?;
        if self.is_config(name) {
            return Err(ListError::ReadOnly(name.into()));
        }
        if description.chars().count() > 500 {
            return invalid("a description has at most 500 characters");
        }
        check_table(&columns, &mut rows)?;
        inventory::check(name, &columns, &rows)?;
        let list = Arc::new(List {
            name: name.into(),
            description: description.trim().into(),
            columns,
            rows,
            origin: Origin::Api,
            updated: Utc::now(),
            updated_by: by.map(str::to_string),
        });
        let mut g = self.inner.write().expect("lists lock");
        let old = g.lists.insert(name.into(), list.clone());
        if let Err(e) = self.persist(&g.lists) {
            match old {
                Some(o) => g.lists.insert(name.into(), o),
                None => g.lists.remove(name),
            };
            return Err(e);
        }
        drop(g);
        self.version.send_modify(|v| *v += 1);
        Ok(list)
    }

    /// Deletes an API list; false if there was none.
    pub fn delete(&self, name: &str) -> Result<bool> {
        if self.is_config(name) {
            return Err(ListError::ReadOnly(name.into()));
        }
        let mut g = self.inner.write().expect("lists lock");
        let Some(old) = g.lists.remove(name) else {
            return Ok(false);
        };
        if let Err(e) = self.persist(&g.lists) {
            g.lists.insert(name.into(), old);
            return Err(e);
        }
        drop(g);
        self.version.send_modify(|v| *v += 1);
        Ok(true)
    }

    fn persist(&self, lists: &BTreeMap<String, Arc<List>>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let api: Vec<&List> = lists
            .values()
            .filter(|l| l.origin == Origin::Api)
            .map(|l| l.as_ref())
            .collect();
        (|| {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_extension("tmp");
            std::fs::write(
                &tmp,
                serde_json::to_vec(&api).map_err(std::io::Error::other)?,
            )?;
            std::fs::rename(tmp, path)
        })()
        .map_err(|e: std::io::Error| ListError::Io(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parsers_read_csv_json_and_lines() {
        let (c, r) =
            parse_csv("ip,site\n10.0.0.0/8, hq\n# note\n\n192.168.0.0/16,branch\n").unwrap();
        assert_eq!(c, s(&["ip", "site"]));
        assert_eq!(
            r,
            vec![s(&["10.0.0.0/8", " hq"]), s(&["192.168.0.0/16", "branch"])]
        );
        let (c, r) = parse_json(r#"["a", 1, true]"#).unwrap();
        assert_eq!(
            (c, r),
            (s(&["value"]), vec![s(&["a"]), s(&["1"]), s(&["true"])])
        );
        let (c, r) = parse_json(r#"[{"user":"a","team":"x"},{"user":"b","on":true}]"#).unwrap();
        assert_eq!(c, s(&["user", "team", "on"]));
        assert_eq!(r[1], s(&["b", "", "true"]));
        assert!(parse_json(r#"[{"a":1}, 2]"#).is_err());
        assert!(parse_json(r#"[[1]]"#).is_err());
        let (c, r) = parse_lines("# admins\nroot\n\n  admin  \n");
        assert_eq!((c, r), (s(&["value"]), vec![s(&["root"]), s(&["admin"])]));
    }

    #[test]
    fn tables_are_checked() {
        let mut rows = vec![s(&[" a ", "b"])];
        check_table(&s(&["x", "y"]), &mut rows).unwrap();
        assert_eq!(rows[0], s(&["a", "b"]));
        for (cols, rows, needle) in [
            (s(&[]), vec![], "at least one"),
            (s(&["a b"]), vec![], "not a valid name"),
            (s(&["a", "A"]), vec![], "twice"),
            (s(&["a"]), vec![s(&["1", "2"])], "row 1 has 2 cells"),
            (s(&["a"]), vec![vec!["x".repeat(MAX_CELL + 1)]], "longer"),
        ] {
            let mut rows = rows;
            let e = check_table(&cols, &mut rows).unwrap_err().to_string();
            assert!(e.contains(needle), "{needle}: {e}");
        }
        for bad in ["", "A", "1a", "a-b", &"a".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        check_name("office_nets_2").unwrap();
    }

    #[test]
    fn api_lists_persist_and_config_lists_are_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("admins.txt");
        std::fs::write(&file, "root\nadmin\nROOT\n").unwrap();
        let path = dir.path().join("lists.json");
        let config = vec![
            ListConfig {
                name: "admins".into(),
                description: "admin accounts".into(),
                file: Some(file.clone()),
                values: None,
            },
            ListConfig {
                name: "inline".into(),
                description: String::new(),
                file: None,
                values: Some(s(&["10.0.0.0/8"])),
            },
            ListConfig {
                name: "broken".into(),
                description: String::new(),
                file: Some(dir.path().join("missing.csv")),
                values: None,
            },
        ];
        let store = ListStore::open(Some(&path), config.clone()).unwrap();
        let mut rx = store.subscribe();
        assert_eq!(store.get("admins").unwrap().values(), s(&["root", "admin"]));
        assert_eq!(store.values()["inline"], s(&["10.0.0.0/8"]));
        assert_eq!(store.problems().len(), 1);
        assert_eq!(store.problems()[0].0, "broken");

        assert_eq!(
            store
                .put("admins", "", s(&["value"]), vec![], None)
                .unwrap_err(),
            ListError::ReadOnly("admins".into())
        );
        assert!(matches!(
            store.delete("inline"),
            Err(ListError::ReadOnly(_))
        ));
        store
            .put(
                "sites",
                "address to site",
                s(&["ip", "site"]),
                vec![s(&["10.1.2.3", "hq"])],
                Some("alice"),
            )
            .unwrap();
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        let again = ListStore::open(Some(&path), config.clone()).unwrap();
        let sites = again.get("sites").unwrap();
        assert_eq!(sites.rows, vec![s(&["10.1.2.3", "hq"])]);
        assert_eq!(sites.updated_by.as_deref(), Some("alice"));
        // Config lists are not written to the API file.
        let saved: Vec<List> = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.len(), 1);

        // A changed file is read again; an unchanged one is not.
        assert!(!store.refresh_files());
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, "root\nops\n").unwrap();
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert!(store.refresh_files());
        assert!(rx.has_changed().unwrap());
        assert_eq!(store.get("admins").unwrap().values(), s(&["root", "ops"]));

        assert!(store.delete("sites").unwrap());
        assert!(!store.delete("sites").unwrap());
        assert!(
            ListStore::open(Some(&path), config)
                .unwrap()
                .get("sites")
                .is_none()
        );
    }
}
