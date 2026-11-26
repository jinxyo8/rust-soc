//! Saved searches. Each one stores checked SQL, never a natural-language
//! question, so it returns the same kind of result every time.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSearch {
    pub id: String,
    pub name: String,
    pub sql: String,
    pub description: Option<String>,
    pub created: String,
}

/// Saved searches in one JSON file, replaced atomically on change.
#[derive(Clone)]
pub struct SavedSearches {
    path: Option<PathBuf>,
    items: Arc<Mutex<Vec<SavedSearch>>>,
}

impl SavedSearches {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let items = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            items: Arc::new(Mutex::new(items)),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            items: Arc::default(),
        }
    }

    pub fn list(&self) -> Vec<SavedSearch> {
        self.items.lock().expect("saved lock").clone()
    }

    pub fn add(
        &self,
        name: &str,
        sql: &str,
        description: Option<String>,
    ) -> std::io::Result<SavedSearch> {
        let s = SavedSearch {
            id: uuid::Uuid::now_v7().to_string(),
            name: name.to_string(),
            sql: sql.to_string(),
            description,
            created: chrono::Utc::now().to_rfc3339(),
        };
        let mut g = self.items.lock().expect("saved lock");
        g.push(s.clone());
        self.persist(&g)?;
        Ok(s)
    }

    pub fn remove(&self, id: &str) -> std::io::Result<bool> {
        let mut g = self.items.lock().expect("saved lock");
        let before = g.len();
        g.retain(|s| s.id != id);
        let removed = g.len() != before;
        if removed {
            self.persist(&g)?;
        }
        Ok(removed)
    }

    fn persist(&self, items: &[SavedSearch]) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(items).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("saved.json");
        let s = SavedSearches::open(&p).unwrap();
        let a = s.add("keys", "SELECT 1", None).unwrap();
        let s = SavedSearches::open(&p).unwrap();
        assert_eq!(s.list(), vec![a.clone()]);
        assert!(s.remove(&a.id).unwrap());
        assert!(!s.remove(&a.id).unwrap());
        assert!(SavedSearches::open(&p).unwrap().list().is_empty());
    }
}
