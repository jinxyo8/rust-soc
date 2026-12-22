//! Writes the files the server keeps for itself (rules, cases, alerts,
//! audit log): only the server's user can read them, a crash leaves the old
//! content or the new and never part of either, and a log stops growing.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Replaces `path` with `bytes`, creating its folder when missing. The bytes
/// are on the disk before the old content goes: a rename alone can reach
/// the disk first, and a power cut in between leaves an empty file.
///
/// Uses one temporary name per path, so writers of the same path must take
/// turns, as the stores built on it do.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    // Not into a file that is there already: a leftover of a crash, or
    // something put there to be written to.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let written = private(OpenOptions::new().write(true).create_new(true))
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written?;
    sync_folder(path);
    Ok(())
}

/// Opens `path` for appending, creating it and its folder when missing.
pub fn append(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    private(OpenOptions::new().create(true).append(true)).open(path)
}

/// Moves `path` aside once it is larger than `max_bytes`: to `path.1`, what
/// was there to `path.2` and so on, keeping `keep` old files. Returns whether
/// it did.
pub fn rotate(path: &Path, max_bytes: u64, keep: u32) -> io::Result<bool> {
    if fs::metadata(path).map_or(0, |m| m.len()) <= max_bytes {
        return Ok(false);
    }
    let old = |n: u32| {
        let mut p = path.as_os_str().to_owned();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    };
    for n in (1..keep.max(1)).rev() {
        match fs::rename(old(n), old(n + 1)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    fs::rename(path, old(1))?;
    Ok(true)
}

/// Makes the folder `dir` when missing, for the server's user only. One that
/// is there loses the access other users have, and keeps what it gives the
/// owner and group (a backup job, say).
pub fn private_folder(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            return fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir);
        }
        let mode = fs::metadata(dir)?.permissions().mode();
        if mode & 0o007 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode & 0o7770))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

/// New files are readable and writable by their owner only.
fn private(o: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Makes a rename last through a power cut. Best effort: some file systems
/// cannot sync a folder, and the rename has happened.
fn sync_folder(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn replaces_whole_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/rules.json");
        replace(&p, b"one").unwrap();
        // Left by a crash.
        fs::write(dir.path().join("sub/rules.json.tmp"), "half").unwrap();
        replace(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        assert_eq!(mode(&p), 0o600);
        // On an error the old content stays, and no temporary file.
        let blocked = dir.path().join("sub/dir");
        fs::create_dir_all(blocked.join("x")).unwrap();
        assert!(replace(&blocked, b"no").is_err());
        assert!(blocked.join("x").exists());
        assert!(!dir.path().join("sub/dir.tmp").exists());
    }

    #[test]
    fn a_log_keeps_a_few_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        for n in 0..6 {
            rotate(&p, 5, 2).unwrap();
            writeln!(append(&p).unwrap(), "line {n}").unwrap();
        }
        let read = |s: &str| fs::read_to_string(dir.path().join(s)).unwrap();
        assert_eq!(read("audit.jsonl"), "line 5\n");
        assert_eq!(read("audit.jsonl.1"), "line 4\n");
        assert_eq!(read("audit.jsonl.2"), "line 3\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
        assert!(!rotate(&p, 100, 2).unwrap());
        #[cfg(unix)]
        assert_eq!(mode(&p), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn other_users_lose_access_to_a_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("data/soc");
        private_folder(&new).unwrap();
        assert_eq!(mode(&new), 0o700);
        fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).unwrap();
        private_folder(&new).unwrap();
        assert_eq!(mode(&new), 0o750);
    }
}
