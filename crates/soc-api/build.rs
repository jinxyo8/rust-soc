//! Finds the commit this build is made from and hands it to the crate as
//! `SOC_BUILD_COMMIT`, empty when nothing says.
//!
//! The variable of that name wins. Otherwise the small files that name the
//! checked-out commit are read (`.git/HEAD` and the branch it points to), so
//! no git program is needed and `.dockerignore` lets just those files into an
//! image build. Changes that are not committed are not noticed. A linked
//! worktree keeps these files elsewhere: set the variable there.
//! 找出本次建置所用的提交，並以 `SOC_BUILD_COMMIT` 交給程式；無從得知時為空。
//! 優先使用同名環境變數；否則讀取記錄目前提交的小檔案（`.git/HEAD` 與其指向的分支），
//! 因此不需要 git 程式，`.dockerignore` 也只讓這幾個檔案進入映像建置。
//! 不會察覺尚未提交的變更。linked worktree 的這些檔案位於別處，請改設此變數。

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SOC_BUILD_COMMIT");
    let git = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.git");
    // Only what exists: a missing path would run this again at every build.
    for f in ["HEAD", "packed-refs", "refs/heads"] {
        let p = git.join(f);
        if p.exists() {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }
    let given = std::env::var("SOC_BUILD_COMMIT").unwrap_or_default();
    let commit = if given.trim().is_empty() {
        checked_out(&git)
    } else {
        let id = commit_id(&given);
        if id.is_none() {
            println!("cargo:warning=SOC_BUILD_COMMIT is not a full commit id; showing unknown");
        }
        id
    };
    println!(
        "cargo:rustc-env=SOC_BUILD_COMMIT={}",
        commit.unwrap_or_default()
    );
}

/// The commit `HEAD` stands for, directly or through a branch.
fn checked_out(git: &Path) -> Option<String> {
    let read = |f: &str| std::fs::read_to_string(git.join(f)).ok();
    let head = read("HEAD")?;
    let Some(branch) = head.trim().strip_prefix("ref: ") else {
        return commit_id(&head);
    };
    if !branch.starts_with("refs/heads/") || branch.contains("..") {
        return None;
    }
    if let Some(id) = read(branch) {
        return commit_id(&id);
    }
    read("packed-refs")?.lines().find_map(|l| {
        let (id, name) = l.split_once(' ')?;
        (name == branch).then(|| commit_id(id))?
    })
}

/// A full SHA-1 or SHA-256 commit id, in lower case.
fn commit_id(s: &str) -> Option<String> {
    let s = s.trim();
    (matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| s.to_ascii_lowercase())
}
