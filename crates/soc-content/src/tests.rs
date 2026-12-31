use super::*;

fn sample_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let w = |p: &str, t: &str| {
        let f = d.path().join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, t).unwrap();
    };
    w("rules/linux/a.yml", "title: Rule A\nid: 1\n");
    w("rules/b.yml", "title: 'Rule B'\n");
    w("checks/c.yml", "title: Check C\n");
    w("mappings.yml", "sources: []\n");
    w("parsers/x.vrl", ". = .\n");
    w("replays/r1/events.jsonl", "{}\n");
    w("README.md", "pack\n");
    w("notes.txt", "left out\n");
    w(".git/config", "left out\n");
    w("rules/.hidden.yml", "left out\n");
    d
}

#[test]
fn pack_round_trip_sign_verify_install_and_diff() {
    let d = sample_dir();
    let pack = Pack::from_dir(d.path(), "core", "1.0.0", "test").unwrap();
    assert_eq!(
        pack.files.keys().collect::<Vec<_>>(),
        [
            "README.md",
            "checks/c.yml",
            "mappings.yml",
            "parsers/x.vrl",
            "replays/r1/events.jsonl",
            "rules/b.yml",
            "rules/linux/a.yml"
        ]
    );
    assert_eq!(pack.file_name(), "core-1.0.0.socpack");
    let bytes = pack.encode().unwrap();
    assert_eq!(Pack::decode(&bytes).unwrap(), pack);

    let (secret, public) = keygen().unwrap();
    assert_eq!(public_key(&secret).unwrap(), public);
    let sig = sign(&bytes, &secret).unwrap();
    assert_eq!(
        verify(&bytes, &sig, std::slice::from_ref(&public)).unwrap(),
        public
    );
    // Untrusted key, changed pack, garbage.
    let (_, other) = keygen().unwrap();
    assert!(
        verify(&bytes, &sig, &[other])
            .unwrap_err()
            .to_string()
            .contains("not in")
    );
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(verify(&changed, &sig, std::slice::from_ref(&public)).is_err());
    assert!(verify(&bytes, "hello", std::slice::from_ref(&public)).is_err());
    let forged = sig.replace(&public, &B64.encode([7u8; 32]));
    assert!(verify(&bytes, &forged, std::slice::from_ref(&public)).is_err());

    let packs = tempfile::tempdir().unwrap();
    assert!(read_installed(packs.path(), "core").unwrap().is_none());
    let first = diff(&BTreeMap::new(), &pack);
    assert!(first.iter().all(|c| c.kind == ChangeKind::Added));
    assert_eq!(
        first
            .iter()
            .find(|c| c.path == "rules/b.yml")
            .unwrap()
            .title
            .as_deref(),
        Some("Rule B")
    );
    install(packs.path(), &pack, &bytes, &public).unwrap();
    let (meta, files) = read_installed(packs.path(), "core").unwrap().unwrap();
    assert_eq!(meta.version, "1.0.0");
    assert_eq!(meta.sha256, sha256_hex(&bytes));
    assert_eq!(files, pack.files);
    assert_eq!(
        installed_rules(packs.path())
            .unwrap()
            .iter()
            .map(|r| r.0.as_str())
            .collect::<Vec<_>>(),
        ["pack/core/rules/b.yml", "pack/core/rules/linux/a.yml"]
    );
    let checks = installed_checks(packs.path()).unwrap();
    let c = ("pack/core/checks/c.yml", "title: Check C\n");
    assert_eq!(checks, [(c.0.to_string(), c.1.to_string())]);
    assert_eq!(installed_mappings(packs.path()).unwrap().len(), 1);

    // Version 2: one rule changed, one removed, one added.
    let mut v2 = pack.clone();
    v2.version = "1.1.0".into();
    v2.files
        .insert("rules/b.yml".into(), "title: Rule B v2\n".into());
    v2.files.remove("rules/linux/a.yml");
    v2.files
        .insert("rules/c.yml".into(), "title: Rule C\n".into());
    let changes = diff(&files, &v2);
    let kinds: Vec<_> = changes.iter().map(|c| (c.path.as_str(), c.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("rules/b.yml", ChangeKind::Changed),
            ("rules/c.yml", ChangeKind::Added),
            ("rules/linux/a.yml", ChangeKind::Removed)
        ]
    );
    let b2 = v2.encode().unwrap();
    install(packs.path(), &v2, &b2, &public).unwrap();
    assert!(!packs.path().join("core/rules/linux/a.yml").exists());
    assert_eq!(list_installed(packs.path()).unwrap()[0].version, "1.1.0");
    assert!(!packs.path().join(".core.old").exists());
}

#[test]
fn hostile_packs_are_refused() {
    let base = Pack {
        format: FORMAT,
        name: "p".into(),
        version: "1".into(),
        created: Utc::now(),
        description: String::new(),
        files: BTreeMap::from([("rules/a.yml".to_string(), "x".to_string())]),
    };
    for bad in [
        "../x.yml",
        "rules/../../etc/passwd",
        "/etc/passwd",
        "rules//a.yml",
        "rules/.hidden",
        "bin/sh",
        "rules\\a.yml",
    ] {
        let mut p = base.clone();
        p.files.insert(bad.into(), "x".into());
        assert!(Pack::decode(&p.encode().unwrap()).is_err(), "{bad}");
    }
    for bad_name in ["../p", "", ".p", "a/b", "p q"] {
        let mut p = base.clone();
        p.name = bad_name.into();
        assert!(Pack::decode(&p.encode().unwrap()).is_err(), "{bad_name}");
    }
    let mut p = base.clone();
    p.format = 2;
    assert!(Pack::decode(&p.encode().unwrap()).is_err());
    assert!(Pack::decode(b"not gzip").is_err());
    // A gzip bomb stops at the limit instead of filling memory.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![b' '; 1 << 20];
    for _ in 0..(MAX_PACK_BYTES >> 20) + 2 {
        gz.write_all(&zeros).unwrap();
    }
    let bomb = gz.finish().unwrap();
    assert!(
        Pack::decode(&bomb)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
    // A folder without rules is not a pack.
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("mappings.yml"), "x").unwrap();
    assert!(Pack::from_dir(d.path(), "p", "1", "").is_err());
}

#[test]
fn an_install_cut_between_its_renames_is_put_back() {
    let d = sample_dir();
    let pack = Pack::from_dir(d.path(), "core", "1.0.0", "test").unwrap();
    let bytes = pack.encode().unwrap();
    let packs = tempfile::tempdir().unwrap();
    install(packs.path(), &pack, &bytes, "k").unwrap();
    // A crash after `core` was renamed away, before the new one arrived.
    std::fs::rename(packs.path().join("core"), packs.path().join(".core.old")).unwrap();
    let listed = list_installed(packs.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].version, "1.0.0");
    assert!(!packs.path().join(".core.old").exists());
    // The same gap seen by the next install keeps the old pack until the
    // new one is in place.
    std::fs::rename(packs.path().join("core"), packs.path().join(".core.old")).unwrap();
    let newer = Pack::from_dir(d.path(), "core", "1.1.0", "test").unwrap();
    install(packs.path(), &newer, &newer.encode().unwrap(), "k").unwrap();
    assert_eq!(list_installed(packs.path()).unwrap()[0].version, "1.1.0");
    // A stray `.x.old` beside a whole `x` is left for install to clear.
    recover(Path::new("/nonexistent/packs")).unwrap();
}

#[test]
fn versions_order_by_number() {
    use std::cmp::Ordering::*;
    assert_eq!(version_cmp("1.10.0", "1.9.0"), Greater);
    assert_eq!(version_cmp("v2", "1.99"), Greater);
    assert_eq!(version_cmp("1.0.0", "1.0.0"), Equal);
    assert_eq!(version_cmp("0.9.0", "1.0.0"), Less);
    assert_eq!(version_cmp("2026.12.19", "2026.12.2"), Greater);
    assert_eq!(version_cmp("1.0", "1.0.1"), Less);
    assert_eq!(version_cmp("2026-12-19", "2026-12-2"), Greater);
    assert_eq!(version_cmp("1.0.0+2", "1.0.0"), Greater);
}

/// A pre-release was taken for the newer version, so the release that
/// followed it counted as a step back.
#[test]
fn a_pre_release_comes_before_its_release() {
    use std::cmp::Ordering::*;
    let in_order = [
        "0.9.9",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-beta",
        "1.0.0-rc1",
        "1.0.0-rc2",
        "1.0.0-rc10",
        "1.0.0",
        "1.0.1-rc1",
        "1.0.1",
    ];
    for (i, a) in in_order.iter().enumerate() {
        for (j, b) in in_order.iter().enumerate() {
            assert_eq!(version_cmp(a, b), i.cmp(&j), "{a} and {b}");
        }
    }
    assert_eq!(version_cmp("v1.0.0-rc.1", "1.0.0-rc.1"), Equal);
}
