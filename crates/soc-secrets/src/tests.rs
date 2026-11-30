use super::*;

fn cipher(byte: u8) -> Arc<Cipher> {
    Arc::new(Cipher::from_key([byte; 32]))
}

#[test]
fn round_trip_with_fresh_nonces() {
    let c = cipher(1);
    let a = c.encrypt("db_password", "hunter2-hunter2");
    let b = c.encrypt("db_password", "hunter2-hunter2");
    assert_ne!(a, b, "every encryption uses a new nonce");
    assert!(Cipher::is_sealed(&a));
    assert!(!a.contains("hunter2"));
    assert_eq!(c.decrypt("db_password", &a).unwrap(), "hunter2-hunter2");
}

#[test]
fn values_are_bound_to_their_name_and_key() {
    let c = cipher(1);
    let sealed = c.encrypt("smtp_password", "s3cret");
    // Moved to another name: refused.
    assert!(c.decrypt("webhook_secret", &sealed).is_err());
    // Another key: refused.
    assert!(cipher(2).decrypt("smtp_password", &sealed).is_err());
    // Any flipped byte: refused.
    let mut bytes = sealed.clone().into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
    assert!(
        c.decrypt("smtp_password", &String::from_utf8(bytes).unwrap())
            .is_err()
    );
    assert!(c.decrypt("smtp_password", "enc:v1:00").is_err());
    assert!(c.decrypt("smtp_password", "plain").is_err());
}

#[test]
fn store_persists_encrypted_and_private() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("secrets.json");
    let s = SecretStore::open(&p, cipher(7)).unwrap();
    s.set("SOC_M365_CLIENT_SECRET", "very-secret-value")
        .unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(!text.contains("very-secret-value"));
    assert!(
        text.contains("SOC_M365_CLIENT_SECRET"),
        "names are not secret"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let again = SecretStore::open(&p, cipher(7)).unwrap();
    assert_eq!(
        again.get("SOC_M365_CLIENT_SECRET").as_deref(),
        Some("very-secret-value")
    );
    assert_eq!(again.list()[0].name, "SOC_M365_CLIENT_SECRET");

    // Opening with another key fails clearly instead of returning garbage.
    let e = SecretStore::open(&p, cipher(8)).err().unwrap();
    assert!(e.to_string().contains("different master key"), "{e}");
}

#[test]
fn set_replaces_keeps_created_and_delete_removes() {
    let s = SecretStore::in_memory(cipher(1));
    let first = s.set("a", "one").unwrap();
    let created = s.list()[0].created;
    assert_eq!(s.list()[0].updated, first, "set returns the time it stored");
    let second = s.set("a", "two").unwrap();
    assert_eq!(s.get("a").as_deref(), Some("two"));
    assert_eq!(s.list()[0].created, created);
    assert_eq!(s.list()[0].updated, second);
    assert!(second > first, "each write gets a later time");
    let times: Vec<_> = (0..50)
        .map(|i| s.set("a", &format!("v{i}")).unwrap())
        .collect();
    assert!(
        times.windows(2).all(|w| w[1] > w[0]),
        "even writes within one clock tick get increasing times"
    );
    assert!(s.delete("a").unwrap());
    assert!(!s.delete("a").unwrap());
    assert!(s.set("bad name", "x").is_err());
    assert!(s.set("ok", "").is_err());
}

#[test]
fn falls_back_to_environment_variables() {
    let s = SecretStore::in_memory(cipher(1));
    // SAFETY: test-only variable name.
    unsafe { std::env::set_var("SOC_TEST_SECRET_FALLBACK_1", "from-env") };
    assert_eq!(
        s.get("SOC_TEST_SECRET_FALLBACK_1").as_deref(),
        Some("from-env")
    );
    s.set("SOC_TEST_SECRET_FALLBACK_1", "from-store").unwrap();
    assert_eq!(
        s.get("SOC_TEST_SECRET_FALLBACK_1").as_deref(),
        Some("from-store"),
        "the store wins"
    );
    assert_eq!(s.get("SOC_TEST_SECRET_SURELY_UNSET"), None);
}

#[test]
fn key_from_env_hex_or_base64_and_key_file_created_once() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys/master.key");
    let src = KeySource {
        env: "SOC_TEST_MASTER_KEY_UNSET".into(),
        file: file.clone(),
        create: true,
    };
    let first = src.load().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        src.load().unwrap().key_id(),
        first.key_id(),
        "the file is reused, not replaced"
    );

    let no_create = KeySource {
        env: "SOC_TEST_MASTER_KEY_UNSET".into(),
        file: dir.path().join("missing.key"),
        create: false,
    };
    assert!(no_create.load().is_err());

    let hex_key = "11".repeat(32);
    let b64_key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    // SAFETY: test-only variable names.
    unsafe {
        std::env::set_var("SOC_TEST_MASTER_KEY_HEX", &hex_key);
        std::env::set_var("SOC_TEST_MASTER_KEY_B64", &b64_key);
        std::env::set_var("SOC_TEST_MASTER_KEY_BAD", "too short");
    }
    let from = |env: &str| {
        KeySource {
            env: env.into(),
            file: dir.path().join("unused.key"),
            create: false,
        }
        .load()
    };
    assert_eq!(
        from("SOC_TEST_MASTER_KEY_HEX").unwrap().key_id(),
        from("SOC_TEST_MASTER_KEY_B64").unwrap().key_id()
    );
    assert!(from("SOC_TEST_MASTER_KEY_BAD").is_err());
}
