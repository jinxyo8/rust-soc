use super::*;

const PW: &str = "correct horse battery";

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn code(secret: &str, now: DateTime<Utc>) -> String {
    totp::code_at(
        &totp::base32_decode(secret).unwrap(),
        totp::step(now.timestamp()),
    )
}

fn session(o: LoginOutcome) -> NewSession {
    match o {
        LoginOutcome::Session(s) => s,
        other => panic!("expected a session, got {other:?}"),
    }
}

fn challenge(o: LoginOutcome) -> String {
    match o {
        LoginOutcome::MfaRequired { challenge, .. } => challenge,
        other => panic!("expected an MFA challenge, got {other:?}"),
    }
}

/// A user with MFA set up; returns (service, secret, recovery codes).
fn with_mfa_user() -> (AuthService, String, Vec<String>) {
    let a = AuthService::in_memory(AuthOptions::default());
    a.create_user("alice", None, Role::Admin, PW).unwrap();
    let now = Utc::now();
    let s = session(a.login("alice", PW, now).unwrap());
    let setup = a.mfa_setup(&s.token).unwrap();
    let codes = a
        .mfa_confirm(&s.token, &code(&setup.secret, now), now)
        .unwrap();
    (a, setup.secret, codes)
}

#[test]
fn first_sign_in_allows_only_mfa_setup_then_unlocks() {
    let a = AuthService::in_memory(AuthOptions::default());
    a.create_user("Alice", Some("Alice A".into()), Role::Analyst, PW)
        .unwrap();
    let now = Utc::now();
    let s = session(a.login("ALICE ", PW, now).unwrap());
    assert!(s.mfa_setup_required);
    assert!(!a.authenticate(&s.token, now).unwrap().mfa_ok);

    let setup = a.mfa_setup(&s.token).unwrap();
    assert!(setup.otpauth_uri.contains("rust-soc:alice"));
    assert_eq!(
        a.mfa_confirm(&s.token, "000000", now),
        Err(AuthError::InvalidCode)
    );
    let codes = a
        .mfa_confirm(&s.token, &code(&setup.secret, now), now)
        .unwrap();
    assert_eq!(codes.len(), 10);
    assert!(a.authenticate(&s.token, now).unwrap().mfa_ok);
    assert!(a.list_users()[0].mfa_enabled);
}

#[test]
fn mfa_sign_in_and_replay_protection() {
    let (a, secret, _) = with_mfa_user();
    // Next 30-second step, so the code used at setup is not the one tried here.
    let now = Utc::now() + Duration::seconds(30);
    let ch = challenge(a.login("alice", PW, now).unwrap());
    let c = code(&secret, now);
    let s = a.verify_mfa(&ch, &c, now).unwrap();
    assert!(!s.mfa_setup_required);
    assert!(a.authenticate(&s.token, now).unwrap().mfa_ok);
    // The challenge is spent, and the same code cannot be used again.
    assert_eq!(
        a.verify_mfa(&ch, &c, now).unwrap_err(),
        AuthError::ChallengeExpired
    );
    let ch2 = challenge(a.login("alice", PW, now).unwrap());
    assert_eq!(
        a.verify_mfa(&ch2, &c, now).unwrap_err(),
        AuthError::InvalidCode
    );
}

#[test]
fn recovery_codes_work_once() {
    let (a, _, codes) = with_mfa_user();
    let now = Utc::now();
    let ch = challenge(a.login("alice", PW, now).unwrap());
    a.verify_mfa(&ch, &codes[0].to_uppercase(), now).unwrap();
    let ch = challenge(a.login("alice", PW, now).unwrap());
    assert_eq!(
        a.verify_mfa(&ch, &codes[0], now).unwrap_err(),
        AuthError::InvalidCode
    );
    assert_eq!(a.list_users()[0].recovery_codes_left, 9);
}

#[test]
fn challenges_expire_and_limit_tries() {
    let (a, secret, _) = with_mfa_user();
    let now = Utc::now();
    let ch = challenge(a.login("alice", PW, now).unwrap());
    let late = now + Duration::minutes(6);
    assert_eq!(
        a.verify_mfa(&ch, &code(&secret, late), late).unwrap_err(),
        AuthError::ChallengeExpired
    );

    let ch = challenge(a.login("alice", PW, now).unwrap());
    for _ in 0..4 {
        assert_eq!(
            a.verify_mfa(&ch, "111111", now).unwrap_err(),
            AuthError::InvalidCode
        );
    }
    // Wrong codes count toward the lockout too (4 here + 1 below = 5).
    assert_eq!(
        a.verify_mfa(&ch, "111111", now).unwrap_err(),
        AuthError::InvalidCode
    );
    assert!(matches!(
        a.login("alice", PW, now),
        Err(AuthError::Locked(_))
    ));
}

#[test]
fn lockout_after_failed_passwords_and_same_error_for_unknown_users() {
    let a = AuthService::in_memory(AuthOptions::default());
    a.create_user("bob", None, Role::Viewer, PW).unwrap();
    let now = t("2026-11-27T04:00:00Z");
    assert_eq!(
        a.login("nobody", PW, now).unwrap_err(),
        AuthError::InvalidCredentials
    );
    for _ in 0..5 {
        assert_eq!(
            a.login("bob", "wrong password!!", now).unwrap_err(),
            AuthError::InvalidCredentials
        );
    }
    // Locked even with the right password, until the lockout ends.
    assert!(matches!(a.login("bob", PW, now), Err(AuthError::Locked(_))));
    let later = now + Duration::minutes(16);
    assert!(a.login("bob", PW, later).is_ok());
}

#[test]
fn sessions_expire_when_idle_or_too_old_and_end_on_logout() {
    let opts = AuthOptions {
        require_mfa: false,
        ..Default::default()
    };
    let a = AuthService::in_memory(opts);
    a.create_user("carol", None, Role::Viewer, PW).unwrap();
    let now = t("2026-11-27T04:00:00Z");
    let s = session(a.login("carol", PW, now).unwrap());
    assert!(a.authenticate(&s.token, now + Duration::hours(7)).is_some());
    // Activity at +7h keeps it alive at +14h; nothing since then ends it at +22h.
    assert!(
        a.authenticate(&s.token, now + Duration::hours(14))
            .is_some()
    );
    assert!(
        a.authenticate(&s.token, now + Duration::hours(22))
            .is_none()
    );

    let s = session(a.login("carol", PW, now).unwrap());
    for h in (4..=20).step_by(4) {
        assert!(a.authenticate(&s.token, now + Duration::hours(h)).is_some());
    }
    // Active all along, but past the 24-hour maximum.
    assert!(
        a.authenticate(&s.token, now + Duration::hours(24))
            .is_none()
    );

    let s = session(a.login("carol", PW, now).unwrap());
    a.logout(&s.token).unwrap();
    assert!(a.authenticate(&s.token, now).is_none());
    assert!(a.authenticate("not-a-token", now).is_none());
}

#[test]
fn disabled_users_cannot_sign_in_and_lose_sessions() {
    let a = AuthService::in_memory(AuthOptions {
        require_mfa: false,
        ..Default::default()
    });
    a.create_user("root", None, Role::Admin, PW).unwrap();
    let u = a.create_user("dave", None, Role::Analyst, PW).unwrap();
    let now = Utc::now();
    let s = session(a.login("dave", PW, now).unwrap());
    a.update_user(&u.id, None, None, Some(true)).unwrap();
    assert!(a.authenticate(&s.token, now).is_none());
    assert_eq!(
        a.login("dave", PW, now).unwrap_err(),
        AuthError::InvalidCredentials
    );
}

#[test]
fn at_least_one_enabled_admin_remains() {
    let a = AuthService::in_memory(AuthOptions::default());
    let root = a.create_user("root", None, Role::Admin, PW).unwrap();
    assert!(matches!(
        a.update_user(&root.id, Some(Role::Viewer), None, None),
        Err(AuthError::Invalid(_))
    ));
    assert!(matches!(
        a.update_user(&root.id, None, None, Some(true)),
        Err(AuthError::Invalid(_))
    ));
    assert!(matches!(
        a.delete_user(&root.id),
        Err(AuthError::Invalid(_))
    ));
    // Unchanged after the refused changes.
    assert_eq!(a.get_user(&root.id).unwrap().role, Role::Admin);
    // Without any admin yet, other users can still be changed.
    let b = AuthService::in_memory(AuthOptions::default());
    let v = b.create_user("viewer1", None, Role::Viewer, PW).unwrap();
    assert!(
        b.update_user(&v.id, Some(Role::Analyst), None, None)
            .is_ok()
    );
    assert!(b.delete_user(&v.id).is_ok());

    let other = a.create_user("root2", None, Role::Admin, PW).unwrap();
    a.delete_user(&root.id).unwrap();
    assert_eq!(a.list_users(), vec![a.get_user(&other.id).unwrap()]);
}

#[test]
fn policy_and_duplicates() {
    let a = AuthService::in_memory(AuthOptions::default());
    assert!(matches!(
        a.create_user("x", None, Role::Viewer, PW),
        Err(AuthError::Invalid(_))
    ));
    assert!(matches!(
        a.create_user("eve", None, Role::Viewer, "short"),
        Err(AuthError::Invalid(_))
    ));
    assert!(matches!(
        a.create_user("bad name", None, Role::Viewer, PW),
        Err(AuthError::Invalid(_))
    ));
    a.create_user("eve", None, Role::Viewer, PW).unwrap();
    assert_eq!(
        a.create_user("EVE", None, Role::Viewer, PW).unwrap_err(),
        AuthError::Exists("eve".into())
    );
}

#[test]
fn password_change_keeps_this_session_and_ends_others() {
    let a = AuthService::in_memory(AuthOptions {
        require_mfa: false,
        ..Default::default()
    });
    a.create_user("fay", None, Role::Viewer, PW).unwrap();
    let now = Utc::now();
    let s1 = session(a.login("fay", PW, now).unwrap());
    let s2 = session(a.login("fay", PW, now).unwrap());
    assert_eq!(
        a.change_password(&s1.token, "wrong current pw", "a brand new passphrase"),
        Err(AuthError::InvalidCredentials)
    );
    a.change_password(&s1.token, PW, "a brand new passphrase")
        .unwrap();
    assert!(a.authenticate(&s1.token, now).is_some());
    assert!(a.authenticate(&s2.token, now).is_none());
    assert!(a.login("fay", PW, now).is_err());
    assert!(a.login("fay", "a brand new passphrase", now).is_ok());
}

#[test]
fn admin_mfa_reset_requires_setup_again() {
    let (a, _, _) = with_mfa_user();
    let id = a.list_users()[0].id.clone();
    a.reset_mfa(&id).unwrap();
    let s = session(a.login("alice", PW, Utc::now()).unwrap());
    assert!(s.mfa_setup_required);
}

#[test]
fn persists_privately_and_stores_no_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("users.json");
    let a = AuthService::open(
        &p,
        AuthOptions {
            require_mfa: false,
            ..Default::default()
        },
    )
    .unwrap();
    a.create_user("gus", None, Role::Viewer, PW).unwrap();
    let s = session(a.login("gus", PW, Utc::now()).unwrap());

    let text = std::fs::read_to_string(&p).unwrap();
    assert!(
        !text.contains(&s.token),
        "session tokens are stored only as hashes"
    );
    assert!(!text.contains(PW));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let again = AuthService::open(
        &p,
        AuthOptions {
            require_mfa: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        again.authenticate(&s.token, Utc::now()).is_some(),
        "sessions survive a restart"
    );
}

#[test]
fn totp_secrets_are_encrypted_at_rest_and_old_ones_migrate() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("users.json");
    let cipher = Arc::new(Cipher::from_key([9; 32]));

    // A user enrolled by a version without encryption.
    let old = AuthService::open(&p, AuthOptions::default()).unwrap();
    old.create_user("hal", None, Role::Admin, PW).unwrap();
    let now = Utc::now();
    let s = session(old.login("hal", PW, now).unwrap());
    let secret = old.mfa_setup(&s.token).unwrap().secret;
    old.mfa_confirm(&s.token, &code(&secret, now), now).unwrap();
    assert!(std::fs::read_to_string(&p).unwrap().contains(&secret));

    // Opening with a key encrypts it on disk; sign-in still works.
    let a = AuthService::open(&p, AuthOptions::default())
        .unwrap()
        .with_cipher(cipher.clone())
        .unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(
        !text.contains(&secret),
        "TOTP secret must not be stored in plain text"
    );
    assert!(text.contains("enc:v1:"));
    let later = now + Duration::seconds(30);
    let ch = challenge(a.login("hal", PW, later).unwrap());
    a.verify_mfa(&ch, &code(&secret, later), later).unwrap();

    // New enrollments are encrypted from the start.
    a.create_user("ivy", None, Role::Viewer, PW).unwrap();
    let s = session(a.login("ivy", PW, now).unwrap());
    let ivy_secret = a.mfa_setup(&s.token).unwrap().secret;
    assert!(!std::fs::read_to_string(&p).unwrap().contains(&ivy_secret));
    a.mfa_confirm(&s.token, &code(&ivy_secret, now), now)
        .unwrap();
    assert!(!std::fs::read_to_string(&p).unwrap().contains(&ivy_secret));

    // Without the key, encrypted secrets cannot be used: sign-in fails closed.
    let no_key = AuthService::open(&p, AuthOptions::default()).unwrap();
    let ch = challenge(no_key.login("hal", PW, later).unwrap());
    assert!(
        no_key
            .verify_mfa(&ch, &code(&secret, later), later)
            .is_err()
    );
}
