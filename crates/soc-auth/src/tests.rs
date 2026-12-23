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
        a.change_password(
            &s1.token,
            "wrong current pw",
            "a brand new passphrase",
            false
        ),
        Err(AuthError::InvalidCredentials)
    );
    a.change_password(&s1.token, PW, "a brand new passphrase", false)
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

/// A key made on a stolen session does not outlive the reset that is meant
/// to end it; other users' keys are left alone.
#[test]
fn resets_revoke_the_users_api_keys() {
    let a = AuthService::in_memory(AuthOptions {
        require_mfa: false,
        ..Default::default()
    });
    let now = Utc::now();
    let ann = a.create_user("ann", None, Role::Analyst, PW).unwrap();
    let vic = a.create_user("vic", None, Role::Viewer, PW).unwrap();
    let key = |u: &User| a.create_key(&u.id, "k", Role::Viewer, 90, now).unwrap().key;
    let vics = key(&vic);

    let (k1, k2) = (key(&ann), key(&ann));
    assert_eq!(a.set_password(&ann.id, "a brand new passphrase"), Ok(2));
    assert!(a.authenticate(&k1, now).is_none());
    assert!(a.authenticate(&k2, now).is_none());

    let k = key(&ann);
    assert_eq!(a.reset_mfa(&ann.id), Ok(1));
    assert!(a.authenticate(&k, now).is_none());

    // A user's own change keeps them unless they ask.
    let s = session(a.login("ann", "a brand new passphrase", now).unwrap());
    let k = key(&ann);
    let change = |old: &str, new: &str, revoke| a.change_password(&s.token, old, new, revoke);
    assert_eq!(change("a brand new passphrase", PW, false), Ok(0));
    assert!(a.authenticate(&k, now).is_some());
    assert_eq!(change(PW, "yet another passphrase", true), Ok(1));
    assert!(a.authenticate(&k, now).is_none());
    assert!(a.authenticate(&vics, now).is_some());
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

// ---- personal API keys (ADR 0039) ----

#[test]
fn keys_act_as_their_owner_with_no_more_than_the_owners_role() {
    let a = AuthService::in_memory(AuthOptions {
        require_mfa: false,
        ..Default::default()
    });
    let now = t("2026-12-19T00:00:00Z");
    let ann = a.create_user("ann", None, Role::Analyst, PW).unwrap();
    let vic = a.create_user("vic", None, Role::Viewer, PW).unwrap();

    // A viewer cannot mint an analyst key; an analyst can mint a viewer key.
    assert!(matches!(
        a.create_key(&vic.id, "ci", Role::Analyst, 90, now),
        Err(AuthError::Invalid(_))
    ));
    let k = a.create_key(&ann.id, "ci", Role::Viewer, 90, now).unwrap();
    assert!(k.key.starts_with(KEY_PREFIX));
    let p = a.authenticate(&k.key, now).unwrap();
    assert_eq!((p.username.as_str(), p.role), ("ann", Role::Viewer));
    assert_eq!(p.key_id.as_deref(), Some(k.info.id.as_str()));
    assert!(p.mfa_ok);
    assert!(a.list_keys(Some(&ann.id), now)[0].last_used.is_some());
    assert!(a.list_keys(Some(&vic.id), now).is_empty());

    // An owner demoted below the key's role takes the key down with them.
    let full = a
        .create_key(&ann.id, "full", Role::Analyst, 90, now)
        .unwrap();
    a.update_user(&ann.id, Some(Role::Viewer), None, None)
        .unwrap();
    assert_eq!(a.authenticate(&full.key, now).unwrap().role, Role::Viewer);

    // A disabled owner's keys are refused; enabling them again restores them.
    a.update_user(&ann.id, None, None, Some(true)).unwrap();
    assert!(a.authenticate(&k.key, now).is_none());
    a.update_user(&ann.id, None, None, Some(false)).unwrap();
    assert!(a.authenticate(&k.key, now).is_some());

    // Expired, revoked and unknown keys are refused.
    assert!(a.authenticate(&k.key, now + Duration::days(91)).is_none());
    assert!(
        a.revoke_key(&k.info.id, Some(&vic.id)).is_err(),
        "not vic's key"
    );
    a.revoke_key(&k.info.id, Some(&ann.id)).unwrap();
    assert!(a.authenticate(&k.key, now).is_none());
    assert!(a.authenticate("socak_00", now).is_none());

    // Keys cannot change their owner's sign-in.
    assert!(
        a.change_password(&full.key, PW, "another long password", false)
            .is_err()
    );
    assert!(a.mfa_setup(&full.key).is_err());

    // Limits: a name, 1 to 365 days.
    assert!(a.create_key(&ann.id, " ", Role::Viewer, 90, now).is_err());
    assert!(a.create_key(&ann.id, "x", Role::Viewer, 366, now).is_err());
    assert!(a.create_key(&ann.id, "x", Role::Viewer, 0, now).is_err());

    // Deleting the user deletes their keys.
    a.delete_user(&ann.id).unwrap();
    assert!(a.authenticate(&full.key, now).is_none());
    assert!(a.list_keys(None, now).is_empty());
}

#[test]
fn keys_are_stored_as_hashes_and_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("users.json");
    let now = t("2026-12-19T00:00:00Z");
    let a = AuthService::open(&p, AuthOptions::default()).unwrap();
    let u = a.create_user("bo", None, Role::Admin, PW).unwrap();
    let k = a.create_key(&u.id, "mcp", Role::Viewer, 30, now).unwrap();
    assert!(!std::fs::read_to_string(&p).unwrap().contains(&k.key));
    let again = AuthService::open(&p, AuthOptions::default()).unwrap();
    assert_eq!(again.authenticate(&k.key, now).unwrap().username, "bo");
}

// ---- single sign-on (ADR 0039) ----

fn ident(sub: &str, name: &str) -> SsoIdentity {
    SsoIdentity {
        issuer: "https://idp.example".into(),
        subject: sub.into(),
        username: name.into(),
        display_name: Some("Dee Example".into()),
    }
}

#[test]
fn sso_users_are_created_on_first_sign_in_and_follow_their_groups() {
    let a = AuthService::in_memory(AuthOptions::default());
    let now = t("2026-12-19T00:00:00Z");
    let s = a
        .sso_sign_in(
            &ident("sub-1", "Dee@Corp.example"),
            Some(Role::Analyst),
            now,
        )
        .unwrap();
    assert!(!s.mfa_setup_required, "the provider did the MFA step");
    assert_eq!(s.user.username, "dee@corp.example");
    assert!(s.user.sso);
    let p = a.authenticate(&s.token, now).unwrap();
    assert_eq!((p.role, p.mfa_ok), (Role::Analyst, true));
    // No password: local sign-in and password resets are refused.
    assert!(a.login("dee@corp.example", "", now).is_err());
    assert!(a.set_password(&s.user.id, "a long new password").is_err());

    // The same provider account is the same user, with the role it has now.
    let s2 = a
        .sso_sign_in(
            &ident("sub-1", "renamed@corp.example"),
            Some(Role::Viewer),
            now,
        )
        .unwrap();
    assert_eq!(s2.user.id, s.user.id);
    assert_eq!(s2.user.role, Role::Viewer);
    let key = a
        .create_key(&s.user.id, "k", Role::Viewer, 30, now)
        .unwrap();

    // Groups that give no role: refused and disabled; sessions and keys stop.
    assert!(a.sso_sign_in(&ident("sub-1", "x"), None, now).is_err());
    assert!(a.get_user(&s.user.id).unwrap().disabled);
    assert!(a.authenticate(&s2.token, now).is_none());
    assert!(a.authenticate(&key.key, now).is_none());
    // A role again: enabled again.
    a.sso_sign_in(&ident("sub-1", "x"), Some(Role::Viewer), now)
        .unwrap();
    assert!(a.authenticate(&key.key, now).is_some());

    // An admin's disable is not undone by signing in.
    a.update_user(&s.user.id, None, None, Some(true)).unwrap();
    assert!(
        a.sso_sign_in(&ident("sub-1", "x"), Some(Role::Viewer), now)
            .is_err()
    );

    // The last enabled admin is refused, not disabled, when their groups
    // stop giving a role: a change at the provider cannot lock everyone out.
    let solo = AuthService::in_memory(AuthOptions::default());
    let boss = solo
        .sso_sign_in(&ident("sub-9", "boss@corp.example"), Some(Role::Admin), now)
        .unwrap();
    assert!(solo.sso_sign_in(&ident("sub-9", "x"), None, now).is_err());
    assert!(!solo.get_user(&boss.user.id).unwrap().disabled);

    // A provider account cannot take over a local user's name.
    a.create_user("ops@corp.example", None, Role::Admin, PW)
        .unwrap();
    assert!(matches!(
        a.sso_sign_in(&ident("sub-2", "ops@corp.example"), Some(Role::Admin), now),
        Err(AuthError::Exists(_))
    ));
    // Nor sign in with a password once local sign-in is off.
    let strict = AuthService::in_memory(AuthOptions {
        allow_local_login: false,
        require_mfa: false,
        ..Default::default()
    });
    strict.create_user("root", None, Role::Admin, PW).unwrap();
    assert_eq!(
        strict.login("root", PW, now).unwrap_err(),
        AuthError::InvalidCredentials
    );
}

#[test]
fn oidc_roles_come_from_the_role_claim() {
    let cfg: oidc::OidcConfig = serde_json::from_value(serde_json::json!({
        "issuer": "https://idp.example",
        "client_id": "soc",
        "redirect_url": "https://soc.example/api/v1/auth/oidc/callback",
        "admin_groups": ["soc-admins"],
        "analyst_groups": ["soc-analysts"],
    }))
    .unwrap();
    let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(cfg.role_for(&g(&["x", "soc-admins"])), Some(Role::Admin));
    assert_eq!(cfg.role_for(&g(&["soc-analysts"])), Some(Role::Analyst));
    assert_eq!(cfg.role_for(&g(&[])), Some(Role::Viewer));
    let none = oidc::OidcConfig {
        default_role: Some(oidc::DefaultRole::None),
        ..cfg.clone()
    };
    assert_eq!(none.role_for(&g(&["staff"])), None);
    // At a provider anyone can have an account with, a user in no group is
    // refused unless the settings say who may come in.
    let google = oidc::OidcConfig {
        issuer: "https://accounts.google.com".into(),
        ..cfg.clone()
    };
    assert_eq!(google.role_for(&g(&[])), None);
    assert_eq!(google.role_for(&g(&["soc-admins"])), Some(Role::Admin));
    assert!(!google.open_to_anyone());
    let ours = oidc::OidcConfig {
        allowed_domains: vec!["corp.example".into()],
        ..google.clone()
    };
    assert_eq!(ours.role_for(&g(&[])), Some(Role::Viewer));
    assert!(!ours.open_to_anyone());
    // Asked for in so many words, it stays, and is reported at startup.
    let open = oidc::OidcConfig {
        default_role: Some(oidc::DefaultRole::Viewer),
        ..google
    };
    assert_eq!(open.role_for(&g(&[])), Some(Role::Viewer));
    assert!(open.open_to_anyone());
    for (issuer, shared) in [
        ("https://login.microsoftonline.com/common/v2.0", true),
        (
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            false,
        ),
        ("https://corp.okta.com", false),
        ("https://gitlab.com", true),
        ("https://gitlab.corp.example", false),
    ] {
        assert_eq!(oidc::shared_issuer(issuer), shared, "{issuer}");
    }
    for bad in ["", "@corp.example", "*.corp.example"] {
        let c = oidc::OidcConfig {
            allowed_domains: vec![bad.into()],
            ..cfg.clone()
        };
        assert!(c.check().is_err(), "{bad:?}");
    }
    assert!(!cfg.insecure_issuer());
    assert!(
        oidc::OidcConfig {
            issuer: "http://idp.example".into(),
            ..cfg
        }
        .insecure_issuer()
    );
}

mod mock_idp {
    //! A provider for tests: discovery, signing keys and a token endpoint
    //! that checks the PKCE verifier and signs the claims the test sets.
    use std::sync::{Arc, Mutex};

    use axum::extract::{Form, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::Engine;
    use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
    use openidconnect::{JsonWebKeyId, PrivateSigningKey};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    #[derive(Default)]
    pub struct Next {
        /// Claims for the next token; `iss`, `aud`, `iat` and `exp` are added.
        pub claims: Value,
        /// The PKCE challenge the sign-in URL carried.
        pub challenge: String,
    }

    pub type Shared = Arc<Mutex<Next>>;

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    fn key() -> CoreRsaPrivateSigningKey {
        CoreRsaPrivateSigningKey::from_pem(
            include_str!("../tests-data/test-idp-rsa.pem"),
            Some(JsonWebKeyId::new("k1".into())),
        )
        .unwrap()
    }

    pub async fn start() -> (String, Shared) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", l.local_addr().unwrap());
        let next: Shared = Arc::default();
        let iss = issuer.clone();
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let i = iss.clone();
                    async move {
                        Json(json!({
                            "issuer": i,
                            "authorization_endpoint": format!("{i}/authorize"),
                            "token_endpoint": format!("{i}/token"),
                            "jwks_uri": format!("{i}/jwks"),
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                        }))
                    }
                }),
            )
            .route(
                "/jwks",
                get(|| async { Json(json!({ "keys": [key().as_verification_key()] })) }),
            )
            .route("/token", post(token))
            .with_state((issuer.clone(), next.clone()));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (issuer, next)
    }

    async fn token(
        State((issuer, next)): State<(String, Shared)>,
        Form(f): Form<std::collections::HashMap<String, String>>,
    ) -> Result<Json<Value>, (axum::http::StatusCode, String)> {
        let n = next.lock().unwrap();
        let verifier = f.get("code_verifier").cloned().unwrap_or_default();
        if b64(&Sha256::digest(verifier.as_bytes())) != n.challenge {
            return Err((
                axum::http::StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_grant"}"#.into(),
            ));
        }
        let now = chrono::Utc::now().timestamp();
        let mut claims = n.claims.clone();
        claims["iss"] = json!(issuer);
        claims["aud"] = json!("soc");
        claims["iat"] = json!(now);
        claims["exp"] = json!(now + 300);
        let head = b64(br#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let body = b64(claims.to_string().as_bytes());
        let msg = format!("{head}.{body}");
        let sig = key()
            .sign(
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                msg.as_bytes(),
            )
            .unwrap();
        Ok(Json(json!({
            "access_token": "at", "token_type": "Bearer", "expires_in": 300,
            "id_token": format!("{msg}.{}", b64(&sig)),
        })))
    }
}

fn query(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| {
            v.replace("%2B", "+")
                .replace("%2F", "/")
                .replace("%3D", "=")
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn oidc_sign_in_against_a_mock_provider() {
    let (issuer, next) = mock_idp::start().await;
    let cfg: oidc::OidcConfig = serde_json::from_value(serde_json::json!({
        "issuer": issuer,
        "client_id": "soc",
        "redirect_url": "http://127.0.0.1:9/api/v1/auth/oidc/callback",
        "admin_groups": ["soc-admins"],
        "analyst_groups": ["soc-analysts"],
        "require_mfa_claim": true,
    }))
    .unwrap();
    let o = oidc::Oidc::new(cfg, Some("client-secret".into())).unwrap();
    let now = Utc::now();
    let auth = AuthService::in_memory(AuthOptions::default());

    let sign_in = |claims: serde_json::Value| {
        let o = &o;
        let next = next.clone();
        async move {
            let begun = o.begin(now).await.unwrap();
            let url = begun.url.clone();
            assert_eq!(query(&url, "code_challenge_method"), "S256");
            assert!(query(&url, "scope").contains("email"));
            let mut c = claims;
            if c.get("nonce").is_none() {
                c["nonce"] = serde_json::json!(query(&url, "nonce"));
            }
            *next.lock().unwrap() = mock_idp::Next {
                claims: c,
                challenge: query(&url, "code_challenge"),
            };
            let state = query(&url, "state");
            (
                o.finish("code-1", &state, Some(&begun.browser), now).await,
                (state, begun.browser),
            )
        }
    };
    let dee = serde_json::json!({
        "sub": "u-1", "email": "dee@corp.example", "email_verified": true,
        "name": "Dee", "groups": ["staff", "soc-analysts"], "amr": ["pwd", "mfa"],
    });

    let (r, (state, browser)) = sign_in(dee.clone()).await;
    let r = r.unwrap();
    assert_eq!(r.role, Some(Role::Analyst));
    assert_eq!(r.identity.username, "dee@corp.example");
    assert_eq!(r.identity.issuer, issuer);
    assert_eq!(r.groups, ["staff", "soc-analysts"]);
    let s = auth.sso_sign_in(&r.identity, r.role, now).unwrap();
    assert_eq!(
        auth.authenticate(&s.token, now).unwrap().role,
        Role::Analyst
    );
    // A state works once.
    assert!(matches!(
        o.finish("code-1", &state, Some(&browser), now).await,
        Err(oidc::OidcError::State)
    ));
    // A valid state in another browser (no cookie, or another one) is
    // refused: a callback link sent to someone else signs no one in.
    for other in [None, Some("another-browser")] {
        let begun = o.begin(now).await.unwrap();
        let state = query(&begun.url, "state");
        assert!(matches!(
            o.finish("code-1", &state, other, now).await,
            Err(oidc::OidcError::State)
        ));
    }

    // A token for another sign-in (wrong nonce) is refused.
    let mut wrong = dee.clone();
    wrong["nonce"] = serde_json::json!("not-the-nonce");
    assert!(matches!(
        sign_in(wrong).await.0,
        Err(oidc::OidcError::Refused(_))
    ));
    // No multi-factor step at the provider: refused.
    let mut pwd = dee.clone();
    pwd["amr"] = serde_json::json!(["pwd"]);
    assert!(matches!(
        sign_in(pwd).await.0,
        Err(oidc::OidcError::Refused(_))
    ));
    // An admin group makes an admin.
    let mut boss = dee.clone();
    boss["groups"] = serde_json::json!("soc-admins");
    assert_eq!(
        sign_in(boss.clone()).await.0.unwrap().role,
        Some(Role::Admin)
    );

    // With allowed_domains, only users of those organizations, groups or
    // not: by `hd`, or by an address the provider confirmed.
    let mut cfg = o.config().clone();
    cfg.allowed_domains = vec!["Corp.Example".into()];
    let o = oidc::Oidc::new(cfg, Some("client-secret".into())).unwrap();
    for (hd, email, verified, ok) in [
        (None, "dee@corp.example", Some(true), true),
        (None, "dee@corp.example", Some(false), false),
        (None, "dee@corp.example", None, false),
        (None, "dee@other.example", Some(true), false),
        (Some("corp.example"), "dee@alias.example", Some(true), true),
        (Some("other.example"), "dee@corp.example", Some(true), false),
    ] {
        let begun = o.begin(now).await.unwrap();
        let mut c = boss.clone();
        c["nonce"] = serde_json::json!(query(&begun.url, "nonce"));
        c["email"] = serde_json::json!(email);
        c.as_object_mut().unwrap().remove("email_verified");
        if let Some(v) = verified {
            c["email_verified"] = serde_json::json!(v);
        }
        if let Some(hd) = hd {
            c["hd"] = serde_json::json!(hd);
        }
        *next.lock().unwrap() = mock_idp::Next {
            claims: c,
            challenge: query(&begun.url, "code_challenge"),
        };
        let state = query(&begun.url, "state");
        let r = o.finish("code-1", &state, Some(&begun.browser), now).await;
        assert_eq!(r.is_ok(), ok, "{hd:?} {email} {verified:?}");
    }
}
