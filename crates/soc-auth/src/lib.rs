//! Local accounts: users with roles, Argon2id passwords, TOTP multi-factor
//! sign-in with one-time recovery codes, and server-side sessions.
//!
//! Sign-in:
//!
//! 1. `login(username, password)`. Wrong passwords count toward a lockout.
//!    Unknown users take as long as known ones, and get the same error.
//! 2. With MFA set up, login returns a short-lived challenge; `verify_mfa`
//!    with a TOTP code (or a recovery code) turns it into a session.
//! 3. Without MFA and with `require_mfa` on, the session only allows setting
//!    MFA up (`mfa_setup`, then `mfa_confirm`), which then unlocks it.
//!
//! Only SHA-256 hashes of session tokens and recovery codes are stored.
//! TOTP secrets are encrypted with the master key (see `soc-secrets`) when
//! the service has a cipher ([`AuthService::with_cipher`]), as the server does.

pub mod totp;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soc_secrets::Cipher;

/// What a user may do. Each role includes the ones below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Search, view saved searches, alerts and history.
    Viewer,
    /// Also: AI ask, save searches, manage alert rules.
    Analyst,
    /// Also: manage users.
    Admin,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum AuthError {
    /// Same message for an unknown user and a wrong password.
    #[error("wrong username or password")]
    InvalidCredentials,
    #[error("too many failed attempts; try again after {0}")]
    Locked(DateTime<Utc>),
    #[error("wrong or already used code")]
    InvalidCode,
    #[error("sign-in step expired; sign in again")]
    ChallengeExpired,
    #[error("{0}")]
    Invalid(String),
    #[error("no user with id {0}")]
    NotFound(String),
    #[error("a user named {0} already exists")]
    Exists(String),
    #[error("saving accounts: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;

impl From<std::io::Error> for AuthError {
    fn from(e: std::io::Error) -> Self {
        AuthError::Io(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct AuthOptions {
    /// Users must set up MFA before they can do anything else.
    pub require_mfa: bool,
    pub session_idle: Duration,
    pub session_max: Duration,
    pub max_failed_attempts: u32,
    pub lockout: Duration,
    pub min_password_len: usize,
    /// Shown in authenticator apps.
    pub issuer: String,
}

impl Default for AuthOptions {
    fn default() -> Self {
        Self {
            require_mfa: true,
            session_idle: Duration::hours(8),
            session_max: Duration::hours(24),
            max_failed_attempts: 5,
            lockout: Duration::minutes(15),
            min_password_len: 12,
            issuer: "rust-soc".into(),
        }
    }
}

/// A user as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserRecord {
    id: String,
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    role: Role,
    password_hash: String,
    #[serde(default)]
    totp_secret: Option<String>,
    /// Secret shown during setup, active once a code confirms it.
    #[serde(default)]
    totp_pending: Option<String>,
    #[serde(default)]
    totp_last_step: Option<i64>,
    /// SHA-256 hashes of unused recovery codes.
    #[serde(default)]
    recovery_codes: Vec<String>,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default)]
    locked_until: Option<DateTime<Utc>>,
    created: DateTime<Utc>,
    #[serde(default)]
    last_login: Option<DateTime<Utc>>,
}

/// A user as the API shows it: no hashes or secrets.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub mfa_enabled: bool,
    pub recovery_codes_left: usize,
    pub disabled: bool,
    pub locked_until: Option<DateTime<Utc>>,
    pub created: DateTime<Utc>,
    pub last_login: Option<DateTime<Utc>>,
}

impl From<&UserRecord> for User {
    fn from(r: &UserRecord) -> Self {
        User {
            id: r.id.clone(),
            username: r.username.clone(),
            display_name: r.display_name.clone(),
            role: r.role,
            mfa_enabled: r.totp_secret.is_some(),
            recovery_codes_left: r.recovery_codes.len(),
            disabled: r.disabled,
            locked_until: r.locked_until,
            created: r.created,
            last_login: r.last_login,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionRecord {
    user_id: String,
    created: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    /// False until MFA is set up (when `require_mfa` is on).
    mfa_ok: bool,
}

/// Who is making a request.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Principal {
    pub user_id: String,
    pub username: String,
    pub role: Role,
    /// False: the session may only set up MFA, see itself, or sign out.
    pub mfa_ok: bool,
}

/// A new session. `token` is shown once and never stored.
#[derive(Debug, Clone, Serialize)]
pub struct NewSession {
    pub token: String,
    pub expires: DateTime<Utc>,
    pub user: User,
    /// The user must set up MFA before doing anything else.
    pub mfa_setup_required: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum LoginOutcome {
    Session(NewSession),
    /// Send a code with this challenge to `verify_mfa`.
    MfaRequired {
        challenge: String,
        expires: DateTime<Utc>,
    },
}

/// What MFA setup shows the user.
#[derive(Debug, Clone, Serialize)]
pub struct MfaSetup {
    pub secret: String,
    pub otpauth_uri: String,
}

struct Challenge {
    user_id: String,
    expires: DateTime<Utc>,
    tries: u32,
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    users: Vec<UserRecord>,
    /// Session token hash → session.
    sessions: HashMap<String, SessionRecord>,
}

/// Users and sessions, in one JSON file replaced atomically on change.
#[derive(Clone)]
pub struct AuthService {
    path: Option<PathBuf>,
    state: Arc<Mutex<Stored>>,
    challenges: Arc<Mutex<HashMap<String, Challenge>>>,
    opts: AuthOptions,
    /// Verified against for unknown users, so they take as long as known ones.
    dummy_hash: Arc<String>,
    /// Encrypts TOTP secrets at rest when set.
    cipher: Option<Arc<Cipher>>,
}

const CHALLENGE_TTL_MINUTES: i64 = 5;
const CHALLENGE_TRIES: u32 = 5;
const RECOVERY_CODES: usize = 10;

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the OS random source is available");
    b
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn new_token() -> String {
    hex::encode(random_bytes::<32>())
}

fn hash_password(pw: &str) -> Result<String> {
    Argon2::default()
        .hash_password_with_salt(pw.as_bytes(), &random_bytes::<16>())
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Io(format!("hashing password: {e}")))
}

fn password_ok(pw: &str, hash: &str) -> bool {
    Argon2::default()
        .verify_password(pw.as_bytes(), hash)
        .is_ok()
}

/// `xxxx-xxxx` from 40 random bits, in an alphabet without look-alikes.
fn new_recovery_code() -> String {
    const A: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let b = random_bytes::<8>();
    let s: String = b.iter().map(|x| A[*x as usize % A.len()] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}

fn normalize_username(u: &str) -> Result<String> {
    let u = u.trim().to_lowercase();
    let ok = (2..=64).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c));
    ok.then_some(u).ok_or_else(|| {
        AuthError::Invalid("usernames are 2-64 characters: letters, digits and . _ - @".into())
    })
}

impl AuthService {
    pub fn open(path: impl AsRef<Path>, opts: AuthOptions) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let stored = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| AuthError::Io(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self::with(Some(path), stored, opts))
    }

    pub fn in_memory(opts: AuthOptions) -> Self {
        Self::with(None, Stored::default(), opts)
    }

    fn with(path: Option<PathBuf>, stored: Stored, opts: AuthOptions) -> Self {
        let dummy = hash_password("not-a-real-password").expect("hashing works");
        Self {
            path,
            state: Arc::new(Mutex::new(stored)),
            challenges: Arc::default(),
            opts,
            dummy_hash: Arc::new(dummy),
            cipher: None,
        }
    }

    /// Encrypts TOTP secrets with the master key from now on, and encrypts
    /// any stored in plain text by an earlier version right away.
    pub fn with_cipher(mut self, cipher: Arc<Cipher>) -> Result<Self> {
        self.cipher = Some(cipher.clone());
        let plain = self.read(|s| {
            s.users.iter().any(|u| {
                [&u.totp_secret, &u.totp_pending]
                    .into_iter()
                    .flatten()
                    .any(|v| !Cipher::is_sealed(v))
            })
        });
        if plain {
            self.update(|s| {
                for u in &mut s.users {
                    for slot in [&mut u.totp_secret, &mut u.totp_pending] {
                        if let Some(v) = slot.as_ref().filter(|v| !Cipher::is_sealed(v)) {
                            *slot = Some(cipher.encrypt(&totp_context(&u.id), v));
                        }
                    }
                }
                Ok(())
            })?;
            tracing::info!("encrypted stored TOTP secrets with the master key");
        }
        Ok(self)
    }

    /// Stores a TOTP secret: sealed when a cipher is set.
    fn seal(&self, user_id: &str, secret: &str) -> String {
        match &self.cipher {
            Some(c) => c.encrypt(&totp_context(user_id), secret),
            None => secret.to_string(),
        }
    }

    /// Reads a stored TOTP secret, sealed or (from older versions) plain.
    fn unseal(&self, user_id: &str, stored: &str) -> Result<String> {
        if !Cipher::is_sealed(stored) {
            return Ok(stored.to_string());
        }
        let c = self.cipher.as_ref().ok_or_else(|| {
            AuthError::Io("TOTP secrets are encrypted but no master key is loaded".into())
        })?;
        c.decrypt(&totp_context(user_id), stored)
            .map_err(|e| AuthError::Io(e.to_string()))
    }

    pub fn options(&self) -> &AuthOptions {
        &self.opts
    }

    /// Changes stored state and persists it; nothing changes if the write fails.
    fn update<R>(&self, f: impl FnOnce(&mut Stored) -> Result<R>) -> Result<R> {
        let mut g = self.state.lock().expect("auth lock");
        let mut next = Stored {
            users: g.users.clone(),
            sessions: g.sessions.clone(),
        };
        let r = f(&mut next)?;
        if let Some(path) = &self.path {
            write_private(
                path,
                &serde_json::to_vec_pretty(&next).expect("state serializes"),
            )?;
        }
        *g = next;
        Ok(r)
    }

    fn read<R>(&self, f: impl FnOnce(&Stored) -> R) -> R {
        f(&self.state.lock().expect("auth lock"))
    }

    pub fn has_users(&self) -> bool {
        self.read(|s| !s.users.is_empty())
    }

    fn check_password_policy(&self, pw: &str) -> Result<()> {
        if pw.chars().count() < self.opts.min_password_len {
            return Err(AuthError::Invalid(format!(
                "passwords need at least {} characters",
                self.opts.min_password_len
            )));
        }
        Ok(())
    }

    // ---- users ----

    pub fn create_user(
        &self,
        username: &str,
        display_name: Option<String>,
        role: Role,
        password: &str,
    ) -> Result<User> {
        let username = normalize_username(username)?;
        self.check_password_policy(password)?;
        let hash = hash_password(password)?;
        self.update(|s| {
            if s.users.iter().any(|u| u.username == username) {
                return Err(AuthError::Exists(username.clone()));
            }
            let r = UserRecord {
                id: uuid::Uuid::now_v7().to_string(),
                username: username.clone(),
                display_name,
                role,
                password_hash: hash,
                totp_secret: None,
                totp_pending: None,
                totp_last_step: None,
                recovery_codes: Vec::new(),
                disabled: false,
                failed_attempts: 0,
                locked_until: None,
                created: Utc::now(),
                last_login: None,
            };
            let u = User::from(&r);
            s.users.push(r);
            Ok(u)
        })
    }

    pub fn list_users(&self) -> Vec<User> {
        self.read(|s| s.users.iter().map(User::from).collect())
    }

    pub fn get_user(&self, id: &str) -> Result<User> {
        self.read(|s| s.users.iter().find(|u| u.id == id).map(User::from))
            .ok_or_else(|| AuthError::NotFound(id.into()))
    }

    /// Changes role, display name or disabled state. Disabling ends the user's sessions.
    pub fn update_user(
        &self,
        id: &str,
        role: Option<Role>,
        display_name: Option<Option<String>>,
        disabled: Option<bool>,
    ) -> Result<User> {
        self.update(|s| {
            let had_admin = has_admin(&s.users);
            let i = s
                .users
                .iter()
                .position(|u| u.id == id)
                .ok_or_else(|| AuthError::NotFound(id.into()))?;
            if let Some(r) = role {
                s.users[i].role = r;
            }
            if let Some(d) = display_name {
                s.users[i].display_name = d;
            }
            if let Some(d) = disabled {
                s.users[i].disabled = d;
                if d {
                    s.sessions.retain(|_, x| x.user_id != id);
                } else {
                    s.users[i].failed_attempts = 0;
                    s.users[i].locked_until = None;
                }
            }
            keep_an_admin(had_admin, &s.users)?;
            Ok(User::from(&s.users[i]))
        })
    }

    pub fn delete_user(&self, id: &str) -> Result<()> {
        self.update(|s| {
            let had_admin = has_admin(&s.users);
            let before = s.users.len();
            s.users.retain(|u| u.id != id);
            if s.users.len() == before {
                return Err(AuthError::NotFound(id.into()));
            }
            keep_an_admin(had_admin, &s.users)?;
            s.sessions.retain(|_, x| x.user_id != id);
            Ok(())
        })
    }

    /// Admin reset: new password, sessions ended, lockout cleared.
    pub fn set_password(&self, id: &str, new_password: &str) -> Result<()> {
        self.check_password_policy(new_password)?;
        let hash = hash_password(new_password)?;
        self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == id)
                .ok_or_else(|| AuthError::NotFound(id.into()))?;
            u.password_hash = hash;
            u.failed_attempts = 0;
            u.locked_until = None;
            s.sessions.retain(|_, x| x.user_id != id);
            Ok(())
        })
    }

    /// Admin reset of MFA (lost phone): the user sets it up again at next sign-in.
    pub fn reset_mfa(&self, id: &str) -> Result<()> {
        self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == id)
                .ok_or_else(|| AuthError::NotFound(id.into()))?;
            u.totp_secret = None;
            u.totp_pending = None;
            u.totp_last_step = None;
            u.recovery_codes.clear();
            s.sessions.retain(|_, x| x.user_id != id);
            Ok(())
        })
    }

    /// A user's own change; other sessions of the user end, this one stays.
    pub fn change_password(&self, token: &str, current: &str, new_password: &str) -> Result<()> {
        let p = self
            .authenticate(token, Utc::now())
            .ok_or(AuthError::InvalidCredentials)?;
        let hash_now = self.read(|s| {
            s.users
                .iter()
                .find(|u| u.id == p.user_id)
                .map(|u| u.password_hash.clone())
        });
        if !hash_now.is_some_and(|h| password_ok(current, &h)) {
            return Err(AuthError::InvalidCredentials);
        }
        self.check_password_policy(new_password)?;
        if current == new_password {
            return Err(AuthError::Invalid(
                "the new password is the same as the current one".into(),
            ));
        }
        let hash = hash_password(new_password)?;
        let keep = sha256_hex(token);
        self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == p.user_id)
                .ok_or_else(|| AuthError::NotFound(p.user_id.clone()))?;
            u.password_hash = hash;
            s.sessions
                .retain(|k, x| x.user_id != p.user_id || *k == keep);
            Ok(())
        })
    }

    // ---- sign-in ----

    pub fn login(
        &self,
        username: &str,
        password: &str,
        now: DateTime<Utc>,
    ) -> Result<LoginOutcome> {
        let name = username.trim().to_lowercase();
        let found = self.read(|s| s.users.iter().find(|u| u.username == name).cloned());
        let Some(u) = found else {
            let _ = password_ok(password, &self.dummy_hash);
            return Err(AuthError::InvalidCredentials);
        };
        if let Some(until) = u.locked_until
            && now < until
        {
            return Err(AuthError::Locked(until));
        }
        if !password_ok(password, &u.password_hash) {
            self.record_failure(&u.id, now)?;
            return Err(AuthError::InvalidCredentials);
        }
        // A disabled user learns nothing more than a wrong password would tell.
        if u.disabled {
            return Err(AuthError::InvalidCredentials);
        }
        if u.totp_secret.is_some() {
            let challenge = new_token();
            let expires = now + Duration::minutes(CHALLENGE_TTL_MINUTES);
            let mut c = self.challenges.lock().expect("challenge lock");
            c.retain(|_, x| x.expires > now);
            c.insert(
                sha256_hex(&challenge),
                Challenge {
                    user_id: u.id.clone(),
                    expires,
                    tries: 0,
                },
            );
            return Ok(LoginOutcome::MfaRequired { challenge, expires });
        }
        let mfa_ok = !self.opts.require_mfa;
        self.start_session(&u.id, mfa_ok, now)
            .map(LoginOutcome::Session)
    }

    fn record_failure(&self, user_id: &str, now: DateTime<Utc>) -> Result<()> {
        let (max, lock) = (self.opts.max_failed_attempts, self.opts.lockout);
        self.update(|s| {
            if let Some(u) = s.users.iter_mut().find(|u| u.id == user_id) {
                u.failed_attempts += 1;
                if u.failed_attempts >= max {
                    u.locked_until = Some(now + lock);
                    u.failed_attempts = 0;
                    tracing::warn!(user = %u.username, "account locked after failed sign-ins");
                }
            }
            Ok(())
        })
    }

    /// Second step: a TOTP code or a recovery code.
    pub fn verify_mfa(
        &self,
        challenge: &str,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<NewSession> {
        let key = sha256_hex(challenge);
        let user_id = {
            let mut c = self.challenges.lock().expect("challenge lock");
            let ch = c.get_mut(&key).ok_or(AuthError::ChallengeExpired)?;
            if ch.expires <= now || ch.tries >= CHALLENGE_TRIES {
                c.remove(&key);
                return Err(AuthError::ChallengeExpired);
            }
            ch.tries += 1;
            ch.user_id.clone()
        };
        let accepted = self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == user_id)
                .ok_or(AuthError::ChallengeExpired)?;
            if u.disabled {
                return Err(AuthError::ChallengeExpired);
            }
            if let Some(until) = u.locked_until
                && now < until
            {
                return Err(AuthError::Locked(until));
            }
            let stored = u.totp_secret.clone().ok_or(AuthError::ChallengeExpired)?;
            let secret = self.unseal(&u.id, &stored)?;
            if let Some(step) = totp::verify(&secret, code, now.timestamp(), u.totp_last_step) {
                u.totp_last_step = Some(step);
                return Ok(true);
            }
            let h = sha256_hex(&code.trim().to_lowercase());
            if let Some(i) = u
                .recovery_codes
                .iter()
                .position(|c| ct_eq(c.as_bytes(), h.as_bytes()))
            {
                u.recovery_codes.remove(i);
                return Ok(true);
            }
            Ok(false)
        })?;
        if !accepted {
            self.record_failure(&user_id, now)?;
            return Err(AuthError::InvalidCode);
        }
        self.challenges.lock().expect("challenge lock").remove(&key);
        self.start_session(&user_id, true, now)
    }

    fn start_session(&self, user_id: &str, mfa_ok: bool, now: DateTime<Utc>) -> Result<NewSession> {
        let token = new_token();
        let key = sha256_hex(&token);
        let (idle, max) = (self.opts.session_idle, self.opts.session_max);
        let user = self.update(|s| {
            // Drop expired sessions while here.
            s.sessions
                .retain(|_, x| now - x.last_seen < idle && now - x.created < max);
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == user_id)
                .ok_or_else(|| AuthError::NotFound(user_id.into()))?;
            u.failed_attempts = 0;
            u.locked_until = None;
            u.last_login = Some(now);
            let user = User::from(&*u);
            s.sessions.insert(
                key,
                SessionRecord {
                    user_id: user_id.into(),
                    created: now,
                    last_seen: now,
                    mfa_ok,
                },
            );
            Ok(user)
        })?;
        Ok(NewSession {
            token,
            expires: now + idle.min(max),
            mfa_setup_required: !mfa_ok,
            user,
        })
    }

    /// The principal for a session token, if the session is live. Refreshes
    /// its idle timer in memory; the stored time is refreshed on the next write.
    pub fn authenticate(&self, token: &str, now: DateTime<Utc>) -> Option<Principal> {
        let key = sha256_hex(token);
        let mut g = self.state.lock().expect("auth lock");
        let Stored { users, sessions } = &mut *g;
        let sess = sessions.get_mut(&key)?;
        if now - sess.last_seen >= self.opts.session_idle
            || now - sess.created >= self.opts.session_max
        {
            sessions.remove(&key);
            return None;
        }
        let u = users.iter().find(|u| u.id == sess.user_id && !u.disabled)?;
        sess.last_seen = now;
        Some(Principal {
            user_id: u.id.clone(),
            username: u.username.clone(),
            role: u.role,
            mfa_ok: sess.mfa_ok,
        })
    }

    pub fn logout(&self, token: &str) -> Result<()> {
        let key = sha256_hex(token);
        self.update(|s| {
            s.sessions.remove(&key);
            Ok(())
        })
    }

    // ---- MFA setup ----

    /// Starts (or restarts) setup for the session's user.
    pub fn mfa_setup(&self, token: &str) -> Result<MfaSetup> {
        let p = self
            .authenticate(token, Utc::now())
            .ok_or(AuthError::InvalidCredentials)?;
        let secret = totp::new_secret();
        let issuer = self.opts.issuer.clone();
        self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == p.user_id)
                .ok_or_else(|| AuthError::NotFound(p.user_id.clone()))?;
            if u.totp_secret.is_some() {
                return Err(AuthError::Invalid(
                    "MFA is already set up; an admin can reset it".into(),
                ));
            }
            u.totp_pending = Some(self.seal(&u.id, &secret));
            Ok(MfaSetup {
                otpauth_uri: totp::otpauth_uri(&issuer, &u.username, &secret),
                secret: secret.clone(),
            })
        })
    }

    /// Confirms setup with a code from the app. Returns recovery codes, shown once.
    /// The session that confirmed becomes a full session.
    pub fn mfa_confirm(&self, token: &str, code: &str, now: DateTime<Utc>) -> Result<Vec<String>> {
        let p = self
            .authenticate(token, now)
            .ok_or(AuthError::InvalidCredentials)?;
        let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
        let hashes: Vec<String> = codes.iter().map(|c| sha256_hex(c)).collect();
        let key = sha256_hex(token);
        self.update(|s| {
            let u = s
                .users
                .iter_mut()
                .find(|u| u.id == p.user_id)
                .ok_or_else(|| AuthError::NotFound(p.user_id.clone()))?;
            let pending = u
                .totp_pending
                .clone()
                .ok_or_else(|| AuthError::Invalid("start MFA setup first".into()))?;
            let step = totp::verify(&self.unseal(&u.id, &pending)?, code, now.timestamp(), None)
                .ok_or(AuthError::InvalidCode)?;
            u.totp_secret = Some(pending);
            u.totp_pending = None;
            u.totp_last_step = Some(step);
            u.recovery_codes = hashes;
            if let Some(sess) = s.sessions.get_mut(&key) {
                sess.mfa_ok = true;
            }
            Ok(())
        })?;
        Ok(codes)
    }
}

/// Binds an encrypted TOTP secret to its user, so it cannot be copied to another.
fn totp_context(user_id: &str) -> String {
    format!("totp:{user_id}")
}

fn has_admin(users: &[UserRecord]) -> bool {
    users.iter().any(|u| u.role == Role::Admin && !u.disabled)
}

/// A change may not remove the last enabled admin, or nobody could manage
/// users. (Before any admin exists, e.g. with only the API token, anything goes.)
fn keep_an_admin(had_admin: bool, users: &[UserRecord]) -> Result<()> {
    if had_admin && !has_admin(users) {
        Err(AuthError::Invalid(
            "at least one enabled admin must remain".into(),
        ))
    } else {
        Ok(())
    }
}

/// Writes a file only its owner can read, atomically.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests;
