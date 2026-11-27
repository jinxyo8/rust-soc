//! Sign-in, sessions, roles and user management, under `/api/v1`.
//!
//! | Method | Path | Who | Purpose |
//! |---|---|---|---|
//! | POST | `/auth/login` | anyone | `{username, password}` → session, or an MFA challenge |
//! | POST | `/auth/mfa` | anyone | `{challenge, code}` → session (TOTP or recovery code) |
//! | GET | `/auth/me` | signed in | The current user |
//! | POST | `/auth/logout` | signed in | Ends the session |
//! | POST | `/auth/mfa/setup` | signed in | Starts MFA setup: secret and `otpauth://` link |
//! | POST | `/auth/mfa/confirm` | signed in | `{code}` → recovery codes (shown once) |
//! | POST | `/auth/password` | signed in | `{current, new}` |
//! | GET/POST | `/users` | admin | List or create users |
//! | GET/PATCH/DELETE | `/users/{id}` | admin | Read, change (role, name, disabled) or delete |
//! | POST | `/users/{id}/password` | admin | Set a new password |
//! | POST | `/users/{id}/reset-mfa` | admin | Clear MFA (lost phone) |
//!
//! A session token works as `Authorization: Bearer <token>` or as the
//! `soc_session` cookie that sign-in sets. Requests that change something
//! with the cookie must also send `X-SOC-Request: 1`; browsers do not let
//! other sites add that header, which stops cross-site request forgery.
//!
//! The `SOC_API_TOKEN` bearer token still works as a service credential with
//! the admin role, for scripts and integrations.

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::{AuthError, LoginOutcome, NewSession, Principal, Role, User};

use crate::{ApiError, ApiResult, AppState, bearer, ct_eq};

pub const COOKIE: &str = "soc_session";
pub const CSRF_HEADER: &str = "x-soc-request";

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        let status = match e {
            AuthError::InvalidCredentials
            | AuthError::InvalidCode
            | AuthError::ChallengeExpired => StatusCode::UNAUTHORIZED,
            AuthError::Locked(_) => StatusCode::TOO_MANY_REQUESTS,
            AuthError::Invalid(_) => StatusCode::BAD_REQUEST,
            AuthError::NotFound(_) => StatusCode::NOT_FOUND,
            AuthError::Exists(_) => StatusCode::CONFLICT,
            AuthError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

/// Where a request's credential came from.
#[derive(Clone, Copy, PartialEq)]
enum Via {
    Cookie,
    Bearer,
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

fn credential(headers: &HeaderMap) -> Option<(String, Via)> {
    bearer(headers)
        .map(|t| (t.to_string(), Via::Bearer))
        .or_else(|| cookie_token(headers).map(|t| (t, Via::Cookie)))
}

/// The service principal for the shared API token.
fn service() -> Principal {
    Principal {
        user_id: "api-token".into(),
        username: "api-token".into(),
        role: Role::Admin,
        mfa_ok: true,
    }
}

/// Before any user exists and with no API token, the API stays open (as
/// before local accounts); create the first admin to close it.
fn open_mode() -> Principal {
    Principal {
        user_id: "open".into(),
        username: "open-mode".into(),
        role: Role::Admin,
        mfa_ok: true,
    }
}

/// Routes a session that still has to set up MFA may use.
fn allowed_before_mfa(path: &str) -> bool {
    path.ends_with("/auth/me")
        || path.ends_with("/auth/logout")
        || path.ends_with("/auth/mfa/setup")
        || path.ends_with("/auth/mfa/confirm")
        || path.ends_with("/auth/password")
}

/// Works out who is calling and puts the [`Principal`] in the request.
pub(crate) async fn authenticate(
    State(s): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let principal = match credential(req.headers()) {
        Some((t, Via::Bearer)) if s.api_token.as_deref().is_some_and(|k| ct_eq(&t, k)) => service(),
        Some((t, via)) => {
            let p = s.auth.authenticate(&t, Utc::now()).ok_or_else(|| {
                ApiError(
                    StatusCode::UNAUTHORIZED,
                    "sign in again: the session is missing or expired".into(),
                )
            })?;
            if via == Via::Cookie
                && req.method() != Method::GET
                && req.headers().get(CSRF_HEADER).is_none()
            {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    format!("requests with the session cookie need the {CSRF_HEADER} header"),
                ));
            }
            p
        }
        None if s.api_token.is_none() && !s.auth.has_users() => open_mode(),
        None => {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "sign in, or send a bearer token".into(),
            ));
        }
    };
    if !principal.mfa_ok && !allowed_before_mfa(req.uri().path()) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "set up multi-factor sign-in first (POST /api/v1/auth/mfa/setup)".into(),
        ));
    }
    req.extensions_mut().insert(principal);
    Ok(next.run(req).await)
}

/// Refuses callers below `min`.
pub(crate) async fn require(
    min: Role,
    Extension(p): Extension<Principal>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if p.role < min {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            format!("this needs the {min:?} role or higher").to_lowercase(),
        ));
    }
    Ok(next.run(req).await)
}

/// Routes without authentication.
pub(crate) fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/mfa", post(verify_mfa))
}

/// Routes for any signed-in caller, including sessions still setting up MFA.
pub(crate) fn self_routes() -> Router<AppState> {
    Router::new()
        .route("/auth/me", get(me))
        .route("/auth/logout", post(logout))
        .route("/auth/mfa/setup", post(mfa_setup))
        .route("/auth/mfa/confirm", post(mfa_confirm))
        .route("/auth/password", post(change_password))
}

pub(crate) fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/users/{id}/password", post(set_password))
        .route("/users/{id}/reset-mfa", post(reset_mfa))
}

fn session_cookie(s: &AppState, n: &NewSession) -> HeaderValue {
    let max_age = (n.expires - Utc::now()).num_seconds().max(0);
    let secure = if s.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}",
        n.token
    ))
    .expect("token is hex")
}

fn session_response(s: &AppState, n: NewSession) -> Response {
    let cookie = session_cookie(s, &n);
    let mut r = Json(json!({
        "result": "session",
        "token": n.token,
        "expires": n.expires,
        "user": n.user,
        "mfa_setup_required": n.mfa_setup_required,
    }))
    .into_response();
    r.headers_mut().insert(header::SET_COOKIE, cookie);
    r
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(State(s): State<AppState>, Json(b): Json<LoginBody>) -> Result<Response, ApiError> {
    let name = b.username.trim().to_lowercase();
    match s.auth.login(&b.username, &b.password, Utc::now()) {
        Ok(LoginOutcome::Session(n)) => {
            s.audit.record(
                "auth.login",
                Some(&name),
                json!({ "ok": true, "mfa": false }),
            );
            Ok(session_response(&s, n))
        }
        Ok(LoginOutcome::MfaRequired { challenge, expires }) => {
            s.audit.record(
                "auth.password_ok",
                Some(&name),
                json!({ "mfa_required": true }),
            );
            Ok(Json(
                json!({ "result": "mfa_required", "challenge": challenge, "expires": expires }),
            )
            .into_response())
        }
        Err(e) => {
            s.audit.record(
                "auth.login",
                Some(&name),
                json!({ "ok": false, "reason": e.to_string() }),
            );
            Err(e.into())
        }
    }
}

#[derive(Deserialize)]
struct MfaBody {
    challenge: String,
    code: String,
}

async fn verify_mfa(
    State(s): State<AppState>,
    Json(b): Json<MfaBody>,
) -> Result<Response, ApiError> {
    match s.auth.verify_mfa(&b.challenge, &b.code, Utc::now()) {
        Ok(n) => {
            s.audit.record(
                "auth.login",
                Some(&n.user.username),
                json!({ "ok": true, "mfa": true }),
            );
            Ok(session_response(&s, n))
        }
        Err(e) => {
            s.audit.record(
                "auth.mfa",
                None,
                json!({ "ok": false, "reason": e.to_string() }),
            );
            Err(e.into())
        }
    }
}

async fn me(State(s): State<AppState>, Extension(p): Extension<Principal>) -> ApiResult<Value> {
    let user = s.auth.get_user(&p.user_id).ok();
    Ok(Json(
        json!({ "principal": p, "user": user, "require_mfa": s.auth.options().require_mfa }),
    ))
}

async fn logout(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some((t, _)) = credential(&headers) {
        s.auth.logout(&t)?;
    }
    s.audit.record("auth.logout", Some(&p.username), json!({}));
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("soc_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    Ok(r)
}

/// The caller's own session token; service and open-mode callers have none.
fn own_token(headers: &HeaderMap, p: &Principal) -> Result<String, ApiError> {
    if p.user_id == "api-token" || p.user_id == "open" {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "this needs a user session, not the API token".into(),
        ));
    }
    credential(headers)
        .map(|(t, _)| t)
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "no session".into()))
}

async fn mfa_setup(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    let setup = s.auth.mfa_setup(&own_token(&headers, &p)?)?;
    s.audit
        .record("auth.mfa_setup", Some(&p.username), json!({}));
    Ok(Json(serde_json::to_value(setup).expect("setup serializes")))
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

async fn mfa_confirm(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    Json(b): Json<CodeBody>,
) -> ApiResult<Value> {
    let codes = s
        .auth
        .mfa_confirm(&own_token(&headers, &p)?, &b.code, Utc::now())?;
    s.audit
        .record("auth.mfa_enabled", Some(&p.username), json!({}));
    Ok(Json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
}

async fn change_password(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    Json(b): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    s.auth
        .change_password(&own_token(&headers, &p)?, &b.current, &b.new)?;
    s.audit
        .record("auth.password_change", Some(&p.username), json!({}));
    Ok(StatusCode::NO_CONTENT)
}

async fn list_users(State(s): State<AppState>) -> Json<Vec<User>> {
    Json(s.auth.list_users())
}

async fn get_user(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<User> {
    Ok(Json(s.auth.get_user(&id)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewUser {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    role: Role,
    password: String,
}

async fn create_user(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewUser>,
) -> Result<(StatusCode, Json<User>), ApiError> {
    let u = s
        .auth
        .create_user(&b.username, b.display_name, b.role, &b.password)?;
    s.audit.record(
        "user.create",
        Some(&p.username),
        json!({ "id": u.id, "username": u.username, "role": u.role }),
    );
    Ok((StatusCode::CREATED, Json(u)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserChange {
    #[serde(default)]
    role: Option<Role>,
    /// `null` clears the display name; leaving it out keeps it.
    #[serde(default, deserialize_with = "some_or_null")]
    display_name: Option<Option<String>>,
    #[serde(default)]
    disabled: Option<bool>,
}

fn some_or_null<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn update_user(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<UserChange>,
) -> ApiResult<User> {
    let u = s
        .auth
        .update_user(&id, b.role, b.display_name, b.disabled)?;
    s.audit.record(
        "user.update",
        Some(&p.username),
        json!({ "id": id, "role": b.role, "disabled": b.disabled }),
    );
    Ok(Json(u))
}

async fn delete_user(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.auth.delete_user(&id)?;
    s.audit
        .record("user.delete", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct NewPassword {
    password: String,
}

async fn set_password(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<NewPassword>,
) -> Result<StatusCode, ApiError> {
    s.auth.set_password(&id, &b.password)?;
    s.audit
        .record("user.set_password", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_mfa(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.auth.reset_mfa(&id)?;
    s.audit
        .record("user.reset_mfa", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::NO_CONTENT)
}
