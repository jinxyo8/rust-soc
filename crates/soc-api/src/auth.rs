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
//! | GET | `/auth/oidc` | anyone | Whether single sign-on and password sign-in are on, and the button text |
//! | GET | `/auth/oidc/login` | anyone | Redirects to the identity provider |
//! | GET | `/auth/oidc/callback` | anyone | The provider's answer → session cookie |
//! | GET/POST | `/auth/keys` | signed in | Your personal API keys (`?all=true`: everyone's, admin) / make one, shown once |
//! | DELETE | `/auth/keys/{id}` | signed in | Revoke your key (admins: anyone's) |
//!
//! Personal API keys (`socak_...`, ADR 0039) work as `Authorization: Bearer`
//! and act as their owner with the key's role, which is no higher than the
//! owner's. A key cannot make keys or change its owner's sign-in.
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
use axum::{Extension, Json};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::{AuthError, LoginOutcome, NewSession, Principal, Role, User};
use utoipa_axum::{router::OpenApiRouter, routes};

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
    cookie_named(headers, COOKIE)
}

fn cookie_named(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

/// Ties a single sign-on to the browser that started it (ADR 0039).
const OIDC_COOKIE: &str = "soc_oidc";

/// `SameSite=Lax`: the provider's redirect back is a cross-site top-level
/// navigation, which a strict cookie would not come with.
fn oidc_cookie(s: &AppState, value: &str, max_age: i64) -> Option<HeaderValue> {
    let secure = if s.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{OIDC_COOKIE}={value}; Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .ok()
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
        key_id: None,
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
        key_id: None,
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
        Some((t, Via::Cookie)) if t.starts_with(soc_auth::KEY_PREFIX) => {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "send an API key as Authorization: Bearer, not as a cookie".into(),
            ));
        }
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
pub(crate) fn public_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(login))
        .routes(routes!(verify_mfa))
        .routes(routes!(oidc_status))
        .routes(routes!(oidc_login))
        .routes(routes!(oidc_callback))
}

/// Routes for any signed-in caller, including sessions still setting up MFA.
pub(crate) fn self_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(me))
        .routes(routes!(logout))
        .routes(routes!(mfa_setup))
        .routes(routes!(mfa_confirm))
        .routes(routes!(change_password))
        .routes(routes!(list_keys, create_key))
        .routes(routes!(revoke_key))
}

pub(crate) fn admin_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_users, create_user))
        .routes(routes!(get_user, update_user, delete_user))
        .routes(routes!(set_password))
        .routes(routes!(reset_mfa))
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

#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    operation_id = "auth_login",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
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

#[utoipa::path(
    post,
    path = "/auth/mfa",
    tag = "auth",
    operation_id = "auth_verify_mfa",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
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

#[utoipa::path(
    get,
    path = "/auth/me",
    tag = "auth",
    operation_id = "auth_me",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn me(State(s): State<AppState>, Extension(p): Extension<Principal>) -> ApiResult<Value> {
    let user = s.auth.get_user(&p.user_id).ok();
    Ok(Json(
        json!({ "principal": p, "user": user, "require_mfa": s.auth.options().require_mfa }),
    ))
}

#[utoipa::path(
    post,
    path = "/auth/logout",
    tag = "auth",
    operation_id = "auth_logout",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/auth/mfa/setup",
    tag = "auth",
    operation_id = "auth_mfa_setup",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/auth/mfa/confirm",
    tag = "auth",
    operation_id = "auth_mfa_confirm",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/auth/password",
    tag = "auth",
    operation_id = "auth_change_password",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    get,
    path = "/users",
    tag = "auth",
    operation_id = "auth_list_users",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list_users(State(s): State<AppState>) -> Json<Vec<User>> {
    Json(s.auth.list_users())
}

#[utoipa::path(
    get,
    path = "/users/{id}",
    tag = "auth",
    operation_id = "auth_get_user",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/users",
    tag = "auth",
    operation_id = "auth_create_user",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    patch,
    path = "/users/{id}",
    tag = "auth",
    operation_id = "auth_update_user",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    delete,
    path = "/users/{id}",
    tag = "auth",
    operation_id = "auth_delete_user",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/users/{id}/password",
    tag = "auth",
    operation_id = "auth_set_password",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

#[utoipa::path(
    post,
    path = "/users/{id}/reset-mfa",
    tag = "auth",
    operation_id = "auth_reset_mfa",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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

// ---- single sign-on (ADR 0039) ----

#[utoipa::path(
    get,
    path = "/auth/oidc",
    tag = "auth",
    operation_id = "auth_oidc_status",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
async fn oidc_status(State(s): State<AppState>) -> Json<Value> {
    Json(json!({
        "enabled": s.oidc.is_some(),
        "label": s.oidc.as_ref().map(|o| o.config().label.clone()),
        "local_login": s.auth.options().allow_local_login,
    }))
}

fn oidc_of(s: &AppState) -> Result<&soc_auth::oidc::Oidc, ApiError> {
    s.oidc.as_deref().ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "single sign-on is not set up ([auth.oidc])".into(),
        )
    })
}

fn provider_error(e: soc_auth::oidc::OidcError) -> ApiError {
    let status = match e {
        soc_auth::oidc::OidcError::Provider(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::UNAUTHORIZED,
    };
    ApiError(status, e.to_string())
}

/// A browser navigation, so failures answer with a page, not JSON.
#[utoipa::path(
    get,
    path = "/auth/oidc/login",
    tag = "auth",
    operation_id = "auth_oidc_login",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
async fn oidc_login(State(s): State<AppState>) -> Response {
    let Ok(o) = oidc_of(&s) else {
        return callback_page(StatusCode::NOT_FOUND, Some("single sign-on is not set up"));
    };
    match o.begin(Utc::now()).await {
        Ok(b) => match (
            HeaderValue::from_str(&b.url),
            oidc_cookie(&s, &b.browser, 600),
        ) {
            (Ok(loc), Some(cookie)) => {
                let mut r = StatusCode::SEE_OTHER.into_response();
                r.headers_mut().insert(header::LOCATION, loc);
                r.headers_mut().insert(header::SET_COOKIE, cookie);
                r
            }
            _ => callback_page(
                StatusCode::BAD_GATEWAY,
                Some("the provider's sign-in address is not valid"),
            ),
        },
        Err(e) => {
            tracing::warn!(error = %e, "single sign-on: cannot reach the provider");
            callback_page(
                StatusCode::BAD_GATEWAY,
                Some("the identity provider cannot be reached; try again later"),
            )
        }
    }
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// A small page for the browser after the provider's redirect: on success
/// it moves on to the app (a same-site navigation, so the strict session
/// cookie is sent); on failure it says why.
fn callback_page(status: StatusCode, message: Option<&str>) -> Response {
    let esc = |t: &str| {
        t.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let body = match message {
        None => "<!DOCTYPE html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url=/\">\
                 <title>rust-soc</title><p>Signed in. <a href=\"/\">Continue / 繼續</a></p>"
            .to_string(),
        Some(m) => format!(
            "<!DOCTYPE html><meta charset=utf-8><title>rust-soc</title>\
             <p>Single sign-on failed / 單一登入失敗: {}</p><p><a href=\"/\">Back / 返回</a></p>",
            esc(m)
        ),
    };
    let mut r = (status, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[utoipa::path(
    get,
    path = "/auth/oidc/callback",
    tag = "auth",
    operation_id = "auth_oidc_callback",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
async fn oidc_callback(
    State(s): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<Callback>,
) -> Response {
    let browser = cookie_named(&headers, OIDC_COOKIE);
    let mut r = finish_sign_in(&s, q, browser.as_deref()).await;
    // The sign-in is over either way: drop the browser's cookie.
    if let Some(c) = oidc_cookie(&s, "", 0) {
        r.headers_mut().append(header::SET_COOKIE, c);
    }
    r
}

async fn finish_sign_in(s: &AppState, q: Callback, browser: Option<&str>) -> Response {
    let s = s.clone();
    let fail = |s: &AppState, status: StatusCode, why: String, who: Option<&str>| {
        s.audit.record(
            "auth.login",
            who,
            json!({ "ok": false, "sso": true, "reason": why }),
        );
        callback_page(status, Some(&why))
    };
    let Ok(o) = oidc_of(&s) else {
        return callback_page(StatusCode::NOT_FOUND, Some("single sign-on is not set up"));
    };
    if let Some(e) = q.error {
        let why = match q.error_description {
            Some(d) => format!("the provider said {e}: {d}"),
            None => format!("the provider said {e}"),
        };
        return fail(&s, StatusCode::UNAUTHORIZED, why, None);
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return fail(
            &s,
            StatusCode::BAD_REQUEST,
            "the provider sent no code".into(),
            None,
        );
    };
    let now = Utc::now();
    let signed = match o.finish(&code, &state, browser, now).await {
        Ok(x) => x,
        Err(soc_auth::oidc::OidcError::State) => {
            return fail(
                &s,
                StatusCode::UNAUTHORIZED,
                "the sign-in expired, was already used, or was started in another browser; start again"
                    .into(),
                None,
            );
        }
        Err(e) => {
            let status = provider_error(e).0;
            return fail(&s, status, "the sign-in could not be checked".into(), None);
        }
    };
    let who = signed.identity.username.to_lowercase();
    match s.auth.sso_sign_in(&signed.identity, signed.role, now) {
        Ok(n) => {
            s.audit.record(
                "auth.login",
                Some(&n.user.username),
                json!({ "ok": true, "sso": true, "role": n.user.role, "groups": signed.groups }),
            );
            let mut r = callback_page(StatusCode::OK, None);
            r.headers_mut()
                .insert(header::SET_COOKIE, session_cookie(&s, &n));
            r
        }
        Err(e) => {
            let why = match (&e, signed.role) {
                (_, None) => "your groups at the identity provider give no role here".to_string(),
                (AuthError::Exists(_), _) => {
                    "a local user already has this name; ask an admin".to_string()
                }
                _ => "this user is disabled or cannot sign in".to_string(),
            };
            fail(&s, StatusCode::FORBIDDEN, why, Some(&who))
        }
    }
}

// ---- personal API keys (ADR 0039) ----

/// Keys are made and listed by a signed-in user, not by another key or
/// the shared API token.
fn key_owner(p: &Principal) -> Result<&str, ApiError> {
    if p.user_id == "api-token" || p.user_id == "open" {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "API keys belong to users: sign in as a user to manage them".into(),
        ));
    }
    if p.key_id.is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "an API key cannot manage API keys; sign in".into(),
        ));
    }
    Ok(&p.user_id)
}

#[derive(Deserialize)]
struct KeysQuery {
    #[serde(default)]
    all: bool,
}

#[utoipa::path(
    get,
    path = "/auth/keys",
    tag = "auth",
    operation_id = "auth_list_keys",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list_keys(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    axum::extract::Query(q): axum::extract::Query<KeysQuery>,
) -> ApiResult<Vec<soc_auth::ApiKey>> {
    let owner = key_owner(&p)?;
    let scope = (!(q.all && p.role == Role::Admin)).then_some(owner);
    Ok(Json(s.auth.list_keys(scope, Utc::now())))
}

#[derive(Deserialize)]
struct NewKey {
    name: String,
    /// Defaults to the caller's role.
    role: Option<Role>,
    /// Defaults to 90.
    days: Option<i64>,
}

#[utoipa::path(
    post,
    path = "/auth/keys",
    tag = "auth",
    operation_id = "auth_create_key",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn create_key(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewKey>,
) -> Result<(StatusCode, Json<soc_auth::NewApiKey>), ApiError> {
    let owner = key_owner(&p)?;
    let k = s.auth.create_key(
        owner,
        &b.name,
        b.role.unwrap_or(p.role),
        b.days.unwrap_or(90),
        Utc::now(),
    )?;
    s.audit.record(
        "auth.key_created",
        Some(&p.username),
        json!({ "key": k.info.id, "name": k.info.name, "role": k.info.role, "expires": k.info.expires }),
    );
    Ok((StatusCode::CREATED, Json(k)))
}

#[utoipa::path(
    delete,
    path = "/auth/keys/{id}",
    tag = "auth",
    operation_id = "auth_revoke_key",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn revoke_key(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let owner = key_owner(&p)?;
    let scope = (p.role != Role::Admin).then_some(owner);
    let k = s.auth.revoke_key(&id, scope)?;
    s.audit.record(
        "auth.key_revoked",
        Some(&p.username),
        json!({ "key": k.id, "name": k.name, "owner": k.username }),
    );
    Ok(StatusCode::NO_CONTENT)
}
