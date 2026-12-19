//! The OpenAPI document of the REST API (ADR 0041).
//!
//! Every handler carries `#[utoipa::path]` and is added to the router with
//! `utoipa_axum::routes!`, so a route cannot be served without being in the
//! document. The document is served at `/api/v1/openapi.json`, and a test
//! keeps the committed copy in `docs/api/openapi.json` equal to it, so API
//! changes show in review. Rules have typed schemas; other bodies are JSON
//! objects described in words for now.

use serde::Serialize;
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

/// Every refusal: a 4xx or 5xx status with this body.
#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    /// What went wrong, in plain words.
    pub error: String,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "rust-soc",
        description = "The REST API of rust-soc, a self-hosted security operations server. \
Sign in with a personal API key (`Authorization: Bearer socak_...`, see `/auth/keys`), a \
session from `/auth/login`, or the server's API token. Each operation needs the role its \
tag's routes need: viewers read, analysts also change alerts, cases, rules and dashboards, \
admins also manage users, secrets and settings.",
        license(name = "AGPL-3.0-only", identifier = "AGPL-3.0-only"),
    ),
    paths(openapi_json),
    components(schemas(
        ErrorBody,
        soc_detect::AlertRule,
        soc_detect::RuleInput,
        soc_detect::RuleView,
        soc_detect::ExportedRule,
        soc_detect::ImportReport,
        soc_detect::ImportItem,
        soc_detect::ImportAction,
        soc_notify::Severity,
    )),
    modifiers(&Bearer),
    security(("bearer" = [])),
)]
pub struct ApiDoc;

struct Bearer;

impl Modify for Bearer {
    fn modify(&self, doc: &mut utoipa::openapi::OpenApi) {
        let components = doc.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
        );
    }
}

/// This document.
#[utoipa::path(
    get,
    path = "/api/v1/openapi.json",
    tag = "meta",
    operation_id = "meta_openapi",
    responses((status = 200, description = "The OpenAPI document", body = serde_json::Value)),
    security(())
)]
#[allow(dead_code)]
fn openapi_json() {}
