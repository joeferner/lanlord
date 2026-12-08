//! Versioned REST API (`/api/v1`) plus its OpenAPI document.
//!
//! The React app uses this API too; there are no private endpoints.

mod addresses;
mod alerts;
mod devices;
mod dhcp;
mod error;
mod events;
mod import;
mod info;
mod locations;
mod macs;
mod me;
mod merge_rules;
mod merge_suggestions;
mod mqtt;
mod scan;
mod settings;
mod stream;
mod summary;
mod tags;
mod tokens;

use axum::{
    Router,
    extract::{FromRef, Request, State},
    http::Method,
    middleware::{self, Next},
    response::Response,
};
use serde::{Deserialize, Deserializer};
use utoipa::{
    Modify, OpenApi,
    openapi::{
        RefOr, Response as OaResponse, ResponseBuilder,
        security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
        },
    },
};
use utoipa_axum::router::OpenApiRouter;

use std::sync::Arc;

use crate::{
    alerts::Alerter,
    auth::{self, Auth},
    db::Db,
    health::Health,
    live::{Live, Topic},
    metrics::Metrics,
    oui::Oui,
    probe::Prober,
    scan::Scanner,
    wake::Waker,
};

pub use error::{ApiError, ErrorBody};

/// Shared state of the HTTP handlers. Handlers extract the parts they need,
/// e.g. `State<Db>`.
#[derive(Clone, FromRef)]
pub struct AppState {
    pub db: Db,
    pub scanner: Scanner,
    pub oui: Arc<Oui>,
    pub live: Live,
    pub metrics: Metrics,
    pub auth: Auth,
    pub alerter: Alerter,
    pub prober: Prober,
    pub health: Health,
    pub waker: Waker,
    pub mqtt: crate::mqtt::Mqtt,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "lanlord API",
        description = "Monitor the devices on your network and their connection history.",
        license(name = "MIT", identifier = "MIT"),
    ),
    tags(
        (name = "alerts", description = "Where alerts are sent (which alerts: see settings)"),
        (name = "devices", description = "Devices seen on the network"),
        (name = "dhcp", description = "DHCP servers seen on the network"),
        (name = "events", description = "Device history: presence and IP changes"),
        (name = "locations", description = "Places devices can be assigned to"),
        (name = "scan", description = "Network sweeps"),
        (name = "settings", description = "Runtime settings"),
        (name = "system", description = "Server information"),
        (name = "tags", description = "Free-form device labels"),
        (name = "tokens", description = "API tokens for scripts and integrations"),
    ),
    components(schemas(ErrorBody)),
    modifiers(&Security),
)]
struct ApiDoc;

/// Documents authentication: the session cookie, and the 401/403 answers
/// every endpoint can give. Reading needs the viewer role, writing admin.
/// (With auth mode `none` neither applies.)
struct Security;

impl Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                auth::SESSION_COOKIE,
                "Login session (auth mode `oidc`): the browser sends it by itself once you \
                 have logged in at `/auth/login`. Do not paste an API token here; use `token`.",
            ))),
        );
        components.add_security_scheme(
            "token",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "API token (auth mode `oidc`), created by an admin in the web UI \
                         or with `POST /api/v1/tokens`.",
                    ))
                    .build(),
            ),
        );
        // Either one. The token comes first: API UIs such as Scalar (/api/docs)
        // preselect the first scheme, and a token is what users paste there. A
        // browser that is logged in sends its session cookie by itself.
        openapi.security = Some(vec![
            SecurityRequirement::new("token", Vec::<String>::new()),
            SecurityRequirement::new("session", Vec::<String>::new()),
        ]);
        let error = |desc: &str| -> RefOr<OaResponse> {
            ResponseBuilder::new()
                .description(desc)
                .content(
                    "application/json",
                    utoipa::openapi::ContentBuilder::new()
                        .schema(Some(utoipa::openapi::Ref::from_schema_name("ErrorBody")))
                        .build(),
                )
                .build()
                .into()
        };
        for item in openapi.paths.paths.values_mut() {
            for op in [
                &mut item.get,
                &mut item.post,
                &mut item.put,
                &mut item.patch,
                &mut item.delete,
            ]
            .into_iter()
            .flatten()
            {
                let responses = &mut op.responses.responses;
                responses
                    .entry("401".into())
                    .or_insert_with(|| error("Not logged in"));
                responses.entry("403".into()).or_insert_with(|| {
                    error("Role too low (writes need admin) or cross-origin request")
                });
            }
        }
    }
}

fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi()).nest(
        "/api/v1",
        OpenApiRouter::new()
            .merge(addresses::router())
            .merge(alerts::router())
            .merge(devices::router())
            .merge(import::router())
            .merge(dhcp::router())
            .merge(events::router())
            .merge(locations::router())
            .merge(macs::router())
            .merge(merge_rules::router())
            .merge(merge_suggestions::router())
            .merge(scan::router())
            .merge(settings::router())
            .merge(stream::router())
            .merge(tags::router())
            .merge(tokens::router())
            .merge(info::router())
            .merge(me::router())
            .merge(mqtt::router())
            .merge(summary::router()),
    )
}

/// The API routes (under `/api/v1`) and the OpenAPI document describing them.
pub fn router(state: AppState) -> (Router, utoipa::openapi::OpenApi) {
    let (router, openapi) = api_router().split_for_parts();
    let live = state.live.clone();
    let auth = state.auth.clone();
    let router = router
        .with_state(state)
        .layer(middleware::from_fn_with_state(live, notify_writes))
        .layer(middleware::from_fn_with_state(auth, auth::require_role));
    (router, openapi)
}

/// After a successful write through the API, tells live clients what changed,
/// so other open browsers update too.
async fn notify_writes(State(live): State<Live>, req: Request, next: Next) -> Response {
    let write = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let topics = topics_for_path(req.uri().path());
    let res = next.run(req).await;
    if write && res.status().is_success() && !topics.is_empty() {
        live.notify(topics);
    }
    res
}

/// What a write to an API path can change.
fn topics_for_path(path: &str) -> &'static [Topic] {
    use Topic::*;
    let resource = path
        .strip_prefix("/api/v1/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    match resource {
        // Device edits change tag and location counts; deletes remove history.
        "devices" => &[Devices, Locations, Tags, Events],
        "merge-suggestions" => &[Devices],
        "locations" => &[Locations, Devices],
        "tags" => &[Tags, Devices],
        // The scan interval moves the next sweep.
        "settings" => &[Settings, Scan],
        "tokens" => &[Tokens],
        "alerts" => &[Alerts],
        "scan" => &[Scan],
        _ => &[],
    }
}

/// The OpenAPI document, without needing a database.
pub fn openapi() -> utoipa::openapi::OpenApi {
    api_router().into_openapi()
}

/// For PATCH bodies: distinguishes a missing field (`None`) from an explicit
/// `null` (`Some(None)`). Use with `#[serde(default, deserialize_with = "nullable")]`.
fn nullable<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(de).map(Some)
}

/// Trims a free-text value; blank becomes `None`.
fn clean(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
