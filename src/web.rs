//! Top-level HTTP router: API, API docs, MCP, health probes and the embedded web UI.

use axum::{
    Extension, Router,
    extract::State,
    http::{StatusCode, Uri, header},
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use rust_embed::RustEmbed;
use tower_http::{compression::CompressionLayer, trace::TraceLayer};
use utoipa_scalar::{Scalar, Servable};

use crate::{
    api::{self, ApiError, AppState},
    auth::{self, Principal},
    base_path::BasePath,
    db::Db,
    mcp,
    metrics::Metrics,
    scan::Scanner,
};

/// The built React app (`frontend/dist`). In debug builds files are read from
/// disk at request time, so `npm run build` is picked up without recompiling.
#[derive(RustEmbed)]
#[folder = "frontend/dist"]
struct Assets;

pub fn router(state: AppState) -> Router {
    router_with_base(state, &BasePath::default())
}

/// [`router`] for serving under `base` (see [`crate::base_path`]): the API
/// docs send their requests there. Wrap the result in
/// [`crate::base_path::serve_under`].
pub fn router_with_base(state: AppState, base: &BasePath) -> Router {
    let db = state.db.clone();
    let scanner = state.scanner.clone();
    let metrics = state.metrics.clone();
    let auth = state.auth.clone();
    let (api, mut openapi) = api::router(state);
    if !base.as_str().is_empty() {
        openapi.servers = Some(vec![utoipa::openapi::Server::new(base.as_str())]);
    }
    let spec = openapi.clone();

    Router::new()
        .merge(mcp::router(api.clone()))
        .merge(api)
        .route(
            "/api/openapi.json",
            get(move || async move { axum::Json(spec) }),
        )
        .merge(Scalar::with_url("/api/docs", openapi))
        .route("/api/{*rest}", get(api_not_found).fallback(api_not_found))
        .route("/healthz", get(healthz).with_state(scanner))
        .route("/readyz", get(readyz).with_state(db.clone()))
        .route("/metrics", get(metrics_text).with_state((db, metrics)))
        .merge(auth::router(auth.clone()))
        .fallback(static_file)
        // Every route sees the caller; the API and the UI decide what it may do.
        .layer(middleware::from_fn_with_state(auth, auth::authenticate))
        // The device list of a large network is megabytes of JSON. The
        // default predicate leaves the live-update stream (SSE) and tiny
        // responses alone.
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
}

async fn api_not_found(uri: Uri) -> ApiError {
    ApiError::NotFound(format!("no API endpoint at {}", uri.path()))
}

/// Liveness: the process is up and, if scanning is on, sweeps still finish
/// (failed sweeps count). A stalled scanner is what a restart fixes.
async fn healthz(State(scanner): State<Scanner>) -> Response {
    match scanner.stalled(chrono::Utc::now()) {
        None => "ok".into_response(),
        Some(why) => {
            tracing::warn!("liveness check failed: {why}");
            (StatusCode::SERVICE_UNAVAILABLE, why).into_response()
        }
    }
}

async fn readyz(State(db): State<Db>) -> Response {
    match db.ping().await {
        Ok(()) => "ok".into_response(),
        Err(err) => {
            tracing::warn!("readiness check failed: {err}");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

async fn metrics_text(State((db, metrics)): State<(Db, Metrics)>) -> Response {
    match metrics.render(&db).await {
        Ok(text) => (
            [(
                header::CONTENT_TYPE,
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
            )],
            text,
        )
            .into_response(),
        Err(err) => {
            tracing::warn!("cannot render metrics: {err:#}");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

/// Serves a file from the React build; unknown paths get `index.html` so that
/// client-side routes work on reload. The page needs a login (the app's
/// scripts and styles do not: they hold no data).
async fn static_file(user: Option<Extension<Principal>>, base: BasePath, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if let Some(file) = Assets::get(path).filter(|_| !path.is_empty()) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        // Vite puts content hashes in asset file names, so they can be cached forever.
        let cache = if path.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return (
            [
                (header::CONTENT_TYPE, mime.as_ref()),
                (header::CACHE_CONTROL, cache),
            ],
            file.data,
        )
            .into_response();
    }
    if user.is_none() {
        let here = base.url(uri.path_and_query().map_or("/", |p| p.as_str()));
        let target = format!("{}?return_to={}", base.url("/auth/login"), urlencode(&here));
        return Redirect::to(&target).into_response();
    }
    match Assets::get("index.html") {
        Some(index) => (
            [(header::CACHE_CONTROL, "no-cache")],
            Html(with_base_href(&String::from_utf8_lossy(&index.data), &base)),
        )
            .into_response(),
        None => {
            let docs = base.url("/api/docs");
            Html(format!(
                "<h1>lanlord</h1><p>The web UI has not been built. Run <code>npm run build</code> \
                 in <code>frontend/</code>. The API is available at <a href=\"{docs}\">{docs}</a>.</p>"
            ))
            .into_response()
        }
    }
}

/// Adds `<base href>` to the web UI's page. The build's own URLs are
/// relative (Vite `base: "./"`), so they resolve against it on every client
/// route, and the app reads it to find the API and its routes.
fn with_base_href(index: &str, base: &BasePath) -> String {
    let tag = format!("<head>\n    <base href=\"{}\" />", base.url("/"));
    index.replacen("<head>", &tag, 1)
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_gets_base_href() {
        let index = "<!doctype html>\n<html>\n  <head>\n    <meta charset=\"UTF-8\" />";
        let base = BasePath::parse("/lanlord").unwrap();
        assert!(
            with_base_href(index, &base)
                .contains("<head>\n    <base href=\"/lanlord/\" />\n    <meta")
        );
        assert!(with_base_href(index, &BasePath::default()).contains("<base href=\"/\" />"));
    }
}
