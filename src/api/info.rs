use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::AppState;

use super::error::{ApiResult, Json};
use crate::{
    db::{Backend, Db},
    health::{Check, Health},
    probe::Prober,
};

#[derive(Serialize, ToSchema)]
pub struct ServerInfo {
    /// lanlord version.
    #[schema(example = "0.1.0")]
    pub version: &'static str,
    /// Database backend in use.
    pub database: DatabaseKind,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseKind {
    Sqlite,
    Postgres,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_info))
        .routes(routes!(get_checks))
}

/// Server information
#[utoipa::path(
    get,
    path = "/info",
    tag = "system",
    responses((status = 200, body = ServerInfo)),
)]
async fn get_info(State(db): State<Db>) -> Json<ServerInfo> {
    Json(ServerInfo {
        version: env!("CARGO_PKG_VERSION"),
        database: match db.backend() {
            Backend::Sqlite => DatabaseKind::Sqlite,
            Backend::Postgres => DatabaseKind::Postgres,
        },
    })
}

/// System checks
///
/// What works on this server and what does not, with what to do about it:
/// raw-socket permission, the network interface, the ARP socket, the DHCP
/// capture, the mDNS and SSDP listeners and each active probe (with the
/// current settings). A part that has not started yet is `pending`.
#[utoipa::path(
    get,
    path = "/system/checks",
    tag = "system",
    responses((status = 200, body = Vec<Check>)),
)]
async fn get_checks(
    State(health): State<Health>,
    State(prober): State<Prober>,
    State(db): State<Db>,
) -> ApiResult<Json<Vec<Check>>> {
    let mut checks: Vec<Check> = health
        .checks()
        .into_iter()
        .filter(|c| !c.name.starts_with("probe:"))
        .collect();
    // Probes follow the settings, so they are worked out now.
    checks.extend(prober.checks(&db.settings().await?));
    Ok(Json(checks))
}
