use axum::extract::State;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::AppState;

use super::error::Json;
use crate::db::{Backend, Db};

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
    OpenApiRouter::new().routes(routes!(get_info))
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
