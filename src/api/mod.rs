//! Versioned REST API (`/api/v1`) plus its OpenAPI document.
//!
//! The React app uses this API too; there are no private endpoints.

mod devices;
mod error;
mod info;
mod locations;

use axum::Router;
use serde::{Deserialize, Deserializer};
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

use crate::db::Db;

pub use error::{ApiError, ErrorBody};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "netscan API",
        description = "Monitor the devices on your network and their connection history.",
        license(name = "MIT", identifier = "MIT"),
    ),
    tags(
        (name = "devices", description = "Devices seen on the network"),
        (name = "locations", description = "Places devices can be assigned to"),
        (name = "system", description = "Server information"),
    ),
    components(schemas(ErrorBody)),
)]
struct ApiDoc;

fn api_router() -> OpenApiRouter<Db> {
    OpenApiRouter::with_openapi(ApiDoc::openapi()).nest(
        "/api/v1",
        OpenApiRouter::new()
            .merge(devices::router())
            .merge(locations::router())
            .merge(info::router()),
    )
}

/// The API routes (under `/api/v1`) and the OpenAPI document describing them.
pub fn router(db: Db) -> (Router, utoipa::openapi::OpenApi) {
    let (router, openapi) = api_router().split_for_parts();
    (router.with_state(db), openapi)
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
