use axum::{extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::AppState;

use super::{
    ErrorBody,
    error::{ApiError, ApiResult, Json, Path},
};
use crate::db::{Db, Location};

const MAX_NAME_LEN: usize = 100;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_locations, create_location))
        .routes(routes!(update_location, delete_location))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocationInput {
    #[schema(example = "Living room")]
    name: String,
}

impl LocationInput {
    fn validated_name(&self) -> ApiResult<&str> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ApiError::BadRequest("name must not be empty".into()));
        }
        if name.chars().count() > MAX_NAME_LEN {
            return Err(ApiError::BadRequest(format!(
                "name is longer than {MAX_NAME_LEN} characters"
            )));
        }
        Ok(name)
    }
}

/// List locations
#[utoipa::path(
    get,
    path = "/locations",
    tag = "locations",
    responses((status = 200, body = Vec<Location>)),
)]
async fn list_locations(State(db): State<Db>) -> ApiResult<Json<Vec<Location>>> {
    Ok(Json(db.list_locations().await?))
}

/// Add a location
#[utoipa::path(
    post,
    path = "/locations",
    tag = "locations",
    request_body = LocationInput,
    responses(
        (status = 201, body = Location),
        (status = 400, body = ErrorBody),
        (status = 409, description = "A location with this name exists", body = ErrorBody),
    ),
)]
async fn create_location(
    State(db): State<Db>,
    Json(req): Json<LocationInput>,
) -> ApiResult<(StatusCode, Json<Location>)> {
    let name = req.validated_name()?;
    let location = db
        .create_location(name)
        .await
        .map_err(|e| conflict(e, name))?;
    Ok((StatusCode::CREATED, Json(location)))
}

/// Rename a location
#[utoipa::path(
    patch,
    path = "/locations/{id}",
    tag = "locations",
    params(("id" = i64, Path, description = "Location ID")),
    request_body = LocationInput,
    responses(
        (status = 200, body = Location),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, description = "A location with this name exists", body = ErrorBody),
    ),
)]
async fn update_location(
    State(db): State<Db>,
    Path(id): Path<i64>,
    Json(req): Json<LocationInput>,
) -> ApiResult<Json<Location>> {
    let name = req.validated_name()?;
    db.rename_location(id, name)
        .await
        .map_err(|e| conflict(e, name))?
        .map(Json)
        .ok_or_else(|| not_found(id))
}

/// Delete a location
///
/// Devices in this location are kept, without a location.
#[utoipa::path(
    delete,
    path = "/locations/{id}",
    tag = "locations",
    params(("id" = i64, Path, description = "Location ID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, body = ErrorBody),
    ),
)]
async fn delete_location(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if db.delete_location(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

fn conflict(err: sqlx::Error, name: &str) -> ApiError {
    match ApiError::from(err) {
        ApiError::Conflict(_) => ApiError::Conflict(format!("location \"{name}\" already exists")),
        other => other,
    }
}

fn not_found(id: i64) -> ApiError {
    ApiError::NotFound(format!("location {id} not found"))
}
