use axum::{extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    devices::validate_tags,
    error::{ApiError, ApiResult, Json, Path},
};
use crate::db::{Db, Tag};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tags))
        .routes(routes!(rename_tag, delete_tag))
}

/// List tags
///
/// Tags in use, with their device counts. Tags are created by assigning them
/// to a device (`tags` on the device endpoints).
#[utoipa::path(
    get,
    path = "/tags",
    tag = "tags",
    responses((status = 200, body = Vec<Tag>)),
)]
async fn list_tags(State(db): State<Db>) -> ApiResult<Json<Vec<Tag>>> {
    Ok(Json(db.list_tags().await?))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameTag {
    #[schema(example = "IoT")]
    name: String,
}

/// Rename a tag
///
/// Renames it on every device that has it. Changing only the case is allowed.
#[utoipa::path(
    patch,
    path = "/tags/{id}",
    tag = "tags",
    params(("id" = i64, Path, description = "Tag ID")),
    request_body = RenameTag,
    responses(
        (status = 200, body = Tag),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, description = "Another tag has this name", body = ErrorBody),
    ),
)]
async fn rename_tag(
    State(db): State<Db>,
    Path(id): Path<i64>,
    Json(req): Json<RenameTag>,
) -> ApiResult<Json<Tag>> {
    let Some(name) = validate_tags(vec![req.name])?.pop() else {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    };
    db.rename_tag(id, &name)
        .await
        .map_err(|e| match ApiError::from(e) {
            ApiError::Conflict(_) => ApiError::Conflict(format!("tag \"{name}\" already exists")),
            other => other,
        })?
        .map(Json)
        .ok_or_else(|| not_found(id))
}

/// Delete a tag
///
/// Removes it from every device.
#[utoipa::path(
    delete,
    path = "/tags/{id}",
    tag = "tags",
    params(("id" = i64, Path, description = "Tag ID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, body = ErrorBody),
    ),
)]
async fn delete_tag(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if db.delete_tag(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

fn not_found(id: i64) -> ApiError {
    ApiError::NotFound(format!("tag {id} not found"))
}
