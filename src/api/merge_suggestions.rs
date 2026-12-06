use axum::{extract::State, http::StatusCode};
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json},
};
use crate::{db::Db, merge_suggest::Suggestion};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_merge_suggestions))
        .routes(routes!(dismiss_merge_suggestion))
}

/// List merge suggestions
///
/// Devices whose MACs are all random (private) that may be an offline device
/// under a new MAC: both sent the same specific DHCP host name (with the same
/// fingerprint), mDNS host name or router name. Generic names such as
/// `iPhone` never count. Accept one with `POST /devices/{target_id}/merge`
/// (`source_id` = `device_id`), or turn it down with
/// `POST /merge-suggestions/dismiss`.
#[utoipa::path(
    get,
    path = "/merge-suggestions",
    tag = "devices",
    responses((status = 200, body = Vec<Suggestion>)),
)]
async fn list_merge_suggestions(State(db): State<Db>) -> ApiResult<Json<Vec<Suggestion>>> {
    Ok(Json(db.merge_suggestions().await?))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DismissSuggestion {
    /// The device that would have been merged.
    device_id: i64,
    /// The device it would have been merged into.
    target_id: i64,
}

/// Turn down a merge suggestion
///
/// The two devices are not the same: the suggestion is not made again.
#[utoipa::path(
    post,
    path = "/merge-suggestions/dismiss",
    tag = "devices",
    request_body = DismissSuggestion,
    responses(
        (status = 204, description = "Turned down"),
        (status = 400, description = "A device does not exist", body = ErrorBody),
    ),
)]
async fn dismiss_merge_suggestion(
    State(db): State<Db>,
    Json(req): Json<DismissSuggestion>,
) -> ApiResult<StatusCode> {
    if req.device_id == req.target_id
        || !db
            .dismiss_merge_suggestion(req.device_id, req.target_id)
            .await?
    {
        return Err(ApiError::BadRequest(
            "device_id and target_id must be two existing devices".into(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
