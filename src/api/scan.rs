use axum::{extract::State, http::StatusCode};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json},
};
use crate::scan::{ScanNowError, ScanStatus, Scanner};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_scan_status, start_scan))
}

/// Scanner status
///
/// The interface and subnet being scanned, the result of the last sweep and
/// when the next one runs.
#[utoipa::path(
    get,
    path = "/scan",
    tag = "scan",
    responses((status = 200, body = ScanStatus)),
)]
async fn get_scan_status(State(scanner): State<Scanner>) -> Json<ScanStatus> {
    Json(scanner.status())
}

/// Scan now
///
/// Starts a sweep right away instead of waiting for the next one. Returns
/// immediately; poll `GET /scan` for the result.
#[utoipa::path(
    post,
    path = "/scan",
    tag = "scan",
    responses(
        (status = 202, description = "Sweep started", body = ScanStatus),
        (status = 409, description = "A sweep is already running, or scanning is disabled", body = ErrorBody),
    ),
)]
async fn start_scan(State(scanner): State<Scanner>) -> ApiResult<(StatusCode, Json<ScanStatus>)> {
    scanner.scan_now().map_err(|e| match e {
        ScanNowError::Disabled | ScanNowError::AlreadyRunning => ApiError::Conflict(e.to_string()),
    })?;
    Ok((StatusCode::ACCEPTED, Json(scanner.status())))
}
