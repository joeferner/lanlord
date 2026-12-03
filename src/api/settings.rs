use axum::extract::State;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json},
};
use crate::{
    db::{Db, Settings},
    scan::Scanner,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_settings, update_settings))
}

/// Get settings
#[utoipa::path(
    get,
    path = "/settings",
    tag = "settings",
    responses((status = 200, body = Settings)),
)]
async fn get_settings(State(db): State<Db>) -> ApiResult<Json<Settings>> {
    Ok(Json(db.settings().await?))
}

/// Changes to the settings; omitted fields are left as they are.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSettings {
    #[schema(minimum = 30, maximum = 86400)]
    scan_interval_secs: Option<u32>,
    #[schema(minimum = 1, maximum = 100)]
    offline_after_sweeps: Option<u32>,
    #[schema(minimum = 1, maximum = 3650)]
    retention_days: Option<u32>,
    #[schema(minimum = 0, maximum = 3650)]
    forget_random_mac_days: Option<u32>,
    alert_new_devices: Option<bool>,
    alert_ignore_random_mac: Option<bool>,
    #[schema(minimum = 0, maximum = 10080)]
    alert_down_grace_minutes: Option<u32>,
    ssdp_enabled: Option<bool>,
    mdns_enabled: Option<bool>,
    dhcp_enabled: Option<bool>,
    active_probing_enabled: Option<bool>,
}

/// Update settings
#[utoipa::path(
    patch,
    path = "/settings",
    tag = "settings",
    request_body = UpdateSettings,
    responses(
        (status = 200, body = Settings),
        (status = 400, body = ErrorBody),
    ),
)]
async fn update_settings(
    State(db): State<Db>,
    State(scanner): State<Scanner>,
    Json(req): Json<UpdateSettings>,
) -> ApiResult<Json<Settings>> {
    let mut settings = db.settings().await?;
    let interval_changed = req
        .scan_interval_secs
        .is_some_and(|v| v != settings.scan_interval_secs);
    if let Some(v) = req.scan_interval_secs {
        settings.scan_interval_secs = v;
    }
    if let Some(v) = req.offline_after_sweeps {
        settings.offline_after_sweeps = v;
    }
    if let Some(v) = req.retention_days {
        settings.retention_days = v;
    }
    if let Some(v) = req.forget_random_mac_days {
        settings.forget_random_mac_days = v;
    }
    if let Some(v) = req.alert_new_devices {
        settings.alert_new_devices = v;
    }
    if let Some(v) = req.alert_ignore_random_mac {
        settings.alert_ignore_random_mac = v;
    }
    if let Some(v) = req.alert_down_grace_minutes {
        settings.alert_down_grace_minutes = v;
    }
    if let Some(v) = req.ssdp_enabled {
        settings.ssdp_enabled = v;
    }
    if let Some(v) = req.mdns_enabled {
        settings.mdns_enabled = v;
    }
    if let Some(v) = req.dhcp_enabled {
        settings.dhcp_enabled = v;
    }
    if let Some(v) = req.active_probing_enabled {
        settings.active_probing_enabled = v;
    }
    settings.validate().map_err(ApiError::BadRequest)?;
    db.save_settings(&settings).await?;
    if interval_changed {
        scanner.reschedule();
    }
    Ok(Json(settings))
}
