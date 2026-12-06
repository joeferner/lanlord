use axum::extract::State;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState,
    error::{ApiResult, Json},
};
use crate::{
    db::{Db, Device},
    scan::Scanner,
};

/// An unknown device counts as new for this long after lanlord first saw it
/// (the web UI's "New" badge uses the same window).
pub const NEW_FOR_HOURS: i64 = 24;

/// Device counts for dashboards, e.g. a Homepage widget.
///
/// Devices without a MAC (added by hand) and ignored devices are not counted,
/// as in the `lanlord_devices` metric. Fields are only ever added.
#[derive(Debug, Serialize, ToSchema, PartialEq, Eq)]
pub struct Summary {
    /// Devices counted: `online + offline`.
    #[schema(example = 42)]
    pub total: u32,
    #[schema(example = 31)]
    pub online: u32,
    #[schema(example = 11)]
    pub offline: u32,
    /// Not marked as known, and first seen in the last 24 hours.
    #[schema(example = 1)]
    pub new: u32,
    /// Not marked as known, whenever they were first seen (includes `new`).
    #[schema(example = 3)]
    pub unknown: u32,
    /// Watched devices that are offline.
    #[schema(example = 0)]
    pub watched_offline: u32,
    /// When the last sweep finished (whether it worked or not); `null` before
    /// the first one or with scanning turned off.
    pub last_scan_at: Option<DateTime<Utc>>,
}

impl Summary {
    pub fn count(devices: &[Device], now: DateTime<Utc>) -> Self {
        let new_since = now - Duration::hours(NEW_FOR_HOURS);
        let mut s = Summary {
            total: 0,
            online: 0,
            offline: 0,
            new: 0,
            unknown: 0,
            watched_offline: 0,
            last_scan_at: None,
        };
        for d in devices.iter().filter(|d| !d.macs.is_empty() && !d.ignored) {
            s.total += 1;
            if d.online {
                s.online += 1;
            } else {
                s.offline += 1;
                if d.watched {
                    s.watched_offline += 1;
                }
            }
            if !d.known {
                s.unknown += 1;
                if d.first_seen.unwrap_or(d.created_at) >= new_since {
                    s.new += 1;
                }
            }
        }
        s
    }
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_summary))
}

/// Device summary
///
/// How many devices there are, online, offline, new and not marked as known,
/// for dashboards such as Homepage. Small and stable: fields are only ever
/// added. A read-only API token is enough.
#[utoipa::path(
    get,
    path = "/summary",
    tag = "devices",
    responses((status = 200, body = Summary)),
)]
async fn get_summary(
    State(db): State<Db>,
    State(scanner): State<Scanner>,
) -> ApiResult<Json<Summary>> {
    let mut summary = Summary::count(&db.list_devices().await?, Utc::now());
    summary.last_scan_at = scanner
        .status()
        .last_scan
        .map(|s| s.started_at + Duration::milliseconds(s.duration_ms as i64));
    Ok(Json(summary))
}
