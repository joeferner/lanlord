use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json, Path, Query},
};
use crate::db::{Db, DeviceEvent, EventFilter, EventKind};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_events))
        .routes(routes!(list_device_events))
}

/// A page of events, newest first.
#[derive(Serialize, ToSchema)]
pub struct EventPage {
    pub events: Vec<DeviceEvent>,
    /// Pass as `before` to get the next (older) page; `null` on the last page.
    pub next_before: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventsQuery {
    /// Only events of this kind.
    #[param(inline)]
    kind: Option<EventKind>,
    /// Only events at or after this time (RFC 3339).
    since: Option<DateTime<Utc>>,
    /// Cursor from `next_before` of the previous page.
    before: Option<i64>,
    /// Page size (default 100, at most 1000).
    limit: Option<u32>,
}

impl EventsQuery {
    fn filter(&self, device_id: Option<i64>) -> ApiResult<EventFilter> {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(ApiError::BadRequest(format!(
                "limit must be between 1 and {MAX_LIMIT}"
            )));
        }
        Ok(EventFilter {
            device_id,
            kind: self.kind,
            since: self.since,
            before: self.before,
            limit,
        })
    }
}

async fn page(db: &Db, filter: EventFilter) -> ApiResult<Json<EventPage>> {
    let events = db.list_events(&filter).await?;
    let next_before = (events.len() == filter.limit as usize)
        .then(|| events.last().map(|e| e.id))
        .flatten();
    Ok(Json(EventPage {
        events,
        next_before,
    }))
}

/// Events feed
///
/// What happened on the network, newest first: new devices, devices going
/// online/offline, IP changes.
#[utoipa::path(
    get,
    path = "/events",
    tag = "events",
    params(EventsQuery),
    responses(
        (status = 200, body = EventPage),
        (status = 400, body = ErrorBody),
    ),
)]
async fn list_events(
    State(db): State<Db>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<EventPage>> {
    page(&db, q.filter(None)?).await
}

/// Device history
///
/// Presence and IP changes of one device, newest first.
#[utoipa::path(
    get,
    path = "/devices/{id}/events",
    tag = "events",
    params(("id" = i64, Path, description = "Device ID"), EventsQuery),
    responses(
        (status = 200, body = EventPage),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
)]
async fn list_device_events(
    State(db): State<Db>,
    Path(id): Path<i64>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<EventPage>> {
    if db.get_device(id).await?.is_none() {
        return Err(ApiError::NotFound(format!("device {id} not found")));
    }
    page(&db, q.filter(Some(id))?).await
}
