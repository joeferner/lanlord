use std::convert::Infallible;

use axum::{
    extract::State,
    http::{HeaderName, HeaderValue},
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream::{self, Stream};
use tokio::sync::broadcast::error::RecvError;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::AppState;
use crate::live::{Change, Live, Topic};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(stream))
}

/// Live updates
///
/// A Server-Sent Events stream. Each `change` event names the kinds of data
/// that changed (`data: {"topics": ["devices", "events"]}`); refetch what you
/// show of them. After a reconnect, refetch everything: changes made while
/// disconnected are not replayed.
#[utoipa::path(
    get,
    path = "/stream",
    tag = "system",
    responses(
        (status = 200, content_type = "text/event-stream", body = Change,
         description = "`change` events, plus comment lines as keep-alives"),
    ),
)]
async fn stream(State(live): State<Live>) -> impl IntoResponse {
    (
        // Tells nginx (e.g. ingress-nginx) not to buffer the stream.
        [(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        )],
        Sse::new(changes(&live)).keep_alive(KeepAlive::default()),
    )
}

fn changes(live: &Live) -> impl Stream<Item = Result<Event, Infallible>> + use<> {
    let (rx, shutdown) = live.subscribe();
    stream::unfold((rx, shutdown), |(mut rx, mut shutdown)| async move {
        let topics = tokio::select! {
            _ = shutdown.wait_for(|stopping| *stopping) => return None,
            msg = rx.recv() => match msg {
                Ok(topics) => topics,
                // Missed messages: have the client refresh everything.
                Err(RecvError::Lagged(_)) => Topic::ALL.to_vec(),
                Err(RecvError::Closed) => return None,
            },
        };
        let event = Event::default()
            .event("change")
            .json_data(Change { topics })
            .expect("serializable");
        Some((Ok(event), (rx, shutdown)))
    })
}
